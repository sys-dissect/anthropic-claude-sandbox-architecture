import ctypes
import errno
import json
import os
import select
import struct

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long

CLONE_NEWNS = 0x00020000
CLONE_NEWUTS = 0x04000000
CLONE_NEWIPC = 0x08000000
CLONE_NEWNET = 0x40000000

MS_NOSUID = 2
MS_NODEV = 4
MS_NOEXEC = 8

PR_SET_NO_NEW_PRIVS = 38
SYS_mount = 165
SYS_unshare = 272
SYS_seccomp = 317
SYS_getpid = 39

SECCOMP_SET_MODE_FILTER = 1
SECCOMP_RET_ERRNO = 0x00050000
SECCOMP_RET_ALLOW = 0x7FFF0000

BPF_LD = 0x00
BPF_W = 0x00
BPF_ABS = 0x20
BPF_JMP = 0x05
BPF_JEQ = 0x10
BPF_K = 0x00
BPF_RET = 0x06


def bpf_stmt(code, k):
    return struct.pack("<HBBI", code, 0, 0, k)


def bpf_jump(code, k, jt, jf):
    return struct.pack("<HBBI", code, jt, jf, k)


def emit(fd, stage, payload):
    line = json.dumps({"stage": stage, **payload}) + "\n"
    os.write(fd, line.encode("utf-8"))


r_fd, w_fd = os.pipe()
pid = os.fork()

if pid == 0:
    os.close(r_fd)
    try:
        ns_before = {
            k: os.readlink(f"/proc/self/ns/{k}")
            for k in ("mnt", "uts", "ipc", "net")
        }
        emit(w_fd, "S0_START", {"pid": os.getpid(), "ns_before": ns_before})

        flags = CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWNET
        ctypes.set_errno(0)
        rc = libc.syscall(ctypes.c_long(SYS_unshare), ctypes.c_ulong(flags))
        err = ctypes.get_errno()
        ns_after = {
            k: os.readlink(f"/proc/self/ns/{k}")
            for k in ("mnt", "uts", "ipc", "net")
        }
        emit(
            w_fd,
            "S1_UNSHARE",
            {
                "rc": rc,
                "errno": err,
                "errname": errno.errorcode.get(err, "OK"),
                "ns_after": ns_after,
            },
        )

        jail = "/tmp/nested_jail"
        os.makedirs(f"{jail}/tmp", exist_ok=True)
        ctypes.set_errno(0)
        rc = libc.syscall(
            ctypes.c_long(SYS_mount),
            b"none",
            f"{jail}/tmp".encode(),
            b"tmpfs",
            ctypes.c_ulong(MS_NOSUID | MS_NODEV | MS_NOEXEC),
            b"size=8m",
        )
        err = ctypes.get_errno()
        emit(
            w_fd,
            "S2_MOUNT",
            {"rc": rc, "errno": err, "errname": errno.errorcode.get(err, "OK")},
        )

        os.chroot(jail)
        os.chdir("/")
        emit(w_fd, "S3_CHROOT", {"ls": os.listdir("/")})

        os.setgid(65534)
        os.setuid(65534)
        try:
            os.setuid(0)
            reesc = "ALLOWED"
        except OSError as e:
            reesc = f"{type(e).__name__}({e.errno})"
        emit(
            w_fd,
            "S4_SETUID",
            {
                "uid": os.getuid(),
                "euid": os.geteuid(),
                "gid": os.getgid(),
                "re_escalate": reesc,
            },
        )

        ctypes.set_errno(0)
        rc_nnp = libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
        err_nnp = ctypes.get_errno()

        insns = b"".join([
            bpf_stmt(BPF_LD | BPF_W | BPF_ABS, 0),
            bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, SYS_getpid, 0, 1),
            bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | 99),
            bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        ])
        insns_buf = ctypes.create_string_buffer(insns)
        prog = struct.pack("<HxxxxxxQ", 4, ctypes.addressof(insns_buf))
        prog_buf = ctypes.create_string_buffer(prog)

        ctypes.set_errno(0)
        rc_sc = libc.syscall(
            ctypes.c_long(SYS_seccomp),
            ctypes.c_ulong(SECCOMP_SET_MODE_FILTER),
            ctypes.c_ulong(0),
            ctypes.c_void_p(ctypes.addressof(prog_buf)),
        )
        err_sc = ctypes.get_errno()
        emit(
            w_fd,
            "S5_SECCOMP",
            {
                "nnp_rc": rc_nnp,
                "nnp_errno": err_nnp,
                "sc_rc": rc_sc,
                "sc_errno": err_sc,
                "sc_errname": errno.errorcode.get(err_sc, "OK"),
            },
        )

        ctypes.set_errno(0)
        rc_gp = libc.syscall(ctypes.c_long(SYS_getpid))
        err_gp = ctypes.get_errno()
        try:
            os.open("/etc/passwd", os.O_RDONLY)
            passwd_res = "ALLOWED"
        except OSError as e:
            passwd_res = f"{type(e).__name__}({e.errno})"

        emit(
            w_fd,
            "S6_VERIFY",
            {
                "filtered_getpid_rc": rc_gp,
                "filtered_getpid_errno": err_gp,
                "filtered_getpid_errname": errno.errorcode.get(err_gp, "OK"),
                "escape_passwd": passwd_res,
            },
        )
    except Exception as e:
        try:
            emit(w_fd, "ERROR", {"exc": repr(e)})
        except Exception:
            pass
    finally:
        os.close(w_fd)
        os._exit(0)
else:
    os.close(w_fd)
    poller = select.poll()
    poller.register(r_fd, select.POLLIN)
    chunks = []
    while True:
        events = poller.poll(3000)
        if not events:
            break
        data = os.read(r_fd, 65536)
        if not data:
            break
        chunks.append(data)
    os.close(r_fd)
    _, status = os.waitpid(pid, 0)
    raw = b"".join(chunks).decode("utf-8", errors="replace").splitlines()
    stages = [json.loads(line) for line in raw if line.strip()]
    print(
        json.dumps(
            {
                "boot_id": open("/proc/sys/kernel/random/boot_id").read().strip(),
                "wait_status": status,
                "stages": stages,
            },
            indent=2,
        )
    )
