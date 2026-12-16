import ctypes
import errno
import json
import os
import struct

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long


def run_in_fork(fn):
  r_fd, w_fd = os.pipe()
  pid = os.fork()
  if pid == 0:
    os.close(r_fd)
    try:
      out = fn()
    except Exception as e:
      out = {"exc": repr(e)}
    os.write(w_fd, json.dumps(out).encode())
    os.close(w_fd)
    os._exit(0)
  else:
    os.close(w_fd)
    data = os.read(r_fd, 65536)
    os.close(r_fd)
    _, st = os.waitpid(pid, 0)
    res = json.loads(data.decode()) if data else {"empty": True}
    res["wait_status"] = st
    return res


def test_single_unshare(ns_name, flag):
  def child():
    before = os.readlink(f"/proc/self/ns/{ns_name}")
    ctypes.set_errno(0)
    rc = libc.syscall(ctypes.c_long(272), ctypes.c_ulong(flag))
    err = ctypes.get_errno()
    after = os.readlink(f"/proc/self/ns/{ns_name}")
    return {
        "rc": rc,
        "errno": err,
        "errname": errno.errorcode.get(err, "OK"),
        "before": before,
        "after": after,
    }

  return run_in_fork(child)


def test_seccomp_bpf():
  def child():
    rc_nnp = libc.prctl(38, 1, 0, 0, 0)
    # Return errno 99 (EADDRNOTAVAIL) on SYS_getpid (39), allow everything else
    insns = b"".join([
        struct.pack("<HBBI", 0x20, 0, 0, 0),
        struct.pack("<HBBI", 0x15, 0, 1, 39),
        struct.pack("<HBBI", 0x06, 0, 0, 0x00050000 | 99),
        struct.pack("<HBBI", 0x06, 0, 0, 0x7FFF0000),
    ])
    buf = ctypes.create_string_buffer(insns)
    prog = struct.pack("<HxxxxxxQ", 4, ctypes.addressof(buf))
    prog_buf = ctypes.create_string_buffer(prog)

    ctypes.set_errno(0)
    rc_sc = libc.syscall(
        ctypes.c_long(317),
        ctypes.c_ulong(1),
        ctypes.c_ulong(0),
        ctypes.c_void_p(ctypes.addressof(prog_buf)),
    )
    err_sc = ctypes.get_errno()

    ctypes.set_errno(0)
    rc_gp = libc.syscall(ctypes.c_long(39))
    err_gp = ctypes.get_errno()

    seccomp_line = [
        l.strip()
        for l in open("/proc/self/status")
        if l.startswith("Seccomp:")
    ][0]
    return {
        "nnp_rc": rc_nnp,
        "seccomp_rc": rc_sc,
        "seccomp_errno": err_sc,
        "seccomp_status": seccomp_line,
        "filtered_getpid_rc": rc_gp,
        "filtered_getpid_errno": err_gp,
        "filtered_getpid_errname": errno.errorcode.get(err_gp, "OK"),
    }

  return run_in_fork(child)


if __name__ == "__main__":
  ns_flags = {
      "mnt": 0x00020000,
      "uts": 0x04000000,
      "ipc": 0x08000000,
      "user": 0x10000000,
      "pid": 0x20000000,
      "net": 0x40000000,
  }
  print(
      json.dumps(
          {
              "boot_id": open("/proc/sys/kernel/random/boot_id").read().strip(),
              "single_unshare": {
                  k: test_single_unshare(k, v) for k, v in ns_flags.items()
              },
              "seccomp_bpf": test_seccomp_bpf(),
          },
          indent=2,
      )
  )
