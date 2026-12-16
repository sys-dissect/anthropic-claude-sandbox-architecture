import ctypes, errno, json, os, struct, time
OUT = "/home/claude/probes2/out/02_seccomp_kill.json"
libc = ctypes.CDLL(None, use_errno=True); libc.syscall.restype = ctypes.c_long; libc.prctl.restype = ctypes.c_int
NULL = ctypes.c_void_p(None); L = ctypes.c_long
def sc(op): return lambda: libc.syscall(L(317), L(op), L(0), NULL)
def pr(mode): return lambda: libc.prctl(ctypes.c_int(22), ctypes.c_ulong(mode), NULL, ctypes.c_ulong(0), ctypes.c_ulong(0))
VARIANTS = [("control: getpid()", lambda: libc.syscall(L(39))),
            ("seccomp(0,0,NULL)", sc(0)), ("seccomp(1,0,NULL)", sc(1)), ("seccomp(2,0,NULL)", sc(2)),
            ("prctl(PR_SET_SECCOMP,2,NULL)", pr(2)), ("extra: prctl(PR_SET_SECCOMP,1,NULL)", pr(1))]
def status_line():
    return [l.strip() for l in open("/proc/self/status") if l.startswith("Seccomp:")][0]
def run(label, fn):
    r, w = os.pipe(); pid = os.fork()
    if pid == 0:
        os.close(r); ctypes.set_errno(0)
        rc = fn(); e = ctypes.get_errno()
        os.write(w, b"R"); os.write(w, struct.pack("<qi", rc, e))   # marker + rc/errno, only read/write used after the call
        libc.syscall(L(60), L(0))                                   # raw exit(2) syscall, not exit_group
        os._exit(77)
    os.close(w); t_end = time.time() + 5; st = None
    while time.time() < t_end:
        p, s = os.waitpid(pid, os.WNOHANG)
        if p: st = s; break
        time.sleep(0.005)
    timed_out = st is None
    if timed_out: os.kill(pid, 9); _, st = os.waitpid(pid, 0)
    data = b""
    while True:
        ch = os.read(r, 64)
        if not ch: break
        data += ch
    os.close(r)
    out = {"label": label, "timed_out": timed_out, "survived_call_and_wrote_marker": data[:1] == b"R"}
    if len(data) >= 13:
        rc, e = struct.unpack("<qi", data[1:13]); out.update(rc=rc, errno=e, errname=errno.errorcode.get(e, "OK" if e == 0 else "UNKNOWN"))
    if os.WIFSIGNALED(st): out["killed_by_signal"] = os.WTERMSIG(st)
    elif os.WIFEXITED(st): out["exit_code"] = os.WEXITSTATUS(st)
    else: out["raw_wait_status"] = st
    return out
res = {"ts_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "boot_id": open("/proc/sys/kernel/random/boot_id").read().strip(),
       "parent_seccomp_before": status_line(), "variants": [run(l, f) for l, f in VARIANTS], "parent_seccomp_after": status_line()}
json.dump(res, open(OUT, "w"), indent=1); print(json.dumps(res, indent=1))
