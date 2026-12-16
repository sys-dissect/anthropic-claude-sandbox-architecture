import json, os, select, time
OUT = "/home/claude/probes2/out/04_resources.json"
def rd(p, n=65536):
    try:
        with open(p, "rb") as f: return f.read(n).decode("utf-8", "replace")
    except Exception as e: return f"<ERR:{type(e).__name__}:{e}>"
def cgroup():
    paths = {}
    for line in rd("/proc/self/cgroup").splitlines():
        p = line.split(":", 2)
        if len(p) == 3 and p[1]: paths[p[1]] = p[2]
    files = {}
    spec = {"cpu": ["cpu.cfs_quota_us", "cpu.cfs_period_us", "cpu.shares"], "cpuset": ["cpuset.cpus", "cpuset.mems"],
            "memory": ["memory.limit_in_bytes", "memory.usage_in_bytes", "memory.max_usage_in_bytes", "memory.memsw.limit_in_bytes", "memory.soft_limit_in_bytes"],
            "pids": ["pids.max", "pids.current"]}
    for ctl, names in spec.items():
        own = f"/sys/fs/cgroup/{ctl}{paths.get(ctl, '/')}"
        for base in dict.fromkeys([own.rstrip("/") or own, f"/sys/fs/cgroup/{ctl}"]):
            for n in names: files[f"{base}/{n}"] = rd(f"{base}/{n}").strip()
    for base in ("/sys/fs/cgroup", "/sys/fs/cgroup/unified"):
        for n in ("cpu.max", "memory.max", "memory.high", "pids.max"): files[f"{base}/{n}"] = rd(f"{base}/{n}").strip()
    return {"proc_self_cgroup": rd("/proc/self/cgroup").strip(), "files": files, "sched_getaffinity": sorted(os.sched_getaffinity(0)), "os_cpu_count": os.cpu_count()}
def work(n=2_000_000):
    x = 1
    for i in range(1, n): x = (x * 1664525 + i) & 0xFFFFFFFF
    return x
def fork_scaling():
    ts = []
    for _ in range(3):
        t0 = time.perf_counter(); work(); ts.append(time.perf_counter() - t0)
    t1 = min(ts); out = {"serial_min_s": round(t1, 4), "runs": {}}
    for n in (1, 2, 4):
        t0 = time.perf_counter(); pids = []
        for _ in range(n):
            pid = os.fork()
            if pid == 0: work(); os._exit(0)
            pids.append(pid)
        for p in pids: os.waitpid(p, 0)
        el = time.perf_counter() - t0; out["runs"][str(n)] = {"elapsed_s": round(el, 4), "effective_parallelism": round(n * t1 / el, 3)}
    return out
def meminfo():
    d = {}
    for l in rd("/proc/meminfo").splitlines():
        k, _, v = l.partition(":")
        if k in ("MemTotal", "MemFree", "MemAvailable", "SwapTotal", "SwapFree", "Committed_AS", "CommitLimit"): d[k] = v.strip()
    return d
def kmsg_oom():
    out = []
    try:
        fd = os.open("/dev/kmsg", os.O_RDONLY | os.O_NONBLOCK)
    except Exception as e: return f"<ERR:{e}>"
    try:
        for _ in range(20000):
            try: rec = os.read(fd, 8192)
            except BlockingIOError: break
            except OSError: continue
            s = rec.decode("utf-8", "replace")
            if any(k in s for k in ("Out of memory", "oom-kill", "Killed process", "oom_reaper", "Memory cgroup out")): out.append(s.split(";", 1)[-1].strip()[:220])
    finally: os.close(fd)
    return out[-10:]
def mem_test(step_mib=512, max_mib=8192, timeout=150):
    r, w = os.pipe(); pid = os.fork()
    if pid == 0:
        os.close(r)
        try: open("/proc/self/oom_score_adj", "w").write("1000"); adj = True
        except Exception: adj = False
        os.write(w, f"adj {adj}\n".encode()); hold = []; total = 0
        while total < max_mib:
            hold.append(os.urandom(step_mib * 1024 * 1024)); total += step_mib
            os.write(w, f"{total}\n".encode())
        os.write(w, b"done\n"); os._exit(0)
    os.close(w); t0 = time.time(); buf = b""; st = None; marks = []
    while time.time() - t0 < timeout:
        rl, _, _ = select.select([r], [], [], 1.0)
        if rl:
            ch = os.read(r, 4096)
            if ch: buf += ch; marks.append(round(time.time() - t0, 2))
        p, s = os.waitpid(pid, os.WNOHANG)
        if p: st = s; break
    timed_out = st is None
    if timed_out: os.kill(pid, 9); _, st = os.waitpid(pid, 0)
    while True:
        ch = os.read(r, 4096)
        if not ch: break
        buf += ch
    os.close(r)
    lines = buf.decode().split(); steps = [int(x) for x in lines if x.isdigit()]
    term = {"killed_by_signal": os.WTERMSIG(st)} if os.WIFSIGNALED(st) else {"exit_code": os.WEXITSTATUS(st)}
    return {"step_mib": step_mib, "cap_mib": max_mib, "child_set_oom_score_adj_1000": "adj True" in lines[:2] or ("adj" in lines and "True" in lines[:3]),
            "last_step_completed_mib": steps[-1] if steps else 0, "reached_cap_without_kill": bool(steps and steps[-1] >= max_mib), "timed_out": timed_out,
            "child_termination": term, "elapsed_s": round(time.time() - t0, 2)}
def disk():
    out = {}
    for p in ("/", "/tmp", "/home/claude", "/mnt/user-data/outputs"):
        try:
            s = os.statvfs(p); out[p] = {"total_gb": round(s.f_blocks * s.f_frsize / 1e9, 2), "free_gb": round(s.f_bfree * s.f_frsize / 1e9, 2), "avail_to_nonroot_gb": round(s.f_bavail * s.f_frsize / 1e9, 2)}
        except Exception as e: out[p] = f"<ERR:{e}>"
    path = "/tmp/.disk_write_probe"; chunk = b"\xA5" * (4 * 1024 * 1024); n = 32
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600); t0 = time.perf_counter()
    for _ in range(n): os.write(fd, chunk)
    t_w = time.perf_counter() - t0; os.fsync(fd); t_s = time.perf_counter() - t0; os.close(fd); os.unlink(path)
    mb = n * 4 * 1.048576
    out["write_128MiB_to_/tmp"] = {"write_s": round(t_w, 3), "write_plus_fsync_s": round(t_s, 3), "MB_per_s_incl_fsync": round(mb / t_s, 1)}
    return out
res = {"ts_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "boot_id": rd("/proc/sys/kernel/random/boot_id", 4096).strip(),
       "cgroup": cgroup(), "overcommit_memory": rd("/proc/sys/vm/overcommit_memory").strip(), "proc_swaps": rd("/proc/swaps").strip(),
       "meminfo_before": meminfo(), "fork_scaling": fork_scaling(), "disk": disk()}
json.dump(res, open(OUT, "w"), indent=1)   # partial result saved before the OOM test
res["memory_oom_test"] = mem_test(); res["meminfo_after"] = meminfo(); res["kmsg_oom_lines"] = kmsg_oom()
json.dump(res, open(OUT, "w"), indent=1); print(json.dumps(res, indent=1))
