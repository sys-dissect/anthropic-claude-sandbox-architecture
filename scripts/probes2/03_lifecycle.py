import json, os, time
OUT = "/home/claude/probes2/out/03_lifecycle_%s.json" % time.strftime("%H%M%S")
def rd(p, n=65536):
    try:
        with open(p, "rb") as f: return f.read(n).decode("utf-8", "replace")
    except Exception as e: return f"<ERR:{type(e).__name__}:{e}>"
boot_id = rd("/proc/sys/kernel/random/boot_id").strip()
clk = {"time.time": time.time(), "CLOCK_REALTIME": time.clock_gettime(time.CLOCK_REALTIME), "CLOCK_MONOTONIC": time.clock_gettime(time.CLOCK_MONOTONIC),
       "CLOCK_MONOTONIC_RAW": time.clock_gettime(time.CLOCK_MONOTONIC_RAW), "CLOCK_BOOTTIME": time.clock_gettime(time.CLOCK_BOOTTIME)}
btime = next((int(l.split()[1]) for l in rd("/proc/stat").splitlines() if l.startswith("btime")), None)
up = rd("/proc/uptime").split()
derived = {"boottime_minus_monotonic_s": round(clk["CLOCK_BOOTTIME"] - clk["CLOCK_MONOTONIC"], 6),
           "wall_minus_boottime_epoch_est_of_boot": round(clk["CLOCK_REALTIME"] - clk["CLOCK_BOOTTIME"], 3), "proc_stat_btime": btime,
           "proc_uptime_s": float(up[0]), "boottime_minus_proc_uptime_s": round(clk["CLOCK_BOOTTIME"] - float(up[0]), 3)}
mounts = [l.split() for l in rd("/proc/mounts").splitlines()]
def fs_of(path):
    path = os.path.realpath(path); best = None
    for m in mounts:
        mp = m[1]
        if path == mp or path.startswith(mp.rstrip("/") + "/"):
            if best is None or len(mp) > len(best[1]): best = m
    return {"mountpoint": best[1], "fstype": best[2], "src": best[0]} if best else None
dirs = {"tmp": "/tmp", "home": os.path.expanduser("~"), "cwd": os.getcwd(), "var_tmp": "/var/tmp", "dev_shm": "/dev/shm"}
markers = {}
for tag, d in dirs.items():
    p = os.path.join(d, ".lifecycle_marker.json"); e = {"dir": d, "path": p, "fs": fs_of(d)}
    if os.path.exists(p):
        try:
            prev = json.load(open(p)); e.update(status="FOUND_FROM_EARLIER_RUN", previous=prev, age_s=round(time.time() - prev["written_epoch"], 1), same_boot_id=(prev["boot_id"] == boot_id))
        except Exception as ex: e.update(status="FOUND_UNREADABLE", err=repr(ex))
    else:
        try: json.dump({"boot_id": boot_id, "written_epoch": time.time(), "writer_pid": os.getpid()}, open(p, "w")); e["status"] = "WROTE_NEW"
        except Exception as ex: e.update(status="WRITE_FAILED", err=repr(ex))
    markers[tag] = e
def ls(d, cap=60):
    out = []
    try:
        for n in sorted(os.listdir(d))[:cap]:
            try: st = os.lstat(os.path.join(d, n)); out.append({"name": n, "mtime_epoch": int(st.st_mtime), "isdir": os.path.isdir(os.path.join(d, n))})
            except OSError as ex: out.append({"name": n, "err": ex.errno})
    except Exception as ex: return f"<ERR:{ex}>"
    return out
res = {"ts_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "boot_id": boot_id, "clocks": clk, "derived": derived, "markers": markers,
       "toplevel_listing": {"/tmp": ls("/tmp"), "home": ls(dirs["home"]), "cwd": ls(dirs["cwd"])}}
json.dump(res, open(OUT, "w"), indent=1); print(json.dumps(res, indent=1))
