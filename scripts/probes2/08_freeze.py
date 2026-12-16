import json, os, sys, time
BASE = "/home/claude/probes2/out"; LOG = f"{BASE}/08_freeze_log.jsonl"; PIDF = f"{BASE}/08_freeze.pid"
def sample(i):
    return {"i": i, "wall": time.time(), "mono": time.monotonic(), "boot": time.clock_gettime(time.CLOCK_BOOTTIME)}
def start():
    pid = os.fork()
    if pid:
        os.waitpid(pid, 0); time.sleep(0.6)
        print(json.dumps({"mode": "start", "pid_file": PIDF, "pid": open(PIDF).read().strip(), "log": LOG, "log_bytes_after_0.6s": os.path.getsize(LOG)}, indent=1)); return
    os.setsid()
    if os.fork(): os._exit(0)
    fd = os.open("/dev/null", os.O_RDWR); [os.dup2(fd, n) for n in (0, 1, 2)]
    open(PIDF, "w").write(str(os.getpid()))
    with open(LOG, "a", buffering=1) as f:
        f.write(json.dumps({"event": "start", "pid": os.getpid(), "boot_id": open("/proc/sys/kernel/random/boot_id").read().strip(), **sample(0)}) + "\n")
        i = 0
        while True:
            i += 1; f.write(json.dumps(sample(i)) + "\n"); time.sleep(1.0)
def report():
    rows = [json.loads(l) for l in open(LOG) if l.strip()]
    start_ev = rows[0]; s = [r for r in rows if "i" in r and "event" not in r]
    gaps = []
    for a, b in zip(s, s[1:]):
        gaps.append({"i": b["i"], "d_wall": round(b["wall"] - a["wall"], 4), "d_mono": round(b["mono"] - a["mono"], 4), "d_boot": round(b["boot"] - a["boot"], 4)})
    pid = int(open(PIDF).read()); alive = os.path.exists(f"/proc/{pid}")
    top = sorted(gaps, key=lambda g: -max(g["d_wall"], g["d_mono"], g["d_boot"]))[:5]
    now = time.time()
    out = {"mode": "report", "logger_pid": pid, "logger_alive_now": alive, "logger_boot_id": start_ev.get("boot_id"), "this_boot_id": open("/proc/sys/kernel/random/boot_id").read().strip(),
           "samples": len(s), "first_wall": s[0]["wall"] if s else None, "last_wall": s[-1]["wall"] if s else None,
           "log_span_wall_s": round(s[-1]["wall"] - s[0]["wall"], 3) if s else None, "seconds_since_last_sample": round(now - s[-1]["wall"], 3) if s else None,
           "max_gap_s": {"wall": max((g["d_wall"] for g in gaps), default=None), "monotonic": max((g["d_mono"] for g in gaps), default=None), "boottime": max((g["d_boot"] for g in gaps), default=None)},
           "gaps_over_1.5s": sum(1 for g in gaps if max(g["d_wall"], g["d_mono"], g["d_boot"]) > 1.5), "top5_gaps": top,
           "boottime_minus_monotonic_drift_first_to_last_s": round((s[-1]["boot"] - s[-1]["mono"]) - (s[0]["boot"] - s[0]["mono"]), 6) if s else None,
           "wall_minus_monotonic_drift_first_to_last_s": round((s[-1]["wall"] - s[-1]["mono"]) - (s[0]["wall"] - s[0]["mono"]), 6) if s else None}
    json.dump(out, open(f"{BASE}/08_freeze_report_{time.strftime('%H%M%S')}.json", "w"), indent=1); print(json.dumps(out, indent=1))
if __name__ == "__main__":
    (start if len(sys.argv) < 2 or sys.argv[1] == "start" else report)()
