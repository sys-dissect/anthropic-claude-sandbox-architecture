import json, os, stat, time
OUT = "/home/claude/probes2/out/06_devices.json"
def rd(p, n=65536):
    try:
        with open(p, "rb") as f: return f.read(n).decode("utf-8", "replace")
    except Exception as e: return f"<ERR:{type(e).__name__}:{e}>"
def lsdev():
    out = []
    for n in sorted(os.listdir("/dev")):
        p = "/dev/" + n
        try:
            st = os.lstat(p); m = st.st_mode
            t = "c" if stat.S_ISCHR(m) else "b" if stat.S_ISBLK(m) else "d" if stat.S_ISDIR(m) else "l" if stat.S_ISLNK(m) else "s" if stat.S_ISSOCK(m) else "p" if stat.S_ISFIFO(m) else "f"
            e = {"name": n, "type": t, "mode": oct(stat.S_IMODE(m))}
            if t in "cb": e["rdev"] = f"{os.major(st.st_rdev)}:{os.minor(st.st_rdev)}"
            if t == "l": e["target"] = os.readlink(p)
            out.append(e)
        except OSError as ex: out.append({"name": n, "err": ex.errno})
    return out
def lsdir(p):
    try: return sorted(os.listdir(p))
    except Exception as ex: return f"<ERR:{type(ex).__name__}:{ex}>"
virtio = lsdir("/sys/bus/virtio/devices")
res = {"ts_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "boot_id": rd("/proc/sys/kernel/random/boot_id").strip(),
       "dev_toplevel": lsdev(), "sys_bus_pci_devices": lsdir("/sys/bus/pci/devices"),
       "sys_bus_virtio_devices__extra": {d: rd(f"/sys/bus/virtio/devices/{d}/modalias").strip() for d in virtio} if isinstance(virtio, list) else virtio,
       "proc_modules_head": "\n".join(rd("/proc/modules").splitlines()[:30])}
json.dump(res, open(OUT, "w"), indent=1); print(json.dumps(res, indent=1))
