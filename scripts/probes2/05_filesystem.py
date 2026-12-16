import collections, json, os, time
OUT = "/home/claude/probes2/out/05_filesystem.json"
def rd(p, n=262144):
    try:
        with open(p, "rb") as f: return f.read(n).decode("utf-8", "replace")
    except Exception as e: return f"<ERR:{type(e).__name__}:{e}>"
rows = [dict(zip(("src", "mp", "fstype", "opts"), l.split()[:4])) for l in rd("/proc/mounts").splitlines() if l.strip()]
types = collections.Counter(r["fstype"] for r in rows)
detect = {k: any(r["fstype"] == k for r in rows) for k in ("overlay", "9p", "virtiofs", "tmpfs", "squashfs", "ext4", "fuse.rclone", "cgroup", "cgroup2")}
detect["any_fuse"] = any(r["fstype"].startswith("fuse") for r in rows)
def lsdir(p, cap=200):
    try:
        out = []
        for e in sorted(os.scandir(p), key=lambda x: x.name)[:cap]:
            out.append({"name": e.name, "type": "l" if e.is_symlink() else "d" if e.is_dir(follow_symlinks=False) else "f"})
        return out
    except Exception as ex: return f"<ERR:{type(ex).__name__}:{ex}>"
def sv(p):
    try:
        s = os.statvfs(p); return {"bsize": s.f_bsize, "frsize": s.f_frsize, "blocks": s.f_blocks, "bfree": s.f_bfree, "bavail": s.f_bavail, "files": s.f_files, "ffree": s.f_ffree, "namemax": s.f_namemax, "flag": s.f_flag}
    except Exception as ex: return f"<ERR:{type(ex).__name__}:{ex}>"
home = os.path.expanduser("~")
ls_targets = ["/", home, "/home", "/home/claude", "/workspace", os.path.join(home, "workspace"), "/mnt", "/mnt/user-data"]
res = {"ts_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "boot_id": rd("/proc/sys/kernel/random/boot_id").strip(),
       "mount_table": rows, "fstype_counts": dict(types), "detected_fstypes_present": detect,
       "ls": {p: (lsdir(p) if os.path.exists(p) else "<does not exist>") for p in dict.fromkeys(ls_targets)},
       "statvfs_per_mountpoint": {r["mp"]: sv(r["mp"]) for r in rows}}
json.dump(res, open(OUT, "w"), indent=1); print(json.dumps(res, indent=1))
