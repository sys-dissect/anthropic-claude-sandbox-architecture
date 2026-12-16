import importlib.metadata as md, json, os, platform, shutil, subprocess, sys, time
OUT = "/home/claude/probes2/out/07_identity.json"
roots_at_start = sorted({m.split(".")[0] for m in sys.modules})
def rd(p, n=8_000_000):
    try:
        with open(p, "rb") as f: return f.read(n).decode("utf-8", "replace")
    except Exception as e: return f"<ERR:{type(e).__name__}:{e}>"
def first_line(cmd):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=15); return ((r.stdout or r.stderr).strip().splitlines() or [""])[0]
    except Exception as e: return f"<ERR:{type(e).__name__}>"
total = installed = 0; status = None
for line in rd("/var/lib/dpkg/status").splitlines():
    if line.startswith("Package: "): total += 1
    elif line.startswith("Status: ") and "install ok installed" in line: installed += 1
pip_dists = sum(1 for d in md.distributions() if d.metadata.get("Name"))
pip_cli = first_line(["pip", "--version"])
pip_list_n = None
try:
    r = subprocess.run(["pip", "list", "--format=freeze"], capture_output=True, text=True, timeout=60); pip_list_n = len([l for l in r.stdout.splitlines() if "==" in l])
except Exception: pass
osr = dict(l.split("=", 1) for l in rd("/etc/os-release").splitlines() if "=" in l)
ref = {"python_pkgs": 168, "preimported_toplevel_modules": 157, "dpkg_entries": 726, "distro": "Debian 12"}
res = {"ts_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "boot_id": rd("/proc/sys/kernel/random/boot_id", 4096).strip(),
       "python": {"version": sys.version, "implementation": platform.python_implementation(), "executable": sys.executable},
       "pip": {"cli": pip_cli, "importlib_metadata_dist_count": pip_dists, "pip_list_freeze_count": pip_list_n},
       "dpkg": {"package_entries_in_status": total, "status_install_ok_installed": installed},
       "os_release": {k: osr.get(k, "").strip('"') for k in ("PRETTY_NAME", "ID", "VERSION_ID", "VERSION_CODENAME")},
       "toplevel_module_roots_in_fresh_interpreter": len(roots_at_start),
       "tools": {t: {"path": shutil.which(t), "version_line": first_line([t, "--version"]) if shutil.which(t) else None} for t in ("gcc", "node", "git", "curl", "npm", "pip")},
       "reference_from_archive_README_AI_Mode": ref,
       "diff_here_minus_reference": {"python_pkgs": pip_dists - ref["python_pkgs"], "dpkg_entries": total - ref["dpkg_entries"], "toplevel_modules": len(roots_at_start) - ref["preimported_toplevel_modules"]}}
json.dump(res, open(OUT, "w"), indent=1); print(json.dumps(res, indent=1))
