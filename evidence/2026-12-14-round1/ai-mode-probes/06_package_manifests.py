import importlib.metadata as md
import os
import sys

pkgs = sorted(
    f"{d.metadata['Name']}=={d.version}"
    for d in md.distributions()
    if d.metadata.get("Name")
)
roots = sorted({m.split(".")[0] for m in sys.modules.keys()})

dpkg_entries = []
cur_pkg = None
with open("/var/lib/dpkg/status", encoding="utf-8", errors="replace") as f:
  for line in f:
    if line.startswith("Package: "):
      cur_pkg = line.split(":", 1)[1].strip()
    elif line.startswith("Version: ") and cur_pkg:
      dpkg_entries.append(f"{cur_pkg}={line.split(':', 1)[1].strip()}")
      cur_pkg = None

print(f"PYTHON_PKGS_COUNT: {len(pkgs)}")
print("PYTHON_PKGS: " + " ".join(pkgs))
print(f"TOP_LEVEL_MODULES_COUNT: {len(roots)}")
print("TOP_LEVEL_MODULES: " + " ".join(roots))
print(f"DPKG_COUNT: {len(dpkg_entries)}")
print("DPKG_PKGS: " + " ".join(sorted(dpkg_entries)))
