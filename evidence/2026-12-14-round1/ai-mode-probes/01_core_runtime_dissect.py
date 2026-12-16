import ctypes
import errno
import json
import mmap
import os
from pathlib import Path
import platform
import socket
import struct
import time


def read_text(path: str, max_bytes: int = 65536) -> str:
  try:
    with open(path, "rb") as f:
      return f.read(max_bytes).decode("utf-8", errors="replace").strip()
  except Exception as e:
    return f"<ERR:{type(e).__name__}:{e}>"


def p01_kernel_and_syscalls() -> dict:
  status_map = {}
  for line in read_text("/proc/self/status").splitlines():
    if ":" in line:
      k, v = line.split(":", 1)
      if k in {
          "Name",
          "Pid",
          "PPid",
          "Uid",
          "Gid",
          "Threads",
          "CapPrm",
          "CapEff",
          "Seccomp",
          "NoNewPrivs",
      }:
        status_map[k] = v.strip()

  syscall_probe = {}
  if platform.machine() == "x86_64":
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    for name, nr in [
        ("perf_event_open", 298),
        ("bpf", 321),
        ("io_uring_setup", 425),
    ]:
      ctypes.set_errno(0)
      ret = libc.syscall(ctypes.c_long(nr), 0, 0, 0, 0, 0)
      err = ctypes.get_errno()
      syscall_probe[name] = {
          "nr": nr,
          "ret": ret,
          "errno": err,
          "errname": errno.errorcode.get(err, "UNKNOWN"),
      }

  mem = {}
  for line in read_text("/proc/meminfo").splitlines()[:6]:
    if ":" in line:
      k, v = line.split(":", 1)
      mem[k.strip()] = v.strip()

  return {
      "proc_version": read_text("/proc/version"),
      "uname": platform.uname()._asdict(),
      "os_release": read_text("/etc/os-release"),
      "cgroup": read_text("/proc/self/cgroup"),
      "status": status_map,
      "meminfo_head": mem,
      "cpu_count": os.cpu_count(),
      "syscall_boundary": syscall_probe,
  }


def p02_pid1_and_entrypoint() -> dict:
  procs = []
  zombies = 0
  for entry in sorted(os.listdir("/proc")):
    if entry.isdigit():
      st = read_text(f"/proc/{entry}/status", 4096)
      state, name = "", ""
      for line in st.splitlines():
        if line.startswith("Name:"):
          name = line.split(":", 1)[1].strip()
        elif line.startswith("State:"):
          state = line.split(":", 1)[1].strip()
      if state.startswith("Z"):
        zombies += 1
      cmdline = (
          read_text(f"/proc/{entry}/cmdline", 1024).replace("\x00", " ").strip()
      )
      procs.append({
          "pid": int(entry),
          "name": name,
          "state": state,
          "cmdline": cmdline,
      })

  ep_path = Path("/usr/bin/entry/entry_point")
  ep_info = {"exists": ep_path.exists()}
  if ep_path.exists():
    st = ep_path.stat()
    ep_info["size_bytes"] = st.st_size
    ep_info["mode"] = oct(st.st_mode)
    with open(ep_path, "rb") as f:
      magic = f.read(64)
      if magic[:2] == b"#!":
        ep_info["format"] = "script"
        ep_info["shebang"] = magic.splitlines()[0].decode("utf-8", "replace")
  return {
      "process_count": len(procs),
      "zombie_count": zombies,
      "processes": procs[:25],
      "entry_point": ep_info,
  }


def p03_ipc_fds_and_env() -> dict:
  fds = {}
  for target in ["/proc/1/fd", "/proc/self/fd"]:
    mapping = {}
    for fd in sorted(
        os.listdir(target), key=lambda x: int(x) if x.isdigit() else 999
    ):
      try:
        mapping[fd] = os.readlink(f"{target}/{fd}")
      except OSError as e:
        mapping[fd] = f"<ERR:{e.errno}>"
    fds[target] = mapping

  safe_prefixes = (
      "BORG_",
      "PYTHON",
      "PATH",
      "HOME",
      "LANG",
      "SANDBOX",
      "HOSTNAME",
      "TERM",
      "MPL",
  )
  env_keys = {
      k: (
          v
          if k.startswith(safe_prefixes)
          else "<REDACTED_LEN:%d>" % len(v)
      )
      for k, v in os.environ.items()
  }
  return {
      "fd_table": fds,
      "environ_plumbing": env_keys,
      "proc_net_tcp": read_text("/proc/net/tcp"),
      "proc_net_unix": read_text("/proc/net/unix", 8192),
  }


def p04_storage_and_vfs_bench() -> dict:
  mounts = read_text("/proc/mounts").splitlines()
  bench = {}
  for base, label in [("/tmp", "tmpfs"), ("/", "rootfs"), (os.getcwd(), "cwd")]:
    p = Path(base)
    t0 = time.perf_counter_ns()
    for _ in range(500):
      os.stat(base)
    stat_us = (time.perf_counter_ns() - t0) / 500 / 1e3

    probe_file = p / f".sys_dissect_vfs_probe_{os.getpid()}"
    try:
      payload = b"A" * 4096
      t1 = time.perf_counter_ns()
      with open(probe_file, "wb") as f:
        f.write(payload)
        f.flush()
      with open(probe_file, "rb") as f:
        _ = f.read()
      rw_us = (time.perf_counter_ns() - t1) / 1e3
    except Exception:
      rw_us = -1.0
    finally:
      probe_file.unlink(missing_ok=True)
    bench[f"{label}({base})"] = {
        "stat_avg_us": round(stat_us, 2),
        "rw_4kb_us": round(rw_us, 2),
    }
  return {"cwd": os.getcwd(), "mounts": mounts, "vfs_microbench": bench}


def p05_network_posture() -> dict:
  loopback_matrix = {}
  for addr in ["127.0.0.1", "127.0.0.2"]:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
      s.bind((addr, 0))
      port = s.getsockname()[1]
      s.listen(1)
      loopback_matrix[addr] = {"bind_ok": True, "ephemeral_port": port}
    except OSError as e:
      loopback_matrix[addr] = {"bind_ok": False, "errno": e.errno, "err": str(e)}
    finally:
      s.close()

  p8888 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
  p8888.settimeout(0.05)
  rc_8888 = p8888.connect_ex(("127.0.0.1", 8888))
  p8888.close()

  return {
      "net_dev": read_text("/proc/net/dev"),
      "net_route": read_text("/proc/net/route"),
      "loopback_bind_matrix": loopback_matrix,
      "localhost_8888_connect_ex": {
          "errno": rc_8888,
          "meaning": errno.errorcode.get(rc_8888, "OK" if rc_8888 == 0 else "UNKNOWN"),
      },
  }


def p06_dpkg_and_compute_bench() -> dict:
  dpkg_status = read_text("/var/lib/dpkg/status", max_bytes=4_000_000)
  pkg_count = sum(
      1 for line in dpkg_status.splitlines() if line.startswith("Package: ")
  )
  has_tools = {
      tool: Path(f"/usr/bin/{tool}").exists()
      for tool in ["gdb", "objdump", "strace", "curl", "git", "gcc"]
  }

  n, steps = 2000, 200
  grid = [float(i % 17) for i in range(n)]
  nxt = [0.0] * n
  t0 = time.perf_counter()
  for _ in range(steps):
    for i in range(1, n - 1):
      nxt[i] = 0.25 * (grid[i - 1] + 2.0 * grid[i] + grid[i + 1])
    grid, nxt = nxt, grid
  dt = time.perf_counter() - t0
  mlups = ((n - 2) * steps) / dt / 1e6

  return {
      "dpkg_installed_count": pkg_count,
      "binary_presence": has_tools,
      "python_jacobi_mlups": round(mlups, 4),
      "elapsed_sec": round(dt, 4),
  }


if __name__ == "__main__":
  print(
      json.dumps(
          {
              "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
              "P01_kernel_sentry": p01_kernel_and_syscalls(),
              "P02_pid1_entrypoint": p02_pid1_and_entrypoint(),
              "P03_ipc_fds_env": p03_ipc_fds_and_env(),
              "P04_storage_vfs": p04_storage_and_vfs_bench(),
              "P05_network_posture": p05_network_posture(),
              "P06_packages_compute": p06_dpkg_and_compute_bench(),
          },
          indent=2,
      )
  )
