import ctypes
import errno
import json
import os
import socket
import time


def read_text(path):
  try:
    with open(path, "rb") as f:
      return f.read().decode("utf-8", errors="replace").strip()
  except Exception as e:
    return f"<ERR:{e}>"


def get_threads():
  out = []
  for tid in sorted(os.listdir("/proc/1/task"), key=int):
    st = {}
    for line in read_text(f"/proc/1/task/{tid}/status").splitlines():
      if ":" in line:
        k, v = line.split(":", 1)
        if k in {"State", "voluntary_ctxt_switches", "nonvoluntary_ctxt_switches"}:
          st[k] = v.strip()
    out.append({"tid": int(tid), "comm": read_text(f"/proc/1/task/{tid}/comm"), **st})
  return out


def bench_cpu_fork():
  def work():
    x = 1
    for i in range(1, 2_500_001):
      x = (x * 1664525 + i) & 0xFFFFFFFF
    return x

  t0 = time.perf_counter()
  work()
  t1 = time.perf_counter() - t0

  t2 = time.perf_counter()
  pids = []
  for _ in range(8):
    pid = os.fork()
    if pid == 0:
      work()
      os._exit(0)
    pids.append(pid)
  for pid in pids:
    os.waitpid(pid, 0)
  t8 = time.perf_counter() - t2
  return {
      "t_1core_sec": round(t1, 4),
      "t_8fork_sec": round(t8, 4),
      "effective_cores": round((t1 * 8) / t8, 3),
  }



def probe_isolated(nr, timeout=3.0):  # ENV ADAPTATION: one child per syscall, original args (0,0,0,0,0)
  r, w = os.pipe()
  pid = os.fork()
  if pid == 0:
    os.close(r)
    ctypes.set_errno(0)
    rc = libc.syscall(ctypes.c_long(nr), 0, 0, 0, 0, 0)
    err = ctypes.get_errno()
    os.write(w, json.dumps({"rc": rc, "errno": err}).encode())
    os._exit(0)
  os.close(w)
  t_end = time.time() + timeout
  term = None
  while time.time() < t_end:
    p, st = os.waitpid(pid, os.WNOHANG)
    if p:
      if os.WIFSIGNALED(st):
        term = {"killed_by_signal": os.WTERMSIG(st)}
      elif os.WIFSTOPPED(st):
        term = {"stopped_by_signal": os.WSTOPSIG(st)}
        os.kill(pid, 9); os.waitpid(pid, 0)
      else:
        term = {"exit_code": os.WEXITSTATUS(st)}
      break
    time.sleep(0.01)
  else:
    os.kill(pid, 9); os.waitpid(pid, 0)
    term = {"timeout_killed": True}
  data = os.read(r, 4096); os.close(r)
  res = json.loads(data.decode()) if data else {"no_result_from_child": True}
  res.update(term)
  return res

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long

if __name__ == "__main__":
  syscalls = {}
  for name, nr in [
      ("ptrace", 101), ("syslog", 103), ("pivot_root", 155), ("mount", 165),
      ("unshare", 272), ("perf_event_open", 298), ("setns", 308), ("seccomp", 317),
      ("memfd_create", 319), ("bpf", 321), ("userfaultfd", 323), ("pkey_alloc", 330),
      ("io_uring_setup", 425), ("pidfd_open", 434), ("clone3", 435),
      ("landlock_create_ruleset", 444),
  ]:
    r = probe_isolated(nr)
    r["nr"] = nr
    r["errname"] = errno.errorcode.get(r.get("errno", -1), "n/a") if "errno" in r else "n/a"
    syscalls[name] = r

  net_matrix = {}
  for host, port in [("1.1.1.1", 443), ("8.8.8.8", 53), ("169.254.1.1", 80), ("127.0.0.1", 22), ("127.0.0.1", 8888)]:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.2)
    rc = s.connect_ex((host, port))
    s.close()
    net_matrix[f"{host}:{port}"] = {"errno": rc, "errname": errno.errorcode.get(rc, "OK" if rc == 0 else "UNKNOWN")}

  print(json.dumps({
      "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
      "boot_id": read_text("/proc/sys/kernel/random/boot_id"),
      "uptime": read_text("/proc/uptime"),
      "cmdline": read_text("/proc/cmdline"),
      "sentry_meminfo": read_text("/proc/sentry-meminfo"),
      "threads_pid1": get_threads(),
      "syscalls": syscalls,
      "net_connect_ex": net_matrix,
      "cpu_scaling_fork": bench_cpu_fork(),
  }, indent=2))
