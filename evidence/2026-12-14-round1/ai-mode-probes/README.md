# Google AI Mode Code-Execution Sandbox — Probe Scripts

Archived 2026-12-12 from the AI Mode session probe code, transcribed
faithfully; scripts were not run during archival (compile check only).
Pair each script with its captured JSON output from the session;
output alone is assertion, code+output is evidence.

## Files

- `01_core_runtime_dissect.py` — Captures /proc/version, seccomp/CapEff
  status, meminfo, Sentry syscall boundary (perf_event_open, bpf,
  io_uring_setup), PID 1 /usr/bin/entry/entry_point header, /proc/1/fd
  table, sanitized environment plumbing, VFS stat/4KB latencies across
  /tmp, /, and /home/bard, loopback bind matrix (127.0.0.1 vs
  127.0.0.2), and dpkg/Jacobi baseline.
- `02_control_plane_ast_and_proto.py` — Reflects on
  sandbox_interface.sandbox_rpc_pb2.DESCRIPTOR (compatible with upb
  protobuf 6.x) and performs AST inspection of
  /usr/bin/entry/entry_point, sandbox_rpc.py, async_sandbox_rpc.py,
  and all visualization/exception modules.
- `03_threads_quotas_and_syscalls.py` — Captures /proc/sentry-meminfo,
  PID 1's 23 native threads (/proc/1/task), rlimits, statvfs, layer
  timestamps, extended syscall boundary, network errno matrix, and
  os.fork() 8-core CPU quota scaling.
- `04_vdso_cpuid_and_native_gcc.py` — Parses the in-memory vDSO ELF64
  headers/sections/symbols via AT_SYSINFO_EHDR, measures vDSO vs raw
  syscall clock_gettime overhead, executes inline x86_64 cpuid leaves
  (0x0, 0x1, 0x7, 0x40000000, 0x40000001), and compiles + inspects a
  native .so with gcc -O3 and objdump -h.
- `05_isolated_child_primitives.py` — Demonstrates the fork-per-
  primitive isolation pattern for unshare (single namespace flag per
  child), unshare(CLONE_NEWNS) + tmpfs mount, setgid/setuid(65534)
  privilege drop, and 16-byte aligned seccomp(SECCOMP_SET_MODE_FILTER)
  BPF installation (<HxxxxxxQ).
- `06_package_manifests.py` — Dumps the compact single-line 168 Python
  packages (pkg==version), 157 pre-imported top-level sys.modules
  roots, and 726 Debian 12 dpkg entries (pkg=version).
- `combined-nested-chain.py` — Already existed in this directory
  before this archival: combined nested chain probe (multi-flag
  unshare + tmpfs mount + chroot + setuid(65534) + seccomp BPF in one
  forked child, stage markers S0–S6, parent poll loop). See warning
  below; its result is unverified.

## Confounded-results warning

Empty responses after the seccomp run (boot_id 5debd753) were
session execution shutdown, not proven Sentry behavior: combined
nested chain, multi-flag/sequential/chained unshare, chroot/setuid/
seccomp pairs, control probes, exact chroot rerun, and finally
print("Hello, world!") all returned empty. A fresh session passed
hello-world initially, returned "no response available for this
search" for combined-nested-chain.py, then hello-world failed too.
Nested/multi-namespace sandbox construction remains unverified.
Verified only: single-flag unshare per child, unshare(CLONE_NEWNS)
+ tmpfs mount, setgid/setuid(65534) with re-escalation denied,
seccomp filter install+enforce, one chroot run.

Handover summary: ~/workspace/your_files/ai-mode-sandbox-handover-20261212.md
