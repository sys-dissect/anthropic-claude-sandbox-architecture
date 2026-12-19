# Anthropic Claude Sandbox Architecture

> Part of the sys-dissect empirical sandbox series by Onkar Badve. Comparison matrix and sibling teardowns: [github.com/sys-dissect](https://github.com/sys-dissect). Siblings: [Meta Muse](https://github.com/sys-dissect/meta-muse-sandbox-architecture), [Gemini Spark](https://github.com/sys-dissect/gemini-spark-sandbox-architecture), [Gemini Notebook (NotebookLM)](https://github.com/sys-dissect/gemini-notebook-sandbox-architecture).

| Runtime | Isolation | CPU / RAM | Kernel | Egress | Persistence | Measured |
|---|---|---|---|---|---|---|
| Firecracker microVM | hardware VM; guest uid 0, full caps, Seccomp=0 | 1 vCPU, 4 GiB | Linux 6.18.44-fc (Ubuntu 24.04.5) | allowlist gateway, TLS re-signed; TEST-NET synthetic net | root disk persists per chat; ~120 s idle replacement | 2026-12-14 |



Black-box characterization of the Claude code-execution sandbox, measured 2026-12-14. Evidence-graded: observed vs inferred labeled throughout. Limitations up front: single account (free plan), single region, probes run inside the sandbox only; supervisor/vsock endpoints observed, not probed.

## Measured architecture

- Firecracker microVM, kernel 6.18.44-fc-v1607, Ubuntu 24.04.5, 1 vCPU (no quota), 4 GiB RAM, global OOM at ~3584 MiB+.
- PID 1 is `process_api` over vsock; guest uid 0, full capabilities, Seccomp=0.
- Nested sandbox chain S0-S6 passed (user/mount/pid namespaces, tmpfs, chroot, cap-drop, seccomp).
- Root disk persists per chat; background processes reaped; lifecycle is replace-not-freeze (~120 s idle replacement, fresh boot).
- Skills delivered via squashfs; files via fuse.rclone mounts (identifiers redacted in evidence).

## Egress

Synthetic TEST-NET network 192.0.2.2/24, gateway 192.0.2.1, DNS 203.0.113.53. Egress passes an allowlist intermediary (Anthropic Egress Gateway, TLS re-signed): non-allowed domains NXDOMAIN (example.com), pypi resolves to real Fastly IPs and connects. Direct TCP handshake to 1.1.1.1:443 completes in 0.44 ms, proving a local intermediary, not direct egress. Whether arbitrary domains (e.g. a self-hosted relay) can be allowlisted is untested.

## Seccomp note

`seccomp(0,0,NULL)` is SECCOMP_SET_MODE_STRICT: only read/write/exit/sigreturn survive; subsequent syscalls SIGKILL. Observed kills explained without an external watcher.

## Contents

- `evidence/` raw probe outputs, 2026-12-14 rounds 1-2
- `scripts/probes2/` round-2 characterization probes (egress, seccomp, lifecycle, resources, filesystem, devices, identity, freeze)

## License

MIT

## Cite this

```bibtex
@misc{badve2026anthropic,
  author = {Badve, Onkar (sys-dissect)},
  title  = {Anthropic Claude sandbox architecture},
  year   = {2026},
  url    = {https://github.com/sys-dissect/anthropic-claude-sandbox-architecture}
}
```
