# Claude sandbox round2 2026-12-14
- Egress allowlist gateway: DNS NXDOMAIN non-allowed (example.com), pypi resolves real Fastly IPs, TLS re-signed Anthropic Egress Gateway SDS CA, direct TCP 1.1.1.1:443 handshake 0.44ms local intermediary, UDP DNS intercepted NXDOMAIN 0.67ms. Synthetic net 192.0.2.2/24 gw .1 mtu1400, nameservers TEST-NET 203.0.113.53 + 10.255.255.53
- seccomp(0,0,NULL)=SECCOMP_SET_MODE_STRICT; strict allows read/write/exit/sigreturn only, exit_group/memfd after = SIGKILL. Mystery solved, no external watcher needed
- Lifecycle: fresh boot ~2min idle, root disk persists per chat, bg processes killed, no freeze gaps (max 1.0088s), boottime==monotonic
- Resources 1 vCPU no quota, 4GiB global OOM at 3584MiB+, disk 270GB sparse avail nonroot 10.72GB reserved blocks, write fsync 1659MB/s
- Tailcat implication: blocked unless derper domain on allowlist; stock vs patched irrelevant, gateway DNS/TLS is boundary
