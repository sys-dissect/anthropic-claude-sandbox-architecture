import fcntl, http.client, json, os, shutil, socket, ssl, struct, subprocess, time
OUT = "/home/claude/probes2/out/01_egress.json"
ms = lambda t0: round((time.perf_counter() - t0) * 1e3, 2)
def rd(p, n=65536):
    try:
        with open(p, "rb") as f: return f.read(n).decode("utf-8", "replace")
    except Exception as e: return f"<ERR:{type(e).__name__}:{e}>"
def err(e): return {"ok": False, "err": type(e).__name__, "errno": getattr(e, "errno", None), "msg": str(e)[:200]}
def resolve(h):
    t0 = time.perf_counter()
    try:
        r = socket.getaddrinfo(h, 443, proto=socket.IPPROTO_TCP)
        return {"ok": True, "addrs": sorted({x[4][0] for x in r}), "ms": ms(t0)}
    except Exception as e:
        d = err(e); d["ms"] = ms(t0); return d
def https_get(h):
    t0 = time.perf_counter(); c = None
    try:
        c = http.client.HTTPSConnection(h, 443, timeout=8, context=ssl.create_default_context())
        c.request("GET", "/", headers={"Host": h, "User-Agent": "egress-probe/1", "Connection": "close"})
        tls = {"version": c.sock.version(), "cipher": c.sock.cipher()[0]}
        cert = c.sock.getpeercert()
        issuer = {k: v for rdn in cert["issuer"] for (k, v) in rdn} if cert else None
        r = c.getresponse(); r.read(512)
        return {"ok": True, "status": r.status, "reason": r.reason, "ms": ms(t0), "server_header": r.getheader("server"),
                "x_deny_reason_header": r.getheader("x-deny-reason"), "tls": tls, "cert_issuer": issuer}
    except Exception as e:
        d = err(e); d["ms"] = ms(t0); return d
    finally:
        if c: c.close()
def tcp_direct(ip, port):
    s = socket.socket(); s.settimeout(5); t0 = time.perf_counter()
    try:
        s.connect((ip, port)); return {"ok": True, "ms": ms(t0), "local": list(s.getsockname()), "peer": list(s.getpeername()), "data_sent": False}
    except Exception as e:
        d = err(e); d["ms"] = ms(t0); return d
    finally: s.close()
def udp_dns(server, name="example.com"):
    q = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    for lab in name.split("."): q += bytes([len(lab)]) + lab.encode()
    q += b"\x00" + struct.pack(">HH", 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3); t0 = time.perf_counter()
    try:
        s.sendto(q, (server, 53)); data, frm = s.recvfrom(2048)
        flags = struct.unpack(">H", data[2:4])[0]; an = struct.unpack(">H", data[6:8])[0]
        return {"ok": True, "ms": ms(t0), "from": list(frm), "resp_len": len(data), "rcode": flags & 0xF, "ancount": an, "resp_hex_head": data[:48].hex()}
    except Exception as e:
        d = err(e); d["ms"] = ms(t0); return d
    finally: s.close()
def netinfo():
    out = {"ip_binary": shutil.which("ip"), "interfaces": {}, "routes": []}
    names = [l.split(":")[0].strip() for l in rd("/proc/net/dev").splitlines()[2:] if ":" in l]
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for n in names:
        d = {}
        for label, req in (("addr", 0x8915), ("netmask", 0x891B)):
            try:
                r = fcntl.ioctl(s.fileno(), req, struct.pack("256s", n.encode()[:15])); d[label] = socket.inet_ntoa(r[20:24])
            except OSError as e: d[label] = f"<ERR:{e.errno}>"
        for f in ("operstate", "mtu", "address"): d[f] = rd(f"/sys/class/net/{n}/{f}").strip()
        out["interfaces"][n] = d
    conv = lambda h: socket.inet_ntoa(struct.pack("<L", int(h, 16)))
    for line in rd("/proc/net/route").splitlines()[1:]:
        p = line.split()
        if len(p) >= 8: out["routes"].append({"iface": p[0], "dest": conv(p[1]), "gateway": conv(p[2]), "flags": p[3], "metric": p[6], "mask": conv(p[7])})
    out["if_inet6"] = rd("/proc/net/if_inet6").strip()
    if out["ip_binary"]:
        for k, a in (("ip_addr_output", ["ip", "addr"]), ("ip_route_output", ["ip", "route"])):
            out[k] = subprocess.run(a, capture_output=True, text=True, timeout=10).stdout
    return out
res = {"ts_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "boot_id": rd("/proc/sys/kernel/random/boot_id").strip(),
  "env_proxy_vars_names_only": {k: f"<redacted len={len(v)}>" for k, v in os.environ.items() if "proxy" in k.lower()},
  "resolv_conf": rd("/etc/resolv.conf"),
  "dns": {h: resolve(h) for h in ("example.com", "pypi.org")},
  "https_get_example.com": https_get("example.com"),
  "https_get_pypi.org__extra_control": https_get("pypi.org"),
  "tcp_direct_1.1.1.1_443": tcp_direct("1.1.1.1", 443),
  "udp_dns_8.8.8.8_53": udp_dns("8.8.8.8"),
  "net": netinfo()}
os.makedirs(os.path.dirname(OUT), exist_ok=True); json.dump(res, open(OUT, "w"), indent=1); print(json.dumps(res, indent=1))
