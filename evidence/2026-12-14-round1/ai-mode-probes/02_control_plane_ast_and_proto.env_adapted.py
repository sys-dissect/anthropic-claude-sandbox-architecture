import ast
import json
from pathlib import Path
import sys
import time
import os
try:
  from google.protobuf import descriptor
  from sandbox_interface import sandbox_rpc_pb2
  IMPORT_ERR = None
except Exception as _e:  # ENV ADAPTATION: modules are Google-internal
  sandbox_rpc_pb2 = None
  IMPORT_ERR = repr(_e)


def dump_proto_descriptor():
  fd = sandbox_rpc_pb2.DESCRIPTOR
  out = {"name": fd.name, "package": fd.package, "enums": {}, "messages": {}}
  for enum_name, enum_desc in fd.enum_types_by_name.items():
    out["enums"][enum_name] = {v.name: v.number for v in enum_desc.values}

  def parse_msg(msg_desc):
    oneofs = {o.index: o.name for o in msg_desc.oneofs}
    fields = []
    for f in msg_desc.fields:
      fields.append({
          "name": f.name,
          "number": f.number,
          "label": f.label,
          "type": f.type,
          "type_name": (
              f.message_type.full_name
              if f.message_type
              else (f.enum_type.full_name if f.enum_type else None)
          ),
          "oneof": (
              oneofs.get(f.containing_oneof.index)
              if f.containing_oneof
              else None
          ),
      })
    nested = {n_name: parse_msg(n_desc) for n_name, n_desc in msg_desc.nested_types_by_name.items()}
    return {"fields": fields, "nested": nested}

  for msg_name, msg_desc in fd.message_types_by_name.items():
    out["messages"][msg_name] = parse_msg(msg_desc)
  return out


def audit_entry_ast():
  base = Path("/usr/bin/entry")
  files = [base / "entry_point"] + sorted(base.rglob("*.py"))
  inventory = {}
  for p in files:
    src = p.read_text(encoding="utf-8", errors="replace")
    tree = ast.parse(src, filename=str(p))
    funcs = {}
    for node in ast.walk(tree):
      if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        calls = sorted({
            n.func.id if isinstance(n.func, ast.Name) else n.func.attr
            for n in ast.walk(node)
            if isinstance(n, ast.Call) and isinstance(n.func, (ast.Name, ast.Attribute))
        })
        consts = sorted({
            repr(n.value)
            for n in ast.walk(node)
            if isinstance(n, ast.Constant) and isinstance(n.value, (str, int, bool)) and len(repr(n.value)) <= 64
        })
        funcs[node.name] = {
            "lineno": node.lineno,
            "end_lineno": getattr(node, "end_lineno", None),
            "calls": calls,
            "consts": consts,
        }
    inventory[str(p)] = {
        "lines": len(src.splitlines()),
        "classes": [n.name for n in tree.body if isinstance(n, ast.ClassDef)],
        "functions": funcs,
    }
  return inventory



def pid1_native():  # ENV ADAPTATION: this env's PID 1 analogue of entry_point header
  out = {}
  try:
    out["exe"] = os.readlink("/proc/1/exe")
    st = os.stat("/proc/1/exe")
    out["size_bytes"] = st.st_size
    out["mode"] = oct(st.st_mode)
    with open("/proc/1/exe", "rb") as f:
      out["magic_hex"] = f.read(16).hex()
  except Exception as e:
    out["err"] = repr(e)
  try:
    out["cmdline"] = open("/proc/1/cmdline", "rb").read(512).replace(b"\0", b" ").decode("utf-8", "replace").strip()
  except Exception as e:
    out["cmdline_err"] = repr(e)
  return out

if __name__ == "__main__":
  print(
      json.dumps(
          {
              "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
              "boot_id": open("/proc/sys/kernel/random/boot_id").read().strip(),
              "control_plane_sys_modules": {
                  k: getattr(v, "__file__", None)
                  for k, v in sorted(sys.modules.items())
                  if k.startswith(("google3", "sandbox_interface", "format_exception", "library_overrides", "matplotlib_post_processor", "pylatex_pre_processor", "vegalite_post_processor"))
              },
              "proto_descriptor": (dump_proto_descriptor() if sandbox_rpc_pb2 else {"unavailable": IMPORT_ERR}),
              "pid1_native": pid1_native(),
              "entry_ast_inventory": (audit_entry_ast() if Path("/usr/bin/entry").exists() else {"unavailable": "/usr/bin/entry does not exist"}),
          },
          indent=2,
      )
  )
