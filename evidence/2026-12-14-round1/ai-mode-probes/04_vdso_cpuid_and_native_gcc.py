import ctypes
import json
import os
import struct
import subprocess
import tempfile
import time


def parse_auxv():
  raw = open("/proc/self/auxv", "rb").read()
  aux = {}
  for i in range(0, len(raw), 16):
    k, v = struct.unpack("<QQ", raw[i : i + 16])
    if k == 0:
      break
    aux[k] = v
  return aux


def inspect_vdso(ehdr_addr):
  mem = (ctypes.c_char * 16384).from_address(ehdr_addr).raw
  e_phoff, e_shoff = struct.unpack("<QQ", mem[32:48])
  e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack(
      "<HHHHH", mem[54:64]
  )
  shstr_off = e_shoff + e_shstrndx * e_shentsize
  _, _, _, _, str_offset, str_size, *_ = struct.unpack(
      "<IIQQQQIIQQ", mem[shstr_off : shstr_off + 64]
  )
  shstrtab = mem[str_offset : str_offset + str_size]

  sections = {}
  for i in range(e_shnum):
    off = e_shoff + i * e_shentsize
    sh_name, sh_type, _, sh_addr, sh_offset, sh_size, _, _, _, sh_entsize = (
        struct.unpack("<IIQQQQIIQQ", mem[off : off + 64])
    )
    end = shstrtab.find(b"\x00", sh_name)
    name = shstrtab[sh_name:end].decode("utf-8", "replace")
    sections[name] = {
        "type": sh_type,
        "addr": hex(sh_addr),
        "offset": sh_offset,
        "size": sh_size,
        "entsize": sh_entsize,
    }

  dynsym = sections[".dynsym"]
  dynstr = sections[".dynstr"]
  dynstr_bytes = mem[dynstr["offset"] : dynstr["offset"] + dynstr["size"]]
  exports = []
  for off in range(
      dynsym["offset"], dynsym["offset"] + dynsym["size"], dynsym["entsize"]
  ):
    st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack(
        "<IBBHQQ", mem[off : off + 24]
    )
    if st_name:
      end = dynstr_bytes.find(b"\x00", st_name)
      exports.append({
          "name": dynstr_bytes[st_name:end].decode("utf-8", "replace"),
          "bind": st_info >> 4,
          "type": st_info & 0xF,
          "shndx": st_shndx,
          "value": hex(st_value),
          "size": st_size,
      })

  comment = sections.get(".comment")
  comment_str = (
      mem[comment["offset"] : comment["offset"] + comment["size"]]
      .rstrip(b"\x00")
      .decode("utf-8", "replace")
      if comment
      else None
  )
  return {
      "ehdr_addr": hex(ehdr_addr),
      "sections": sections,
      "dynsym_exports": exports,
      "comment": comment_str,
  }


def run_cpuid_and_gcc():
  c_code = r"""
#include <stdint.h>
void get_cpuid(uint32_t leaf, uint32_t subleaf, uint32_t *eax, uint32_t *ebx, uint32_t *ecx, uint32_t *edx) {
    __asm__ volatile("cpuid" : "=a"(*eax), "=b"(*ebx), "=c"(*ecx), "=d"(*edx) : "a"(leaf), "c"(subleaf));
}
uint64_t lcg_bench(uint64_t n) {
    uint64_t x = 1;
    for (uint64_t i = 0; i < n; i++) x = x * 6364136223846793005ULL + 1ULL;
    return x;
}
"""
  with tempfile.TemporaryDirectory() as d:
    c_path = os.path.join(d, "bench.c")
    so_path = os.path.join(d, "bench.so")
    open(c_path, "w").write(c_code)
    t0 = time.perf_counter()
    p = subprocess.run(
        ["gcc", "-O3", "-shared", "-fPIC", c_path, "-o", so_path],
        capture_output=True,
        text=True,
    )
    t_compile = time.perf_counter() - t0
    obj = subprocess.run(
        ["objdump", "-h", so_path], capture_output=True, text=True
    )

    lib = ctypes.CDLL(so_path)
    lib.lcg_bench.argtypes = [ctypes.c_uint64]
    lib.lcg_bench.restype = ctypes.c_uint64
    t1 = time.perf_counter()
    res_lcg = lib.lcg_bench(50_000_000)
    t_exec = time.perf_counter() - t1

    cpuid_out = {}
    for leaf in [0x0, 0x1, 0x7, 0x40000000, 0x40000001]:
      eax, ebx, ecx, edx = (
          ctypes.c_uint32(),
          ctypes.c_uint32(),
          ctypes.c_uint32(),
          ctypes.c_uint32(),
      )
      lib.get_cpuid(
          leaf,
          0,
          ctypes.byref(eax),
          ctypes.byref(ebx),
          ctypes.byref(ecx),
          ctypes.byref(edx),
      )
      cpuid_out[hex(leaf)] = {
          "eax": hex(eax.value),
          "ebx": hex(ebx.value),
          "ecx": hex(ecx.value),
          "edx": hex(edx.value),
      }

    return {
        "gcc_rc": p.returncode,
        "compile_sec": round(t_compile, 4),
        "exec_50m_sec": round(t_exec, 4),
        "lcg_50m_result": res_lcg,
        "objdump_sections": [
            line.strip() for line in obj.stdout.splitlines() if line.strip()
        ],
        "cpuid": cpuid_out,
    }


if __name__ == "__main__":
  aux = parse_auxv()
  print(
      json.dumps(
          {
              "boot_id": open("/proc/sys/kernel/random/boot_id").read().strip(),
              "vdso": inspect_vdso(aux[33]),
              "native_gcc_and_cpuid": run_cpuid_and_gcc(),
          },
          indent=2,
      )
  )
