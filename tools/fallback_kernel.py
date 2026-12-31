#!/usr/bin/env python3
"""fallback_kernel.py - coleta/analise do kernel da TV via shell uid=501
(u501sh, fallback do ParseJSON UAF) e de fontes locais (update.roku, dumps
MTD/particao, uImage/vmlinux/ELF), gerando kernels.generated.json +
port-report.json para portar o GhostLock/superroot.

Fluxo na TV (somente leitura; NUNCA escreve/flasha):
  1. app Miragem sem alvo em kernels.json -> ParseJSON UAF -> u501sh (uid501)
     na porta 2223;
  2. no PC:
       python3 tools/fallback_kernel.py --host <ip> --port 2223 \
           --scan-mtd Firmware
     --scan-mtd le SO via uid501/READCHUNK /dev/mtdblock_<Nome> (apenas os
     cabecalhos AImage e a secao do kernel; seguro/tempo controlado).
     --dump-mtd NOME continua disponivel para dump completo da particao
     (com --chunk-size, --max-bytes e progresso); use --analyze-dump para
     analisar o dump depois.
  3. fontes offline (sem TV):
       python3 tools/fallback_kernel.py --update-roku update.roku \
           --target-id ... --model ... --out DIR
       python3 tools/fallback_kernel.py --kernel vmlinux/uImage/dump.bin ...
     update.roku com container AES-128-CBC externo (IV zero, chave publica
     do formato Unixtract) e decriptado em streaming para arquivo temporario;
     depois TAR -> manifest -> AImage -> uImage (CRC32 cabecalho/dados
     validado) -> gzip/lzma -> vmlinux -> kallsyms embutido -> disassembly.

Saidas (sem firmware/dumps no repo):
  OUT/collect.json             coleta uid501 (quando --host)
  OUT/kernels.generated.json   entrada(s) prontas para revisao/PR (schema 1)
  OUT/port-report.json         evidencias, hashes, metodos e TODOs
  OUT/update_roku_analysis.json / kernel_analysis.json (compatibilidade)

Opcoes principais:
  --host/--port               TV com u501sh ativo (porta 2223)
  --out DIR                   diretorio de saida
  --scan-mtd NOME             extrai kernel(s) da particao via uid501 READCHUNK
  --dump-mtd NOME             dump completo read-only da particao (compat)
  --analyze-dump              analisa os dumps gerados por --dump-mtd
  --chunk-size MB             tamanho do READCHUNK/dump (1..8, default 4)
  --max-bytes N               limite de leitura (0 = particao inteira)
  --kernel FILE               analisa kernel/uImage/ELF/dump/update local
  --update-roku FILE          analisa update.roku (decripta/extrai)
  --emit-json [FILE]          grava kernels.generated.json no caminho/OUT
  --target-id/--model/--os-version/--build  metadados do alvo novo
  --no-libs                   nao baixar libBrightScript/libc (compat)
  --keep-temp                 mantem temporarios (debug)

Nao grava kernels.json automaticamente e nao valida offsets na TV: um alvo
novo so entra em kernels.json depois de teste read/root/superroot na TV
(docs/PORTING.md, docs/SUPERROOT.md). Onde a derivacao estatica nao for
segura o campo fica "TODO" explicitamente no JSON/relatorio.
"""
import argparse
import bisect
import collections
import datetime
import gzip
import hashlib
import io
import json
import lzma
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import zlib

DEFAULT_PORT = 2223
ROKU_UPDATE_AES_KEY = bytes.fromhex("2A54A530E009A3DC03FBC35E23A2C10D")
AIMAGE_TYPES = {
    2: "bloader", 3: "slaveloader", 6: "bootdata", 10: "initfs_cramfs",
    13: "appfs_cramfs", 14: "firmware_blob", 24: "uimage",
    27: "initfs_squashfs", 0x101: "cramfs_auth",
}
APPLY_FLAGS = [
    "chroot_caps", "chroot_deny_mount", "chroot_deny_sysctl",
    "chroot_deny_chmod", "chroot_deny_chroot", "chroot_deny_mknod",
    "chroot_deny_unix", "chroot_deny_shmat", "chroot_enforce_chdir",
    "chroot_restrict_nice", "chroot_deny_bad_rename", "chroot_findtask",
]
LEFT_ENABLED = ["chroot_deny_fchdir", "chroot_deny_pivot", "tpe",
                "tpe_restrict_all", "grsec_lock"]
SYMBOL_MAP = {
    "_stext": ["_stext"],
    "init_cred": ["init_cred"],
    "tcp_wmem_data": ["tcp_wmem", "tcp_wmem_data"],
    "__per_cpu_offset": ["__per_cpu_offset"],
    "runqueues": ["runqueues"],
    "rb_erase": ["rb_erase"],
    "current_chrooted": ["current_chrooted"],
}
_ANALYSIS_CACHE = {}


class U501Error(Exception):
    pass


class U501Client:
    def __init__(self, host, port=DEFAULT_PORT, timeout=8.0):
        self.sock = socket.create_connection((host, int(port)), timeout=timeout)
        self.sock.settimeout(timeout)
        self.buf = bytearray()
        self.banner = self.readline().decode("latin-1", "replace").strip()

    def close(self):
        try:
            self.sock.sendall(b"QUIT\n")
        except Exception:
            pass
        try:
            self.sock.close()
        except Exception:
            pass

    def _fill(self):
        d = self.sock.recv(65536)
        if not d:
            raise U501Error("conexao fechada")
        self.buf += d

    def readline(self):
        while True:
            i = self.buf.find(b"\n")
            if i >= 0:
                line = bytes(self.buf[:i + 1])
                del self.buf[:i + 1]
                return line
            self._fill()

    def readexact(self, n):
        while len(self.buf) < n:
            self._fill()
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def exec_cmd(self, cmd, max_bytes=8 * 1024 * 1024):
        self.sock.sendall(("EXEC %s\n" % cmd).encode("utf-8", "replace"))
        out = bytearray()
        marker = re.compile(rb"\n__U501SH_RC=(-?\d+)__\n")
        while True:
            self._fill()
            out += self.buf
            self.buf.clear()
            m = marker.search(out)
            if m:
                body = bytes(out[:m.start()])
                rc = int(m.group(1))
                return body.decode("latin-1", "replace"), rc
            if len(out) > max_bytes:
                raise U501Error("EXEC resposta grande demais")

    def stat(self, path):
        self.sock.sendall(("STAT %s\n" % path).encode("utf-8", "replace"))
        line = self.readline().decode("latin-1", "replace").strip()
        return line

    def get(self, path, max_bytes=64 * 1024 * 1024):
        self.sock.sendall(("GET %s\n" % path).encode("utf-8", "replace"))
        line = self.readline().decode("latin-1", "replace").strip()
        if line.startswith("ERR"):
            raise U501Error(line)
        if not line.startswith("DATA "):
            raise U501Error("resposta inesperada: %r" % line[:120])
        n = int(line.split()[1])
        data = self.readexact(n)
        tail = self.readline()
        if tail.strip() != b"END":
            raise U501Error("GET sem END: %r" % tail[:80])
        return data

    def readchunk(self, path, off, n):
        self.sock.sendall(("READCHUNK %s %d %d\n" % (path, off, n)).encode("utf-8", "replace"))
        line = self.readline().decode("latin-1", "replace").strip()
        if line.startswith("ERR"):
            raise U501Error(line)
        if not line.startswith("DATA "):
            raise U501Error("resposta inesperada: %r" % line[:120])
        sz = int(line.split()[1])
        data = self.readexact(sz)
        tail = self.readline()
        if tail.strip() != b"END":
            raise U501Error("READCHUNK sem END")
        return data

    def head(self, path, n=64):
        self.sock.sendall(("HEAD %s %d\n" % (path, n)).encode("utf-8", "replace"))
        line = self.readline().decode("latin-1", "replace").strip()
        if line.startswith("ERR"):
            raise U501Error(line)
        if not line.startswith("DATA "):
            raise U501Error("resposta inesperada: %r" % line[:120])
        sz = int(line.split()[1])
        data = self.readexact(sz)
        tail = self.readline()
        if tail.strip() != b"END":
            raise U501Error("HEAD sem END")
        return data


# ---------------------------------------------------------------------------
# hashes / pequenos utilitarios
# ---------------------------------------------------------------------------
def md5(bs):
    return hashlib.md5(bs).hexdigest()


def sha256(bs):
    return hashlib.sha256(bs).hexdigest()


def hash_file(path, algo="sha256", chunk=1024 * 1024):
    h = hashlib.new(algo)
    with open(path, "rb") as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def parse_kallsyms(text):
    syms = {}
    for line in text.splitlines():
        m = re.match(r"^([0-9a-fA-F]+)\s+([A-Za-z])\s+(\S+)$", line.strip())
        if m:
            syms[m.group(3)] = int(m.group(1), 16)
    return syms


def utc_from_ts(ts):
    try:
        return datetime.datetime.fromtimestamp(int(ts), datetime.timezone.utc).isoformat()
    except Exception:
        return None


def hm(obj):
    """Converte recursivamente ints em hex strings para JSON de offsets."""
    if isinstance(obj, dict):
        return {k: hm(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [hm(v) for v in obj]
    if isinstance(obj, int) and not isinstance(obj, bool):
        return "0x%x" % obj
    return obj


# ---------------------------------------------------------------------------
# kallsyms embutido em kernel ARM Linux 4.9 (base-relative)
# ---------------------------------------------------------------------------
def _kallsyms_relbase_ok(v):
    """Range valido de kallsyms_relative_base (inclui bases altas 0xc0... de kernels OS 16)."""
    return 0x80000000 <= v < 0xF0000000


def _cred_literal_ok(v):
    """Range valido de literal de dados (init_cred/__per_cpu_offset/runqueues), base alta incluida."""
    return 0x80000000 <= v < 0xF1000000


def _extract_absolute_addrs(raw, ns_off, num, names):
    """Detecta o layout Linux <= 3.x/4.5 (kallsyms_addresses absolutos).

    Layout antigo (sem CONFIG_KALLSYMS_BASE_RELATIVE):
      kallsyms_addresses[N] (u32 absolutos, ordem crescente) -> [padding] ->
      kallsyms_num_syms -> kallsyms_names -> kallsyms_markers ->
      kallsyms_token_table -> kallsyms_token_index[256].
    Retorna (addrs, arr_off, pad) ou None.
    """
    if num <= 0 or num > len(raw) // 4:
        return None
    # nomes[0] costuma ser stext/_stext/_text; usado apenas como sanidade forte
    first_names = [nm[1:] for nm in names[:8]]
    stext_names = {n for n in first_names if n in ("_stext", "stext", "_text", "text")}
    best = []
    for pad in range(0, 64, 4):
        arr_off = ns_off - pad - num * 4
        if arr_off < 0 or (arr_off & 3):
            continue
        addrs = list(struct.unpack_from("<%dI" % num, raw, arr_off))
        if not (0x80000000 <= addrs[0] < 0xf0000000 and 0x80000000 <= addrs[-1] < 0xf0000000):
            continue
        if addrs[-1] < addrs[0] or addrs[-1] - addrs[0] > 0x10000000:
            continue
        if any(addrs[i] > addrs[i + 1] for i in range(num - 1)):
            continue
        # se houver nomes stext no inicio, o primeiro deles deve apontar o inicio
        ok_stext = True
        for i, nm in enumerate(names[:8]):
            if nm[1:] in stext_names and addrs[i] != addrs[0]:
                ok_stext = False
                break
        if not ok_stext:
            continue
        # padding entre o fim do array e num_syms e' pequeno e normalmente zero
        if pad and any(b != 0 for b in raw[arr_off + num * 4:ns_off]):
            continue
        best.append((addrs, arr_off, pad))
    if len(best) == 1:
        return best[0]
    return None


def extract_kallsyms(raw, log=None):
    """Extrai simbolos do kallsyms comprimido dentro de um kernel cru.

    Suporta dois layouts ARM:
      - Linux 4.6+ / 4.9 (base-relative):
          kallsyms_offsets[N] -> kallsyms_relative_base -> kallsyms_num_syms ->
          kallsyms_names -> kallsyms_markers -> kallsyms_token_table ->
          kallsyms_token_index[256]
      - Linux 3.x / <=4.5 (absoluto, sem KALLSYMS_BASE_RELATIVE):
          kallsyms_addresses[N] (u32 absolutos) -> kallsyms_num_syms ->
          kallsyms_names -> kallsyms_markers -> kallsyms_token_table ->
          kallsyms_token_index[256]
    """
    N = len(raw)

    def u32(off):
        return struct.unpack_from("<I", raw, off)[0]

    tok_is_print = lambda c: 32 <= c < 127
    tt = ti = tokens = None
    # procura token_index candidato e token_table imediatamente antes
    for off in range(0, max(0, N - 512), 2):
        if raw[off] != 0 or raw[off + 1] != 0:
            continue
        vals = struct.unpack_from("<256H", raw, off)
        if vals[0] != 0:
            continue
        prev = 0
        ok = True
        for v in vals[1:]:
            if not (prev < v <= prev + 64 and v < 5000):
                ok = False
                break
            prev = v
        if not ok:
            continue
        for cand_end in range(off, max(off - 16, -1), -1):
            if cand_end <= 0 or raw[cand_end - 1] != 0:
                continue
            j = cand_end - 1
            k = j - 1
            while k >= 0 and tok_is_print(raw[k]):
                k -= 1
            if k >= 0 and raw[k] != 0:
                continue
            tokstart = k + 1
            start = tokstart - vals[255]
            if start < 0 or start > off:
                continue
            if not all(0 <= start + v < off and 32 <= raw[start + v] < 127 for v in vals):
                continue
            end = start + vals[255]
            while end < len(raw) and raw[end] != 0:
                end += 1
            if end + 1 == cand_end:
                tt, ti = start, off
                tokens = [raw[start + v:raw.find(b"\0", start + v)] for v in vals]
                break
        if tt is not None:
            break
    if tt is None:
        raise ValueError("kallsyms_token_table/index nao encontrado")

    markers = mstart = mend = None
    for pad in range(0, 16, 4):
        end = tt - pad
        if end < 4 or end % 4:
            continue
        idx = end - 4
        if u32(idx) == 0:
            continue
        cur = idx
        vals = [u32(cur)]
        while cur - 4 >= 0 and u32(cur - 4) < u32(cur):
            cur -= 4
            vals.append(u32(cur))
        vals = vals[::-1]
        if len(vals) >= 2 and vals[0] == 0 and all(vals[i] < vals[i + 1] for i in range(len(vals) - 1)):
            mstart, mend, markers = cur, end, vals
            break
    if markers is None:
        raise ValueError("kallsyms_markers nao encontrado")
    M = len(markers)
    lo = (M - 1) * 256 + 1
    hi = M * 256
    found = None
    start_scan = ((mstart - 4) // 16) * 16
    for ns_off in range(start_scan, max(-1, mstart - 8 * 1024 * 1024), -16):
        num = u32(ns_off)
        if not (lo <= num <= hi):
            continue
        names_start = (ns_off + 4 + 15) & ~15
        ok = True
        off = 0
        for i in range(num):
            if names_start + off >= mstart or (i & 0xff) == 0 and markers[i >> 8] != off:
                ok = False
                break
            ln = raw[names_start + off]
            off += 1
            if ln == 0 or ln > 127 or names_start + off + ln > mstart:
                ok = False
                break
            try:
                if i < 8 or i == num - 1:
                    s = "".join(tokens[b].decode("latin-1") for b in raw[names_start + off:names_start + off + ln])
                    if len(s) < 2 or not (s[0].isalnum() or s[0] == "?"):
                        ok = False
                        break
            except Exception:
                ok = False
                break
            off += ln
        if not ok:
            continue
        names = []
        off = 0
        ok = True
        for i in range(num):
            if (i & 0xff) == 0 and markers[i >> 8] != off:
                ok = False
                break
            ln = raw[names_start + off]
            off += 1
            s = "".join(tokens[b].decode("latin-1") for b in raw[names_start + off:names_start + off + ln])
            off += ln
            if not s or not (s[0].isalnum() or s[0] == "?"):
                ok = False
                break
            names.append(s)
        if not ok:
            continue
        if not (0 <= mstart - (names_start + off) <= 15):
            continue
        found = (ns_off, names_start, num, names, off)
        break
    if not found:
        raise ValueError("kallsyms_num_syms/kallsyms_names nao encontrado")
    ns_off, names_start, num, names, names_len = found

    # 1) tenta primeiro o layout absoluto (Linux 3.x/<=4.5). No layout
    # base-relative as palavras antes de num_syms sao offsets pequenos (ou
    # negativos com bit31), nunca enderecos de kernel monotonos.
    abs_found = _extract_absolute_addrs(raw, ns_off, num, names)
    if abs_found:
        addrs, arr_off, pad = abs_found
        base = addrs[0]
        # prefere _stext se presente no kallsyms
        for nm, a in zip(names, addrs):
            if nm[1:] in ("_stext", "stext", "_text"):
                base = a
                break
        syms = {}
        sym_types = {}
        for nm, addr in zip(names, addrs):
            name = nm[1:]
            typ = nm[0]
            if name not in syms:
                syms[name] = addr
                sym_types[name] = typ
        meta = {
            "format": "linux-3.0-absolute",
            "layout": "absolute",
            "token_table_off": hex(tt), "token_index_off": hex(ti),
            "markers_off": hex(mstart), "markers_count": M,
            "num_syms_off": hex(ns_off), "num_syms": num,
            "names_off": hex(names_start), "addresses_off": hex(arr_off),
            "addresses_padding": pad,
            "addresses_first": hex(addrs[0]), "addresses_last": hex(addrs[-1]),
            "non_monotonic": 0,
            "relative_base": None,
            "base": hex(base),
        }
        return {"symbols": syms, "types": sym_types, "meta": meta,
                "relative_base": None, "base": base, "layout": "absolute"}

    # 2) layout base-relative (4.6+/4.9/5.x) - comportamento original
    rb = rb_off = None
    for cand in range(ns_off - 16, ns_off, 4):
        v = u32(cand)
        if _kallsyms_relbase_ok(v):
            rb, rb_off = v, cand
            break
    if rb is None:
        raise ValueError("kallsyms_relative_base nao encontrado")
    arr_align = (num * 4 + 15) & ~15
    arr_off = rb_off - arr_align
    if arr_off < 0:
        raise ValueError("kallsyms_offsets fora da imagem")
    addrs = []
    for i in range(num):
        o = u32(arr_off + 4 * i)
        if o & 0x80000000:
            a = (rb - 1 - o) & 0xffffffff
        else:
            a = (rb + o) & 0xffffffff
        addrs.append(a)
    if not all(addrs[i] <= addrs[i + 1] for i in range(len(addrs) - 1)):
        raise ValueError("kallsyms_offsets nao ordenados")
    syms = {}
    sym_types = {}
    for nm, addr in zip(names, addrs):
        name = nm[1:]
        typ = nm[0]
        if name not in syms:
            syms[name] = addr
            sym_types[name] = typ
    meta = {
        "format": "linux-4.9-relative",
        "layout": "relative",
        "token_table_off": hex(tt), "token_index_off": hex(ti),
        "markers_off": hex(mstart), "markers_count": M,
        "num_syms_off": hex(ns_off), "num_syms": num,
        "names_off": hex(names_start), "relative_base_off": hex(rb_off),
        "relative_base": hex(rb), "offsets_off": hex(arr_off),
        "base": hex(rb),
    }
    return {"symbols": syms, "types": sym_types, "meta": meta,
            "relative_base": rb, "base": rb, "layout": "relative"}


# ---------------------------------------------------------------------------
# ELF32 little-endian ARM minimo (para --kernel vmlinux.elf)
# ---------------------------------------------------------------------------
def load_elf32(data):
    if data[:4] != b"\x7fELF" or data[4] != 1 or data[5] != 1:
        raise ValueError("ELF nao e 32-bit little-endian")
    e_phoff, e_shoff = struct.unpack_from("<II", data, 28)
    e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHHHHH", data, 40)
    # PT_LOAD
    segs = []
    for i in range(e_phnum):
        o = e_phoff + i * e_phentsize
        if o + 32 > len(data):
            break
        p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = struct.unpack_from("<8I", data, o)
        if p_type == 1 and p_filesz > 0:
            segs.append((p_vaddr, p_offset, p_filesz))
    shdrs = []
    for i in range(e_shnum):
        o = e_shoff + i * e_shentsize
        if o + 40 > len(data):
            break
        name, typ, flags, addr, off, size, link, info, align, entsize = struct.unpack_from("<10I", data, o)
        shdrs.append({"name": name, "type": typ, "flags": flags, "addr": addr, "offset": off,
                      "size": size, "link": link, "entsize": entsize})
    if not segs:
        for sh in shdrs:
            if (sh["flags"] & 2) and sh["type"] == 1 and sh["size"] > 0 and sh["addr"]:
                segs.append((sh["addr"], sh["offset"], sh["size"]))
    if not segs:
        raise ValueError("ELF sem segmentos carregaveis")
    base = min(v for v, _, _ in segs)
    end = max(v + sz for v, _, sz in segs)
    image = bytearray(end - base)
    for v, off, sz in segs:
        chunk = data[off:off + sz]
        image[v - base:v - base + len(chunk)] = chunk
    syms = {}
    sym_types = {}
    funcs = []
    # symtab
    for sh in shdrs:
        if sh["type"] != 2:
            continue
        strtab = shdrs[sh["link"]] if sh["link"] < len(shdrs) else None
        if not strtab:
            continue
        st = data[strtab["offset"]:strtab["offset"] + strtab["size"]]
        for i in range(sh["size"] // 16):
            o = sh["offset"] + i * 16
            if o + 16 > len(data):
                break
            st_name, st_value, st_size, st_info, st_other, st_shndx = struct.unpack_from("<IIIBBH", data, o)
            if st_name == 0 or st_name >= len(st):
                continue
            e = st.find(b"\0", st_name)
            if e < 0:
                continue
            name = st[st_name:e].decode("latin-1", "replace")
            typ = st_info & 0xf
            if st_value:
                syms[name] = st_value
                sym_types[name] = typ
                if typ in (2, 10):
                    funcs.append((st_value, name))
    if not funcs:
        funcs = [(v, k) for k, v in syms.items() if base <= v < end]
    funcs.sort()
    return bytes(image), base, syms, sym_types, funcs


# ---------------------------------------------------------------------------
# analise estatica de offsets (disassembly Thumb-2 + ctl_table + literais)
# ---------------------------------------------------------------------------
class KernelAnalyzer:
    def __init__(self, raw, base, syms, sym_types=None, funcs=None, log=print,
                 layout=None):
        self.raw = raw
        self.base = base
        self.syms = dict(syms)
        self.sym_types = sym_types or {}
        self.log = log
        self.layout = layout
        self.legacy_v3 = (layout == "absolute")
        self.ctl_handler_off = None
        if funcs is None:
            funcs = [(v, k) for k, v in self.syms.items() if self.sym_types.get(k, 2) in (2, 10, 0)]
        # remove enderecos duplicados mantendo nomes; ordena
        funcs = sorted(funcs)
        self.funcs = funcs
        self.addrs = [a for a, _ in funcs]
        self._sym_addrs = set(self.syms.values())
        try:
            from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_ARM
            self._CapArm = (Cs, CS_ARCH_ARM, CS_MODE_ARM)
            self._CapThumb = (Cs, CS_ARCH_ARM, CS_MODE_THUMB)
        except Exception as e:
            self._CapArm = None
            self._CapThumb = None
            self.cap_error = str(e)
        self.md = None
        self.arm_mode = False
        if self._CapThumb:
            self.arm_mode = self._detect_arm_mode()
            self.pc_bias = 8 if self.arm_mode else 4
            self.md = self._make_md(self.arm_mode)

    def _make_md(self, arm_mode):
        Cs, arch, _ = self._CapArm if arm_mode else self._CapThumb
        from capstone import CS_MODE_ARM, CS_MODE_THUMB
        md = Cs(arch, CS_MODE_ARM if arm_mode else CS_MODE_THUMB)
        md.detail = True
        return md

    def _detect_arm_mode(self):
        """Detecta ARM vs Thumb-2 por alvos de branch que caem em simbolos."""
        if self.layout == "absolute":
            # Linux 3.x Roku e' ARM (nao Thumb-2); ainda assim valida por score.
            pass
        probes = [n for n in ("prepare_kernel_cred", "commit_creds", "init_idle",
                              "exit_fs", "die") if n in self.syms]
        if not probes:
            return self.layout == "absolute"
        scores = {}
        for arm in (True, False):
            try:
                md = self._make_md(arm)
                bias = 8 if arm else 4
                score = 0
                for name in probes:
                    va = self.syms[name]
                    i = bisect.bisect_right(self.addrs, va)
                    nxt = self.funcs[i][0] if i < len(self.funcs) else va + 0x120
                    end = min(nxt, va + 0x120)
                    o = self.va_off(va)
                    if o < 0 or end <= va:
                        continue
                    for ins in md.disasm(self.raw[o:o + (end - va)], va):
                        mn = ins.mnemonic or ""
                        if mn.startswith("bl") or (mn.startswith("b") and "cond" not in mn):
                            for op in ins.operands:
                                if op.type == 2:  # ARM_OP_IMM
                                    t = op.imm & 0xffffffff
                                    if t in self._sym_addrs and t != va:
                                        score += 5
                                    elif mn.startswith("bl"):
                                        # chamada plausivel dentro da imagem
                                        if self.page_offset() <= t < self.page_offset() + len(self.raw):
                                            score += 1
                        if mn in ("bl", "blx", "bx", "push", "pop", "ldr", "str", "mov", "add", "sub", "cmp"):
                            score += 1
                scores[arm] = score
            except Exception:
                scores[arm] = -1
        if scores.get(True, 0) > scores.get(False, 0):
            return True
        if scores.get(False, 0) > scores.get(True, 0):
            return False
        return self.layout == "absolute"

    def u32(self, off):
        return struct.unpack_from("<I", self.raw, off)[0]

    def va_off(self, va):
        return va - self.base

    def page_offset(self):
        return self.base & ~0x0fffffff

    def is_kaddr(self, a):
        return isinstance(a, int) and not isinstance(a, bool) and self.page_offset() <= a < 0xfff00000

    def find_task_context(self, insns):
        """Localiza task = current_thread_info()->task (offset +0xc).

        Aceita chamada a current_thread_info (builds antigos), o padrao
        Thumb-2 inline `bfc rX, #0, #N` e o padrao ARM `mov rX, sp` +
        `bic rX, rX, #imm` (ex.: Linux 3.0 e' ARM e limpa #0x1fc0 | #0x3f).
        Retorna (idx_ldr_task, registrador_task, shift_thread_size|None).
        """
        cti = self.syms.get("current_thread_info")
        if cti:
            for idx, ins in enumerate(insns):
                if ins.mnemonic.startswith("bl") and self.branch_targets(ins) == cti:
                    for j in range(idx + 1, min(idx + 12, len(insns))):
                        in2 = insns[j]
                        if in2.mnemonic.startswith("ldr"):
                            m = self.mem(in2)
                            if m and m[1] == 0xc:
                                return j, in2.reg_name(in2.operands[0].reg), None
        keep = {}
        for idx, ins in enumerate(insns):
            mn = ins.mnemonic or ""
            ops = ins.operands
            if not ops:
                continue
            if mn.startswith("mov") and len(ops) >= 2 and ops[0].type == 1 and ops[1].type == 1:
                dst = ins.reg_name(ops[0].reg)
                src = ins.reg_name(ops[1].reg)
                if src == "sp":
                    keep[dst] = 0xffffffff
                elif src in keep:
                    keep[dst] = keep[src]
                else:
                    keep.pop(dst, None)
                continue
            if mn.startswith("bfc") and len(ops) >= 3 and ops[0].type == 1:
                dst = ins.reg_name(ops[0].reg)
                try:
                    lsb = int(ops[1].imm)
                    width = int(ops[2].imm)
                except Exception:
                    mm = re.match(r"r\d+,\s*#(0x[0-9a-fA-F]+|\d+),\s*#(0x[0-9a-fA-F]+|\d+)", ins.op_str)
                    if not mm:
                        continue
                    lsb = int(mm.group(1), 0)
                    width = int(mm.group(2), 0)
                if lsb == 0 and 8 <= width <= 16:
                    keep[dst] = (0xffffffff << width) & 0xffffffff
                else:
                    keep.pop(dst, None)
                continue
            if (mn.startswith("bic") or mn.startswith("and")) and len(ops) >= 3 and ops[0].type == 1 and ops[1].type == 1:
                dst = ins.reg_name(ops[0].reg)
                src = ins.reg_name(ops[1].reg)
                imm = None
                for op in ops[2:]:
                    if op.type == 2:
                        imm = op.imm & 0xffffffff
                        break
                if imm is None:
                    mm = re.search(r"#(0x[0-9a-fA-F]+|\d+)", ins.op_str)
                    if mm:
                        imm = int(mm.group(1), 0) & 0xffffffff
                if imm is not None and src in keep:
                    if mn.startswith("bic"):
                        keep[dst] = keep[src] & (~imm & 0xffffffff)
                    else:
                        keep[dst] = keep[src] & imm
                else:
                    keep.pop(dst, None)
                continue
            if mn.startswith("ldr") and ops and ops[0].type == 1:
                m = self.mem(ins)
                dst = ins.reg_name(ops[0].reg)
                if m and m[1] == 0xc and m[0] in keep:
                    k = keep[m[0]]
                    n = 0
                    while n < 32 and not (k & (1 << n)):
                        n += 1
                    hi_ok = ((k >> n) & ((1 << (32 - n)) - 1)) == ((1 << (32 - n)) - 1) if n < 32 else True
                    if 8 <= n <= 16 and hi_ok:
                        return idx, dst, n
                keep.pop(dst, None)
                continue
            # qualquer outra escrita em registrador invalida o alias de stack
            if ops[0].type == 1 and not mn.startswith(("cmp", "cmn", "tst", "teq", "push", "pop", "str", "strd", "stm", "stmdb", "stmia", "bl")):
                dst = ins.reg_name(ops[0].reg)
                keep.pop(dst, None)
        return None, None, None

    def cstr(self, va):
        o = self.va_off(va)
        if o < 0 or o >= len(self.raw):
            return None
        e = self.raw.find(b"\0", o)
        return self.raw[o:e].decode("latin-1", "replace")

    def find_str(self, s):
        o = self.raw.find(s + b"\0")
        return self.base + o if o >= 0 else None

    def ptr_hits(self, va):
        pat = struct.pack("<I", va)
        out = []
        i = 0
        while True:
            i = self.raw.find(pat, i)
            if i < 0:
                break
            out.append(i)
            i += 1
        return out

    def func_range(self, name, limit=0x400):
        if name not in self.syms:
            return None
        va = self.syms[name]
        i = bisect.bisect_right(self.addrs, va)
        nxt = self.funcs[i][0] if i < len(self.funcs) else va + limit
        if nxt <= va:
            nxt = va + limit
        return va, min(nxt, va + limit)

    def disasm(self, name, limit=0x400):
        if not self.md or name not in self.syms:
            return []
        fr = self.func_range(name, limit)
        if not fr:
            return []
        va, end = fr
        o = self.va_off(va)
        if o < 0:
            return []
        return list(self.md.disasm(self.raw[o:o + max(0, end - va)], va))

    def lit(self, ins):
        from capstone.arm import ARM_OP_MEM, ARM_REG_PC
        bias = getattr(self, "pc_bias", 4)
        for op in ins.operands:
            if op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC:
                # ARM: PC = addr+8; Thumb: PC = addr+4 (alinhado a 4)
                ea = (((ins.address + bias) & ~3) + op.mem.disp) & 0xffffffff
                if 0 <= self.va_off(ea) <= len(self.raw) - 4:
                    return self.u32(self.va_off(ea))
        return None

    def mem(self, ins):
        from capstone.arm import ARM_OP_MEM, ARM_REG_INVALID
        for op in ins.operands:
            if op.type == ARM_OP_MEM and op.mem.base != ARM_REG_INVALID:
                return ins.reg_name(op.mem.base), op.mem.disp
        return None

    def branch_targets(self, ins):
        from capstone.arm import ARM_OP_IMM
        for op in ins.operands:
            if op.type == ARM_OP_IMM:
                return op.imm & 0xffffffff
        return None

    def _own_frame_size(self, name):
        """Tamanho do frame (push + sub sp) de uma funcao ARM/Thumb, em bytes."""
        if name not in self.syms:
            return None
        insns = self.disasm(name, 0x100)
        if not insns:
            return None
        total = 0
        saw = False
        for idx, ins in enumerate(insns[:12]):
            mn = ins.mnemonic or ""
            if mn.startswith("push") or mn.startswith("stmdb") or mn.startswith("stmfd"):
                mm = re.search(r"\{([^}]*)\}", ins.op_str)
                if mm:
                    regs = [x.strip() for x in mm.group(1).split(",") if x.strip()]
                    cnt = 0
                    for r in regs:
                        rr = re.match(r"([a-z0-9]+)-([a-z0-9]+)$", r)
                        if rr:
                            # nao comum no capstone, mas expansao simples de ranges
                            order = ["r0","r1","r2","r3","r4","r5","r6","r7","r8","r9","r10","r11","r12","sp","lr","pc"]
                            try:
                                a, b = order.index(rr.group(1)), order.index(rr.group(2))
                                cnt += max(0, b - a + 1)
                            except ValueError:
                                cnt += 1
                        else:
                            cnt += 1
                    total += cnt * 4
                    saw = True
                continue
            if mn.startswith("sub") and "sp" in ins.op_str:
                regs = [ins.reg_name(op.reg) for op in ins.operands if op.type == 1]
                if len(regs) >= 2 and regs[0] == "sp" and regs[1] == "sp":
                    imm = None
                    for op in ins.operands:
                        if op.type == 2:
                            imm = op.imm & 0xffffffff
                            break
                    if imm is None:
                        mm = re.search(r"#(0x[0-9a-fA-F]+|\d+)", ins.op_str)
                        if mm:
                            imm = int(mm.group(1), 0)
                    if imm is not None:
                        total += imm
                        saw = True
                    if saw:
                        break
                continue
            if mn.startswith("bl") or (mn.startswith("b") and not mn.startswith("bic")):
                if idx == 0 and mn in ("b", "b.w"):
                    # tail branch puro nao tem frame proprio
                    return 0
                if saw:
                    break
        return total if saw else 0

    def _tail_branch_target_name(self, name):
        insns = self.disasm(name, 0x40)
        if len(insns) != 1:
            return None
        ins = insns[0]
        if ins.mnemonic not in ("b", "b.w"):
            return None
        t = self.branch_targets(ins)
        for nm, a in self.syms.items():
            if a == t and nm != name:
                return nm
        return None

    def _track_sp_regs_until_call(self, insns, target_va):
        """Percorre linearmente rastreando registradores = sp + imm ate' um bl target."""
        spreg = {}
        for ins in insns:
            mn = ins.mnemonic or ""
            ops = ins.operands
            if not ops:
                continue
            if mn.startswith("add") and len(ops) >= 3 and ops[0].type == 1 and ops[1].type == 1:
                dst = ins.reg_name(ops[0].reg)
                src = ins.reg_name(ops[1].reg)
                if src == "sp":
                    imm = None
                    for op in ops[2:]:
                        if op.type == 2:
                            imm = op.imm & 0xffffffff
                            break
                    if imm is not None and imm < 0x100000:
                        spreg[dst] = imm
                    else:
                        spreg.pop(dst, None)
                else:
                    spreg.pop(dst, None)
            elif mn.startswith("mov") and len(ops) >= 2 and ops[0].type == 1:
                dst = ins.reg_name(ops[0].reg)
                if ops[1].type == 1:
                    src = ins.reg_name(ops[1].reg)
                    if src in spreg:
                        spreg[dst] = spreg[src]
                    else:
                        spreg.pop(dst, None)
                else:
                    spreg.pop(dst, None)
            elif mn.startswith("bl") or mn.startswith("blx"):
                t = self.branch_targets(ins)
                if t == target_va:
                    return dict(spreg)
            elif ops[0].type == 1 and not mn.startswith(("str", "stm", "cmp", "tst", "teq", "cmn", "b", "push", "pop")):
                dst = ins.reg_name(ops[0].reg)
                if dst != "sp":
                    spreg.pop(dst, None)
        return None

    def _derive_plist_layout(self):
        """Deriva plist_iov/plist_addr_off/plist_namelen do stack 3.0.

        Calcula os frames de sys_futex/do_futex/futex_wait_requeue_pi e de
        sys_sendmmsg/__sys_sendmmsg/__sys_sendmsg (ate verify_iovec) e a
        posicao de rt_waiter (arg r2 de rt_mutex_finish_proxy_lock) e de
        iovstack/address (args r1/r2 de verify_iovec). Devolve dict ou levanta.
        """
        futex_name = next((n for n in self.syms if n.startswith("futex_wait_requeue_pi")), None)
        if not futex_name:
            raise ValueError("simbolo futex_wait_requeue_pi ausente")
        futex_names = ["sys_futex", "do_futex", futex_name]
        futex_frames = {}
        for n in futex_names:
            fs = self._own_frame_size(n)
            if fs is None:
                raise ValueError("frame de %s nao derivado" % n)
            futex_frames[n] = fs
        if not all(v > 0 for v in futex_frames.values()):
            raise ValueError("frames futex inesperados: %s" % futex_frames)
        futex_total = sum(futex_frames.values())

        # rt_waiter = r2 de rt_mutex_finish_proxy_lock dentro de futex_wait_requeue_pi
        fin_va = self.syms.get("rt_mutex_finish_proxy_lock")
        if fin_va is None:
            raise ValueError("simbolo rt_mutex_finish_proxy_lock ausente")
        futex_insns = self.disasm(futex_name, 0x400)
        regs_at = self._track_sp_regs_until_call(futex_insns, fin_va)
        if not regs_at or "r2" not in regs_at:
            raise ValueError("rt_waiter (r2 de rt_mutex_finish_proxy_lock) nao derivado")
        rt_waiter_off = regs_at["r2"]
        if rt_waiter_off >= futex_frames[futex_name]:
            raise ValueError("rt_waiter_off 0x%x fora do frame 0x%x" % (
                rt_waiter_off, futex_frames[futex_name]))
        waiter_disp = -futex_total + rt_waiter_off

        # verify_iovec em __sys_sendmsg -> iovstack(r1) / address(r2)
        verify_va = self.syms.get("verify_iovec")
        if verify_va is None:
            raise ValueError("simbolo verify_iovec ausente")
        send_inner_name = None
        for cand in ("__sys_sendmsg", "sys_sendmsg"):
            if cand in self.syms:
                insns = self.disasm(cand, 0x400)
                regs_at = self._track_sp_regs_until_call(insns, verify_va)
                if regs_at and "r1" in regs_at and "r2" in regs_at:
                    send_inner_name = cand
                    iov_off = regs_at["r1"]
                    addr_off = regs_at["r2"]
                    break
        if not send_inner_name:
            raise ValueError("chamada verify_iovec com iovstack/address nao encontrada")
        send_names = ["sys_sendmmsg", "__sys_sendmmsg", send_inner_name]
        send_frames = {}
        for n in send_names:
            fs = self._own_frame_size(n)
            if fs is None:
                raise ValueError("frame de %s nao derivado" % n)
            send_frames[n] = fs
        send_total = sum(send_frames.values())
        if send_total <= 0:
            raise ValueError("frames sendmmsg inesperados: %s" % send_frames)
        iov_disp = -send_total + iov_off
        addr_disp = -send_total + addr_off
        iov_rel = iov_disp - waiter_disp
        addr_rel = addr_disp - waiter_disp
        if iov_rel >= 0 or (-iov_rel) % 8 != 0:
            raise ValueError("iovstack rel waiter inesperado: %d" % iov_rel)
        iov_entries = (-iov_rel) // 8

        # waiter->task offset em task_blocks_on_rt_mutex (task_blocks_on_rt_mutex(lock, waiter, task,...))
        task_off = None
        tb_insns = self.disasm("task_blocks_on_rt_mutex", 0x240)
        aliases = {"r0": "lock", "r1": "waiter", "r2": "task", "r3": "detect"}
        lock_off = None
        for ins in tb_insns:
            mn = ins.mnemonic or ""
            ops = ins.operands
            if not ops:
                continue
            if mn.startswith("mov") and len(ops) >= 2 and ops[0].type == 1 and ops[1].type == 1:
                dst = ins.reg_name(ops[0].reg)
                src = ins.reg_name(ops[1].reg)
                if src in aliases:
                    aliases[dst] = aliases[src]
                else:
                    aliases.pop(dst, None)
            elif (mn.startswith("str") or mn.startswith("strd")) and ops[0].type == 1:
                m = self.mem(ins)
                if m and aliases.get(m[0]) == "waiter":
                    src = ins.reg_name(ops[0].reg)
                    tag = aliases.get(src)
                    if tag == "task":
                        task_off = m[1]
                    elif tag == "lock":
                        lock_off = m[1]
            elif ops[0].type == 1 and not mn.startswith(("cmp", "tst", "teq", "push", "pop", "str", "stm")):
                dst = ins.reg_name(ops[0].reg)
                aliases.pop(dst, None)
        if task_off is None or lock_off is None or abs(task_off - lock_off) != 4:
            raise ValueError("task/lock offsets do waiter nao derivados (task=%s lock=%s)" % (task_off, lock_off))
        waiter_task_off = min(task_off, lock_off)
        namelen = waiter_task_off - addr_rel
        res = {
            "plist_iov": iov_entries,
            "plist_addr_off": addr_rel,
            "plist_namelen": namelen,
            "plist_waiter_task_off": waiter_task_off,
        }
        if (res["plist_iov"] < 0 or res["plist_iov"] > 8 or res["plist_addr_off"] < 8 or
                res["plist_addr_off"] > 0x10 or res["plist_namelen"] < (0x10 - res["plist_addr_off"]) + 4 or
                res["plist_addr_off"] + res["plist_namelen"] > waiter_task_off or
                0x0c - res["plist_addr_off"] < 0):
            raise ValueError("layout plist derivado fora do schema: %s" % res)
        res["evidence"] = {
            "futex_frames": "sys_futex=0x%x do_futex=0x%x %s=0x%x (total 0x%x)" % (
                futex_frames["sys_futex"], futex_frames["do_futex"], futex_name,
                futex_frames[futex_name], futex_total),
            "send_frames": "sys_sendmmsg=0x%x __sys_sendmmsg=0x%x %s=0x%x (total 0x%x)" % (
                send_frames["sys_sendmmsg"], send_frames["__sys_sendmmsg"], send_inner_name,
                send_frames[send_inner_name], send_total),
            "rt_waiter_off": "rt_waiter=sp+0x%x em %s; waiter=dispatch-0x%x" % (
                rt_waiter_off, futex_name, futex_total - rt_waiter_off),
            "iovstack_off": "iovstack=sp+0x%x, address=sp+0x%x em %s" % (
                iov_off, addr_off, send_inner_name),
            "relative": "iovstack=waiter0x%x (iov=%d), address=waiter+0x%x, waiter->task=+0x%x -> namelen=%d" % (
                iov_rel, iov_entries, addr_rel, waiter_task_off, namelen),
        }
        return res

    def analyze(self):
        offsets = {}
        evidence = {}
        todos = []
        superroot = None
        details = {}
        if not self.md:
            return {"offsets": {k: "TODO" for k in [
                "_stext", "init_cred", "tcp_wmem_data", "__per_cpu_offset",
                "runqueues", "rb_erase", "current_chrooted", "rq_curr",
                "rq_idle", "task_fs", "task_nsproxy", "task_real_cred",
                "task_cred", "fs_root", "mnt_namespace_root", "page_offset",
                "task_size", "thread_size", "ghost_buf", "init_task",
                "init_fs", "init_nsproxy", "panic_on_oops"]},
                "superroot": {"method": "ghostlock-u32-write", "grsec_block": "TODO",
                              "grsec_lock": "TODO", "flags": {}, "apply": APPLY_FLAGS},
                "evidence": evidence, "todos": [{"field": "*", "why": "capstone ausente: " + self.cap_error}],
                "portal": {"init_uts_ns": "TODO", "task_comm_offset": "TODO", "evidence": {},
                           "todos": [{"field": "*", "why": "capstone ausente: " + self.cap_error}]},
                "details": details}

        def mark_todo(field, e, method=""):
            offsets[field] = "TODO"
            todos.append({"field": field, "method": method,
                          "why": "derivacao estatica falhou: %s" % e})
            self.log("[warn] %s: %s" % (field, e))

        # simbolos de funcao basicos
        for key in ("_stext", "rb_erase", "current_chrooted"):
            if key in self.syms:
                offsets[key] = self.syms[key]
                evidence[key] = "simbolo de funcao '%s' no kallsyms/ELF: 0x%x" % (key, self.syms[key])
            elif not self.legacy_v3:
                mark_todo(key, "simbolo ausente no kallsyms", "simbolo")

        # tcp_wmem ctl_table. O offset do campo proc_handler mudou entre
        # Linux 3.0 (struct ctl_table antigo: +0x18) e 4.9 (+0x14); deriva
        # testando os candidatos contra maxlen=12/mode=0644/simbolo real.
        try:
            tcp_va = self.find_str(b"tcp_wmem")
            if not tcp_va:
                raise ValueError("string tcp_wmem ausente")
            p_handlers = {x for x in (self.syms.get("proc_dointvec"),
                                      self.syms.get("proc_dointvec_minmax")) if x}
            tcp_entry = None
            tcp_hoff = None
            hits = [h for h in self.ptr_hits(tcp_va) if h + 0x24 <= len(self.raw)]
            for hoff in (0x14, 0x18, 0x10, 0x1c):
                matched = []
                for h in hits:
                    maxlen = self.u32(h + 8)
                    mode = struct.unpack_from("<H", self.raw, h + 12)[0]
                    handler = self.u32(h + hoff)
                    if maxlen == 12 and mode == 0o644 and (handler & ~1) in p_handlers:
                        matched.append(h)
                if matched:
                    self.ctl_handler_off = hoff
                    tcp_entry = matched[0]
                    tcp_hoff = hoff
                    break
            if tcp_entry is None:
                raise ValueError("entrada ctl_table tcp_wmem nao encontrada")
            offsets["tcp_wmem_data"] = self.base + tcp_entry + 4
            evidence["tcp_wmem_data"] = (
                "ctl_table 'tcp_wmem' @0x%x (maxlen=12, mode=0644, handler@+0x%x=0x%x); "
                "campo data (+4) @0x%x" % (self.base + tcp_entry, tcp_hoff,
                                           self.u32(tcp_entry + tcp_hoff),
                                           self.base + tcp_entry + 4))
            if self.legacy_v3:
                # campo .data aponta o array sysctl_tcp_wmem original (usado pelo
                # srpatch v3 para restaurar o ponteiro depois de zerar flag grsec)
                orig = self.u32(tcp_entry + 4)
                if self.is_kaddr(orig) and (orig & 3) == 0:
                    offsets["tcp_wmem_orig"] = orig
                    evidence["tcp_wmem_orig"] = (
                        "valor inicial do campo .data da ctl_table 'tcp_wmem' @0x%x = 0x%x" % (
                            self.base + tcp_entry + 4, orig))
                else:
                    raise ValueError("campo .data de tcp_wmem nao aponta array de kernel: 0x%x" % orig)
        except Exception as e:
            mark_todo("tcp_wmem_data", e, "ctl_table via string tcp_wmem + validacao maxlen/mode/handler")
            if self.legacy_v3:
                mark_todo("tcp_wmem_orig", e, "valor inicial do campo .data da ctl_table tcp_wmem")

        # superroot: tabela ctl_table 'grsecurity' -> filho de flags.
        # Linux 4.9 usa handler proc_dointvec_secure; grsec 2.x/Linux 3.0 usa
        # proc_dointvec/proc_dointvec_minmax (sem handler "secure"), com as
        # mesmas entradas data/grsec_lock/romount_protect. Deriva ambos.
        try:
            gr_va = self.find_str(b"grsecurity")
            child = None
            gr_entry = None
            for h in self.ptr_hits(gr_va or 0):
                if h + 0x24 > len(self.raw):
                    continue
                if self.u32(h) == gr_va and self.u32(h + 4) == 0 and self.u32(h + 8) == 0:
                    ch = self.u32(h + 16)
                    if self.base <= ch < self.base + len(self.raw):
                        child, gr_entry = ch, h
                        break
            if child is None:
                raise ValueError("entrada ctl_table 'grsecurity' com child nao encontrada")
            hoff = self.ctl_handler_off if self.ctl_handler_off is not None else 0x14
            secure = self.syms.get("proc_dointvec_secure")
            p_handlers = {x for x in (self.syms.get("proc_dointvec"),
                                      self.syms.get("proc_dointvec_minmax")) if x}
            entries = []
            off = self.va_off(child)
            for i in range(64):
                e = off + i * 0x24
                if e + 0x24 > len(self.raw):
                    break
                pn = self.u32(e)
                data = self.u32(e + 4)
                maxlen = self.u32(e + 8)
                mode = struct.unpack_from("<H", self.raw, e + 12)[0]
                handler = self.u32(e + hoff)
                if pn == 0 and data == 0 and maxlen == 0 and mode == 0 and handler == 0:
                    break
                entries.append({"name": self.cstr(pn) if pn else None, "data": data,
                                "maxlen": maxlen, "mode": mode, "handler": handler,
                                "entry": self.base + e})
            sec = [e for e in entries if e["name"] and secure and (e["handler"] & ~1) == secure]
            legacy_mode = False
            if sec:
                flag_entries = [e for e in entries if e["name"] and (
                    (secure and (e["handler"] & ~1) == secure) or e["name"] == "romount_protect")]
            else:
                # fallback grsec 2.x: qualquer entrada do filho 'grsecurity' com
                # handler proc_dointvec* (exceto sysctls custom Roku "roku_*")
                flag_entries = [e for e in entries if e["name"]
                                and not e["name"].startswith("roku_")
                                and ((e["handler"] & ~1) in p_handlers or e["handler"] in p_handlers)]
                if not flag_entries:
                    raise ValueError("nenhuma entrada grsec com proc_dointvec_secure/proc_dointvec")
                legacy_mode = True
            grsec_block = min(e["data"] for e in flag_entries)
            if not (self.is_kaddr(grsec_block) and (grsec_block & 3) == 0):
                raise ValueError("grsec_block invalido: 0x%x" % grsec_block)
            flags = {e["name"]: e["data"] - grsec_block for e in flag_entries}
            lock_e = next((e for e in entries if e["name"] == "grsec_lock"), None)
            if lock_e is None:
                raise ValueError("grsec_lock ausente na tabela")
            grsec_lock = lock_e["data"]
            left_enabled = [x for x in LEFT_ENABLED if x in flags]
            apply_flags = [x for x in APPLY_FLAGS if x in flags] or list(APPLY_FLAGS)
            method = "ghostlock-v3-plist-tcp-wmem-zero" if legacy_mode else "ghostlock-u32-write"
            superroot = {
                "method": method,
                "grsec_block": grsec_block,
                "grsec_lock": grsec_lock,
                "apply": apply_flags,
                "flags": flags,
                "left_enabled": left_enabled if flags else list(LEFT_ENABLED),
                "verified": [],
                "lock_optional": False,
                "note": ("derivado estaticamente da ctl_table grsecurity @0x%x (child @0x%x, "
                         "handler@+0x%x%s); NAO validado na TV; escrever 0 (u32) em "
                         "grsec_block+offset, uma flag por corrida (docs/SUPERROOT.md)" % (
                             self.base + gr_entry, child, hoff,
                             " legado grsec/3.0" if legacy_mode else " proc_dointvec_secure")),
            }
            evidence["superroot"] = {
                "grsecurity_entry": "0x%x" % (self.base + gr_entry),
                "ctl_table_child": "0x%x" % child,
                "handler_offset": "0x%x" % hoff,
                "legacy_grsec_handlers": legacy_mode,
                "entries_count": len(entries),
                "entries": [{"name": e["name"], "data": "0x%x" % e["data"],
                             "offset_from_block": "0x%x" % (e["data"] - grsec_block),
                             "handler": "0x%x" % e["handler"], "mode": oct(e["mode"])}
                            for e in entries if e["name"]],
            }
            details["grsec_entries"] = entries
        except Exception as e:
            superroot = {"method": "ghostlock-u32-write", "grsec_block": "TODO", "grsec_lock": "TODO",
                         "apply": list(APPLY_FLAGS), "flags": {}, "left_enabled": list(LEFT_ENABLED),
                         "verified": [], "lock_optional": False,
                         "note": "TODO: ctl_table grsecurity nao derivada automaticamente"}
            mark_todo("superroot", e, "ctl_table grsecurity + proc_dointvec_secure/proc_dointvec")

        # init_cred
        try:
            if "init_cred" in self.syms and self._looks_like_cred(self.syms["init_cred"]):
                ic = self.syms["init_cred"]
                evidence["init_cred"] = "simbolo init_cred no ELF: 0x%x (validado struct cred)" % ic
                offsets["init_cred"] = ic
            else:
                cands = {}
                for ins in self.disasm("prepare_kernel_cred", 0x220):
                    l = self.lit(ins)
                    if l and _cred_literal_ok(l) and self._looks_like_cred(l):
                        cands[l] = ins.address
                if len(cands) != 1:
                    raise ValueError("candidatos init_cred=%s" % [hex(x) for x in cands])
                ic, src = next(iter(cands.items()))
                offsets["init_cred"] = ic
                evidence["init_cred"] = (
                    "literal de prepare_kernel_cred @0x%x (branch daemon==NULL) aponta 0x%x; "
                    "validado struct cred (usage>0, uids/gids=0, caps completas)" % (src, ic))
        except Exception as e:
            mark_todo("init_cred", e, "literal de prepare_kernel_cred + validacao struct cred")

        # init_idle -> __per_cpu_offset, runqueues, rq_curr/rq_idle
        runq_reg = None
        try:
            insns = self.disasm("init_idle", 0x180)
            percpu = runq = None
            idx_ins = None
            for idx, ins in enumerate(insns):
                if ins.mnemonic.startswith("ldr"):
                    lit = self.lit(ins)
                    if lit and _cred_literal_ok(lit):
                        dest = ins.reg_name(ins.operands[0].reg) if ins.operands and ins.operands[0].type == 1 else None
                        for j in range(idx + 1, min(idx + 16, len(insns))):
                            in2 = insns[j]
                            if in2.mnemonic.startswith("ldr"):
                                for op in in2.operands:
                                    if op.type == 3 and op.mem.base != 0 and op.mem.index != 0:
                                        if in2.reg_name(op.mem.base) == dest:
                                            percpu, idx_ins = lit, j
                                            break
                            if percpu:
                                break
                    if percpu:
                        break
            if percpu is None or idx_ins is None:
                raise ValueError("literal __per_cpu_offset/ldr indexado ausente em init_idle")
            iddest = insns[idx_ins].reg_name(insns[idx_ins].operands[0].reg)
            # O compilador pode carregar o literal de runqueues antes ou depois do
            # ldr indexado de __per_cpu_offset; procurar em toda a init_idle.
            for k in range(0, min(len(insns), 64)):
                ins = insns[k]
                if not ins.mnemonic.startswith("ldr"):
                    continue
                lit = self.lit(ins)
                if not (lit and _cred_literal_ok(lit)):
                    continue
                dest = ins.reg_name(ins.operands[0].reg) if ins.operands and ins.operands[0].type == 1 else None
                if not dest:
                    continue
                for j in range(max(0, k - 12), min(k + 16, len(insns))):
                    if j == k:
                        continue
                    in2 = insns[j]
                    if in2.mnemonic.startswith("add"):
                        regs_ = [in2.reg_name(op.reg) for op in in2.operands if op.type == 1]
                        if len(regs_) >= 2:
                            ok1 = regs_[0] == dest and iddest in regs_[1:]
                            ok2 = len(regs_) >= 3 and dest in regs_[1:] and iddest in regs_[1:]
                            if ok1 or ok2:
                                runq, runq_reg = lit, regs_[0]
                                break
                if runq:
                    break
            if percpu is None or runq is None:
                raise ValueError("literais __per_cpu_offset/runqueues nao identificados")
            offsets["__per_cpu_offset"] = percpu
            offsets["runqueues"] = runq
            evidence["__per_cpu_offset"] = (
                "literal @0x%x lido em init_idle e usado como base de __per_cpu_offset[cpu] "
                "(ldr [base, cpu, lsl #2])" % insns[0].address if False else
                "literal em init_idle (ldr indexado lsl #2) = 0x%x" % percpu)
            evidence["runqueues"] = (
                "literal em init_idle somado a __per_cpu_offset[cpu] (per-cpu runqueues) = 0x%x" % runq)
            # rq stores no mesmo register
            st = []
            for ins in insns:
                if ins.mnemonic.startswith("str"):
                    m = self.mem(ins)
                    if m and m[0] == runq_reg:
                        src = ins.reg_name(ins.operands[0].reg) if ins.operands[0].type == 1 else None
                        st.append((m[1], src))
            pairs = []
            for i, (o1, s1) in enumerate(st):
                for o2, s2 in st[i + 1:]:
                    if s1 == s2 and o1 != o2 and abs(o1 - o2) == 4 and 0x200 < min(o1, o2) < 0x800:
                        pairs.append(tuple(sorted((o1, o2))))
            if not pairs:
                raise ValueError("stores rq->curr/idle nao encontrados em init_idle: %s" % st)
            c, idl = pairs[0]
            offsets["rq_curr"], offsets["rq_idle"] = c, idl
            evidence["rq_curr"] = "init_idle: store do task idle em rq+0x%x (campo curr de struct rq)" % c
            evidence["rq_idle"] = "init_idle: store do task idle em rq+0x%x (campo idle, vizinho +4)" % idl
        except Exception as e:
            mark_todo("__per_cpu_offset", e, "literal + ldr indexado em init_idle")
            mark_todo("runqueues", e, "literal somado a per_cpu_offset em init_idle")
            mark_todo("rq_curr", e, "store em init_idle")
            mark_todo("rq_idle", e, "store em init_idle")

        task_fs = task_ns = None
        # task_real_cred / task_cred via commit_creds
        try:
            insns = self.disasm("commit_creds", 0x260)
            idx0, taskreg, _ = self.find_task_context(insns)
            if not taskreg:
                raise ValueError("taskreg (current_thread_info()->task +0xc) nao encontrado")
            # rastreia o novo cred (arg r0) ate os stores em task->real_cred/cred;
            # ignora stores de outros valores (ex.: task+0x290 = 0)
            cred_regs = {"r0"}
            cred_stack = set()
            cred_offs = []
            for ins in insns:
                ops = ins.operands
                if ins.mnemonic.startswith("mov") and len(ops) == 2 and ops[0].type == 1 and ops[1].type == 1:
                    dst = ins.reg_name(ops[0].reg)
                    src = ins.reg_name(ops[1].reg)
                    if src in cred_regs:
                        cred_regs.add(dst)
                    else:
                        cred_regs.discard(dst)
                elif ins.mnemonic.startswith("ldr") and len(ops) >= 2 and ops[0].type == 1:
                    m = self.mem(ins)
                    dst = ins.reg_name(ops[0].reg)
                    if m and m[0] == "sp" and m[1] in cred_stack:
                        cred_regs.add(dst)
                    else:
                        cred_regs.discard(dst)
                elif ins.mnemonic.startswith("str") and len(ops) >= 2 and ops[0].type == 1:
                    m = self.mem(ins)
                    src = ins.reg_name(ops[0].reg)
                    if m and m[0] == "sp" and src in cred_regs:
                        cred_stack.add(m[1])
                    elif m and m[0] == taskreg and src in cred_regs and 0x200 < m[1] < 0x900:
                        cred_offs.append(m[1])
            # preserva a ordem dos stores: Linux grava real_cred antes de cred
            # em algumas versoes (4.9: 0x4cc<0x510; 3.0: 0x31c>0x29c).
            def _uniq_order(xs):
                out = []
                for x in xs:
                    if x not in out:
                        out.append(x)
                return out
            cred_offs = _uniq_order(cred_offs)
            stores = {}
            if len(cred_offs) == 2:
                stores["newcred"] = cred_offs
            else:
                for ins in insns:
                    if ins.mnemonic.startswith("str"):
                        m = self.mem(ins)
                        if m and m[0] == taskreg:
                            src = ins.reg_name(ins.operands[0].reg) if ins.operands[0].type == 1 else None
                            stores.setdefault(src, []).append(m[1])
            credpair = None
            for src, offs in stores.items():
                offs = _uniq_order(offs)
                if len(offs) == 2 and abs(offs[0] - offs[1]) > 4 and 0x200 < min(offs) and max(offs) < 0x900:
                    credpair = (offs[0], offs[1])
                    break
            if not credpair:
                raise ValueError("pares de store de cred nao encontrados: %s" % stores)
            offsets["task_real_cred"], offsets["task_cred"] = credpair
            evidence["task_real_cred"] = (
                "commit_creds: primeiro store do novo cred em task+0x%x (real_cred)" % credpair[0])
            evidence["task_cred"] = (
                "commit_creds: segundo store do novo cred em task+0x%x (cred)" % credpair[1])
        except Exception as e:
            mark_todo("task_real_cred", e, "stores de cred em commit_creds")
            mark_todo("task_cred", e, "stores de cred em commit_creds")

        def task_alias_offset(fname):
            insns = self.disasm(fname, 0x1a0)
            aliases = {"r0"}
            for ins in insns[:12]:
                if ins.mnemonic.startswith("mov") and len(ins.operands) == 2 and ins.operands[1].type == 1:
                    src = ins.reg_name(ins.operands[1].reg)
                    dst = ins.reg_name(ins.operands[0].reg)
                    if src in aliases:
                        aliases.add(dst)
            loads = set()
            stores = set()
            for ins in insns:
                m = self.mem(ins)
                if m and m[0] in aliases and 0x200 < m[1] < 0x900:
                    if ins.mnemonic.startswith("ldr"):
                        loads.add(m[1])
                    if ins.mnemonic.startswith("str"):
                        stores.add(m[1])
            return loads & stores

        try:
            cand = task_alias_offset("exit_fs")
            if len(cand) != 1:
                raise ValueError("candidatos task_fs=%s" % sorted(cand))
            task_fs = cand.pop()
            offsets["task_fs"] = task_fs
            evidence["task_fs"] = "exit_fs: ldr/str do ponteiro fs em task+0x%x" % task_fs
        except Exception as e:
            mark_todo("task_fs", e, "load/store em exit_fs")

        try:
            cand = task_alias_offset("switch_task_namespaces")
            if len(cand) != 1:
                raise ValueError("candidatos task_nsproxy=%s" % sorted(cand))
            task_ns = cand.pop()
            offsets["task_nsproxy"] = task_ns
            evidence["task_nsproxy"] = "switch_task_namespaces: ldr/str de nsproxy em task+0x%x" % task_ns
        except Exception as e:
            mark_todo("task_nsproxy", e, "load/store em switch_task_namespaces")

        # ghostlock v2: init_task (refs de init_cred em real_cred/cred) + init_fs/init_nsproxy
        try:
            ic = offsets.get("init_cred")
            trc = offsets.get("task_real_cred")
            tc = offsets.get("task_cred")
            if not (isinstance(ic, int) and isinstance(trc, int) and isinstance(tc, int)):
                raise ValueError("init_cred/task_real_cred/task_cred ausentes")
            cands = {}
            for off in self.ptr_hits(ic):
                va = self.base + off
                for key, disp in (("task_real_cred", trc), ("task_cred", tc)):
                    b = va - disp
                    if b >= self.base and b < 0xfff00000 and (b & 3) == 0:
                        cands.setdefault(b, set()).add(key)
            good = []
            tfs = offsets.get("task_fs")
            tns = offsets.get("task_nsproxy")
            for b, keys in sorted(cands.items()):
                if keys != {"task_real_cred", "task_cred"}:
                    continue
                fs = ns = None
                for key, out in (("task_fs", "fs"), ("task_nsproxy", "ns")):
                    off = offsets.get(key)
                    if isinstance(off, int):
                        o = self.va_off(b + off)
                        if 0 <= o <= len(self.raw) - 4:
                            v = self.u32(o)
                            if key == "task_fs":
                                fs = v
                            else:
                                ns = v
                if self.is_kaddr(fs) and self.is_kaddr(ns):
                    good.append((b, fs, ns))
            if len(good) != 1:
                raise ValueError("candidatos init_task=%s" % [hex(x[0]) for x in good])
            it, fs, ns = good[0]
            offsets["init_task"] = it
            offsets["init_fs"] = fs
            offsets["init_nsproxy"] = ns
            evidence["init_task"] = (
                "init_task derivado dos ponteiros para init_cred(0x%x) em task+0x%x e task+0x%x: 0x%x" % (
                    ic, trc, tc, it))
            evidence["init_fs"] = "init_task(0x%x)+task_fs(0x%x) = 0x%x" % (it, tfs, fs)
            evidence["init_nsproxy"] = "init_task(0x%x)+task_nsproxy(0x%x) = 0x%x" % (it, tns, ns)
        except Exception as e:
            mark_todo("init_task", e, "refs de init_cred em task_real_cred/task_cred")
            mark_todo("init_fs", e, "init_task+task_fs")
            mark_todo("init_nsproxy", e, "init_task+task_nsproxy")

        # ghost_buf: buffer estatico de 20 bytes zerado/copiado por write_CMA_threshold_proc
        try:
            if self.legacy_v3:
                raise StopIteration
            if "write_CMA_threshold_proc" not in self.syms:
                details["stamp_mode_hint"] = "classic (write_CMA_threshold_proc ausente no kallsyms; /proc/CMA_threshold provavelmente ausente)"
                ic_ph = offsets.get("init_cred")
                gb = (ic_ph - 8) & ~3 if isinstance(ic_ph, int) and ic_ph >= 0x1000 else None
                if gb is None or gb < self.base or gb >= 0xfff00000:
                    raise ValueError("simbolo write_CMA_threshold_proc ausente")
                offsets["ghost_buf"] = gb
                evidence["ghost_buf"] = (
                    "placeholder alinhado @0x%x (init_cred-8; write_CMA_threshold_proc ausente; "
                    "nao escrito no modo classic)" % gb)
                raise StopIteration
            memzero = self.syms.get("__memzero") or self.syms.get("memset")
            insns = self.disasm("write_CMA_threshold_proc", 0x400)
            gb = None
            for i, ins in enumerate(insns):
                if not (ins.mnemonic.startswith("bl") and memzero and self.branch_targets(ins) == memzero):
                    continue
                for j in range(i - 1, max(-1, i - 14), -1):
                    y = insns[j]
                    if not y.mnemonic.startswith("mov") or not y.op_str.replace(" ", "").startswith("r0,"):
                        continue
                    reg = y.op_str.split(",", 1)[1].strip()
                    if not reg.startswith("r") or reg == "r0":
                        break
                    for k in range(j - 1, max(-1, j - 14), -1):
                        x = insns[k]
                        l = self.lit(x)
                        if l and self.base <= l < 0xfff00000:
                            try:
                                if x.mnemonic.startswith("ldr") and x.reg_name(x.operands[0].reg) == reg:
                                    gb = l
                                    break
                            except Exception:
                                pass
                    if gb:
                        break
                if gb:
                    break
            if gb is None:
                raise ValueError("literal do buffer de 20 bytes nao localizado em write_CMA_threshold_proc")
            if gb & 3:
                raise ValueError("ghost_buf desalinhado: 0x%x" % gb)
            offsets["ghost_buf"] = gb
            evidence["ghost_buf"] = (
                "write_CMA_threshold_proc: buffer estatico de 20 bytes (__memzero(...,0x14)) @0x%x" % gb)
        except StopIteration:
            pass
        except Exception as e:
            mark_todo("ghost_buf", e, "literal em write_CMA_threshold_proc + __memzero 0x14")

        # panic_on_oops: checagem (ldr literal; ldr [reg]; cbz) apos oops_exit em die()
        try:
            if self.legacy_v3:
                raise StopIteration
            insns = self.disasm("die", 0x400)
            ox = self.syms.get("oops_exit")
            po = None
            for i, ins in enumerate(insns):
                if not (ox and ins.mnemonic.startswith("bl") and self.branch_targets(ins) == ox):
                    continue
                for j in range(i + 1, min(i + 48, len(insns) - 2)):
                    x = insns[j]
                    l = self.lit(x)
                    if not l or not (self.base <= l < 0xfff00000):
                        continue
                    y, z = insns[j + 1], insns[j + 2]
                    if not (y.mnemonic.startswith("ldr") and z.mnemonic.startswith("cbz")):
                        continue
                    try:
                        m = self.mem(y)
                        xd = x.reg_name(x.operands[0].reg)
                        if m and m[1] == 0 and m[0] == xd:
                            po = l
                            break
                    except Exception:
                        pass
                if po:
                    break
            if po is None:
                raise ValueError("variavel de panic_on_oops nao localizada em die")
            offsets["panic_on_oops"] = po
            evidence["panic_on_oops"] = (
                "die(): apos oops_exit, ldr literal 0x%x -> ldr [rX] -> cbz decide panic()" % po)
        except StopIteration:
            pass
        except Exception as e:
            if not self.legacy_v3:
                mark_todo("panic_on_oops", e, "padrao ldr literal/ldr/cbz em die apos oops_exit")

        # current_chrooted -> cadeia task->nsproxy->mnt_ns->root, fs_root
        try:
            if self.legacy_v3:
                raise StopIteration
            insns = self.disasm("current_chrooted", 0x1a0)
            idx0, ti_reg, _ = self.find_task_context(insns)
            if not ti_reg:
                raise ValueError("task nao localizado em current_chrooted")
            reg = ti_reg
            chain = []
            start = idx0 + 1
            for _ in range(4):
                found = None
                for k in range(start, len(insns)):
                    in2 = insns[k]
                    if in2.mnemonic.startswith("ldr"):
                        m = self.mem(in2)
                        if m and m[0] == reg:
                            dest = in2.reg_name(in2.operands[0].reg)
                            found = (k, dest, m[1])
                            break
                if not found:
                    break
                k, dest, disp = found
                chain.append((disp, dest))
                reg = dest
                start = k + 1
            if len(chain) >= 3 and task_ns is not None and chain[0][0] == task_ns:
                offsets["mnt_namespace_root"] = chain[2][0]
                evidence["mnt_namespace_root"] = (
                    "current_chrooted: task->nsproxy(+0x%x)->mnt_ns(+0x%x)->root(+0x%x)" % (
                        chain[0][0], chain[1][0], chain[2][0]))
            else:
                raise ValueError("cadeia nsproxy/mnt_ns/root inesperada: %s" % chain)
            # fs_root: achar load do task_fs em current_chrooted e o par de loads fs+root/+4
            fsreg = None
            for in2 in insns:
                if in2.mnemonic.startswith("ldr") and task_fs is not None:
                    m = self.mem(in2)
                    if m and m[1] == task_fs:
                        fsreg = in2.reg_name(in2.operands[0].reg)
                        break
            if not fsreg:
                raise ValueError("registrador fs nao localizado em current_chrooted")
            fs_offs = []
            for in2 in insns:
                if in2.mnemonic.startswith("ldr"):
                    m = self.mem(in2)
                    if m and m[0] == fsreg and 0 < m[1] < 0x80:
                        fs_offs.append(m[1])
                        if in2.mnemonic.startswith("ldrd"):
                            fs_offs.append(m[1] + 4)
            pair = [(x, y) for x in fs_offs for y in fs_offs if y == x + 4]
            if not pair:
                raise ValueError("par fs->root nao encontrado: %s" % fs_offs)
            fr = min(pair[0])
            offsets["fs_root"] = fr
            evidence["fs_root"] = "current_chrooted: current->fs lido em task+0x%x; fs->root em fs+0x%x (+dentry em +0x%x)" % (
                task_fs, fr, fr + 4)
        except StopIteration:
            pass
        except Exception as e:
            if not self.legacy_v3:
                if "mnt_namespace_root" not in offsets:
                    mark_todo("mnt_namespace_root", e, "cadeia task->nsproxy->mnt_ns->root em current_chrooted")
                if "fs_root" not in offsets:
                    mark_todo("fs_root", e, "par de loads fs->root em current_chrooted")

        # thread_size via current_thread_info (chamada ou inline bfc stack mask)
        try:
            shift = None
            insns = self.disasm("current_thread_info", 0x100)
            sh_lsr = set()
            sh_lsl = set()
            for ins in insns:
                m = re.search(r"#(0x[0-9a-f]+|\d+)", ins.op_str)
                if not m:
                    continue
                n = int(m.group(1), 0)
                if 8 <= n <= 16:
                    if ins.mnemonic.startswith("lsr"):
                        sh_lsr.add(n)
                    if ins.mnemonic.startswith("lsl"):
                        sh_lsl.add(n)
            both = sh_lsr & sh_lsl
            if len(both) == 1:
                shift = both.pop()
                ev = "current_thread_info mascara stack com lsr/lsl #%d => THREAD_SIZE=0x%x" % (shift, 1 << shift)
            else:
                for fname in ("commit_creds", "current_chrooted"):
                    fi = self.disasm(fname, 0x1a0)
                    _, _, sh = self.find_task_context(fi)
                    if sh:
                        shift = sh
                        ev = ("%s: stack mask inline (bfc/bic) limpa %d bits => THREAD_SIZE=0x%x" % (
                            fname, sh, 1 << sh))
                        break
            if shift is None:
                raise ValueError("shifts current_thread_info=%s/%s" % (sh_lsr, sh_lsl))
            offsets["thread_size"] = 1 << shift
            evidence["thread_size"] = ev
        except Exception as e:
            mark_todo("thread_size", e, "shifts lsr/lsl em current_thread_info ou bfc inline")

        # page_offset / task_size
        try:
            page_offset = self.base & ~0x0fffffff
            offsets["page_offset"] = page_offset
            evidence["page_offset"] = (
                "base da imagem 0x%x arredondada a 16MiB (ARM PAGE_OFFSET; consiste com _stext 0x%x)" % (
                    self.base, offsets.get("_stext", 0)))
            lits = []
            try:
                from capstone.arm import ARM_OP_IMM
            except Exception:
                ARM_OP_IMM = None
            for ins in self.disasm("arch_get_unmapped_area", 0x300):
                l = self.lit(ins)
                if l and page_offset - 0x08000000 <= l < page_offset:
                    lits.append(l)
                if ARM_OP_IMM is not None:
                    for op in ins.operands:
                        if op.type == ARM_OP_IMM:
                            v = op.imm & 0xffffffff
                            if page_offset - 0x08000000 <= v < page_offset:
                                lits.append(v)
            if not lits:
                raise ValueError("literal/imediato de TASK_SIZE nao encontrado em arch_get_unmapped_area")
            task_size = collections.Counter(lits).most_common(1)[0][0]
            offsets["task_size"] = task_size
            evidence["task_size"] = (
                "literal %s em arch_get_unmapped_area (limite de endereco user-space; "
                "equivalente a TASK_SIZE deste kernel)" % ("0x%x" % task_size))
        except Exception as e:
            if "page_offset" not in offsets:
                mark_todo("page_offset", e, "base da imagem")
            if "task_size" not in offsets:
                mark_todo("task_size", e, "literal em arch_get_unmapped_area")

        # GhostLock v3 (plist 3.0): layout de stack derivado da disassembly
        try:
            pl = self._derive_plist_layout()
            for k in ("plist_iov", "plist_addr_off", "plist_namelen"):
                offsets[k] = pl[k]
            evidence["plist_layout"] = pl["evidence"]
        except Exception as e:
            if self.legacy_v3:
                mark_todo("plist_iov", e, "frames futex/sendmmsg + rt_waiter + verify_iovec")
                mark_todo("plist_addr_off", e, "frames futex/sendmmsg + rt_waiter + verify_iovec")
                mark_todo("plist_namelen", e, "frames futex/sendmmsg + rt_waiter + verify_iovec")

        it_req = ["_stext", "init_cred", "tcp_wmem_data", "__per_cpu_offset", "runqueues",
                  "rb_erase", "current_chrooted", "rq_curr", "rq_idle", "task_fs",
                  "task_nsproxy", "task_real_cred", "task_cred", "fs_root",
                  "mnt_namespace_root", "page_offset", "task_size", "thread_size",
                  "ghost_buf", "init_task", "init_fs", "init_nsproxy", "panic_on_oops"]
        if self.legacy_v3:
            it_req = ["_stext", "init_cred", "tcp_wmem_data", "tcp_wmem_orig",
                      "__per_cpu_offset", "runqueues", "rq_curr", "rq_idle", "task_fs",
                      "task_nsproxy", "task_real_cred", "task_cred", "init_task",
                      "init_fs", "init_nsproxy", "page_offset", "task_size",
                      "thread_size", "plist_iov", "plist_addr_off", "plist_namelen"]
        for k in it_req:
            offsets.setdefault(k, "TODO")

        # Portal dev DCL/root_orch3: init_uts_ns (init_nsproxy.uts_ns) + task->comm
        # Ficam em analysis.portal (nao alteram os 23 offsets do schema).
        portal = {"init_uts_ns": "TODO", "task_comm_offset": "TODO"}
        portal_evidence = {}
        portal_todos = []
        try:
            ns = offsets.get("init_nsproxy")
            if not isinstance(ns, int):
                raise ValueError("init_nsproxy ausente")
            o = self.va_off(ns + 4)
            if o < 0 or o > len(self.raw) - 4:
                raise ValueError("init_nsproxy+4 fora da imagem")
            uts = self.u32(o)
            if not self.is_kaddr(uts):
                raise ValueError("init_nsproxy.uts_ns nao e endereco de kernel: 0x%x" % uts)
            uo = self.va_off(uts)
            if uo < 0 or uo > len(self.raw) - 8:
                raise ValueError("init_uts_ns fora da imagem: 0x%x" % uts)
            name = self.cstr(uts + 4)
            if not (name and name.startswith("Linux")):
                raise ValueError("init_uts_ns sem assinatura 'Linux' em +4 (0x%x)" % uts)
            portal["init_uts_ns"] = uts
            portal_evidence["init_uts_ns"] = (
                "init_nsproxy(0x%x)+4 aponta para init_uts_ns 0x%x; assinatura '%s' em +4" % (
                    ns, uts, name[:16]))
        except Exception as e:
            portal_todos.append({"field": "init_uts_ns", "why": "derivacao estatica falhou: %s" % e,
                                 "method": "init_nsproxy+4 -> uts_ns + assinatura Linux"})
            self.log("[warn] init_uts_ns: %s" % e)
        try:
            copy_names = {self.syms.get(x) for x in ("strlcpy", "strncpy", "strscpy", "memcpy", "memmove")}
            copy_names.discard(None)
            cands = []
            for fname, argreg in (("__set_task_comm", "r0"), ("__get_task_comm", "r2")):
                insns = self.disasm(fname, 0x200)
                if not insns:
                    continue
                aliases = {argreg}
                for ins in insns[:16]:
                    if (ins.mnemonic.startswith("mov") and len(ins.operands) == 2 and
                            ins.operands[0].type == 1 and ins.operands[1].type == 1):
                        dst = ins.reg_name(ins.operands[0].reg)
                        src = ins.reg_name(ins.operands[1].reg)
                        if src in aliases:
                            aliases.add(dst)
                for idx, ins in enumerate(insns):
                    if not ins.mnemonic.startswith("add") or len(ins.operands) < 3:
                        continue
                    if ins.operands[0].type != 1 or ins.operands[1].type != 1 or ins.operands[2].type != 2:
                        continue
                    src = ins.reg_name(ins.operands[1].reg)
                    dst = ins.reg_name(ins.operands[0].reg)
                    imm = ins.operands[2].imm & 0xffffffff
                    if src not in aliases or not (0x100 <= imm < 0x1000) or (imm & 3):
                        continue
                    if fname == "__get_task_comm" and dst != "r1":
                        continue
                    hit = False
                    for j in range(idx + 1, min(len(insns), idx + 10)):
                        y = insns[j]
                        if (y.mnemonic.startswith(("mov", "add", "ldr", "sub")) and
                                y.operands and y.operands[0].type == 1 and
                                y.reg_name(y.operands[0].reg) == dst and j > idx + 1):
                            break
                        if y.mnemonic.startswith("bl") and self.branch_targets(y) in copy_names:
                            if fname == "__set_task_comm":
                                for k in range(idx + 1, j + 1):
                                    z = insns[k]
                                    if (z.mnemonic.startswith("mov") and len(z.operands) >= 2 and
                                            z.operands[0].type == 1 and z.operands[1].type == 2 and
                                            z.reg_name(z.operands[0].reg) == "r2" and
                                            (z.operands[1].imm & 0xffffffff) == 0x10):
                                        hit = True
                                        break
                            else:
                                hit = True
                            if hit:
                                break
                    if hit:
                        cands.append((imm, fname))
            uniq = sorted(set(c[0] for c in cands))
            if len(uniq) != 1:
                raise ValueError("candidatos task_comm=%s" % [hex(x) for x in uniq])
            comm = uniq[0]
            portal["task_comm_offset"] = comm
            portal_evidence["task_comm_offset"] = (
                "task_struct.comm+0x%x derivado de %s (add imediato + copia com len 0x10/strlcpy/strncpy)" % (
                    comm, ", ".join(sorted(set(c[1] for c in cands)))))
        except Exception as e:
            comm = None
            it = offsets.get("init_task")
            if isinstance(it, int):
                o = self.va_off(it)
                if 0 <= o < len(self.raw) - 0x40:
                    chunk = self.raw[o:o + 0x1000]
                    for needle in (b"swapper\0", b"swapper/0\0"):
                        pos = chunk.find(needle)
                        while pos >= 0:
                            if pos % 4 == 0 and 0x40 <= pos < 0x1000:
                                comm = pos
                                break
                            pos = chunk.find(needle, pos + 1)
                        if comm is not None:
                            break
            if comm is not None:
                portal["task_comm_offset"] = comm
                portal_evidence["task_comm_offset"] = (
                    "task_struct.comm+0x%x derivado do init_task.comm 'swapper' na imagem (fallback; %s)" % (comm, e))
            else:
                portal_todos.append({"field": "task_comm_offset", "why": "derivacao estatica falhou: %s" % e,
                                     "method": "__set_task_comm/__get_task_comm + add imediato comm"})
                self.log("[warn] task_comm_offset: %s" % e)

        return {
            "offsets": offsets,
            "superroot": superroot,
            "evidence": evidence,
            "todos": todos,
            "portal": {"init_uts_ns": portal["init_uts_ns"],
                       "task_comm_offset": portal["task_comm_offset"],
                       "evidence": portal_evidence, "todos": portal_todos},
            "details": {"grsec_entries": details.get("grsec_entries", [])},
        }

    def _looks_like_cred(self, va):
        o = self.va_off(va)
        if o < 0 or o > len(self.raw) - 0x4c:
            return False
        usage = self.u32(o)
        if not (0 < usage < 100):
            return False
        if any(self.u32(o + i) != 0 for i in range(4, 0x24, 4)):
            return False
        # 4.9: caps 0x30..0x48 alternando ffffffff/0x3f; 3.0 grsec: seis
        # ffffffff deslocados (+0x34..0x48) e zerado em +0x30.
        caps = [self.u32(o + i) for i in range(0x30, 0x4c, 4)]
        if any(x not in (0, 0xffffffff, 0x3f) for x in caps):
            return False
        if caps.count(0xffffffff) < 3:
            return False
        if caps.count(0x3f) not in (0, 3):
            return False
        return True


def analyze_raw_kernel(raw, origin="kernel", log=print, base_hint=None, live_syms=None):
    """Analisa um kernel cru ARM (ELF ou raw com kallsyms embutido).

    live_syms: dict name->addr de /proc/kallsyms da TV (fallback se o kallsyms
    embutido nao for extraivel; tambem usado para conferir funcoes no scan MTD).
    """
    if raw[:4] == b"\x7fELF":
        image, base, syms, types, funcs = load_elf32(raw)
        tabmeta = {"source": "ELF .symtab", "symbols": len(syms)}
    else:
        try:
            tab = extract_kallsyms(raw)
            syms = tab["symbols"]
            types = tab["types"]
            funcs = None
            layout = tab.get("layout")
            base = tab.get("relative_base")
            if base is None:
                base = tab.get("base")
            if base_hint is not None and abs(base - base_hint) > 0x100000:
                base = base_hint
            image = raw
            tabmeta = dict(tab["meta"])
            if live_syms:
                tabmeta["live_syms_available"] = len(live_syms)
                for k, v in live_syms.items():
                    if k not in syms and isinstance(v, int):
                        syms[k] = v
                        types.setdefault(k, "T")
        except Exception as e0:
            if not live_syms:
                raise
            syms = {k: int(v) for k, v in live_syms.items() if isinstance(v, int)}
            types = {k: "T" for k in syms}
            funcs = sorted((a, n) for n, a in syms.items())
            base = base_hint or 0x80008000
            layout = None
            image = raw
            tabmeta = {"source": "/proc/kallsyms (live fallback)", "symbols": len(syms),
                       "embedded_error": str(e0)}
    key = sha256(raw)
    cached = _ANALYSIS_CACHE.get(key)
    if cached is None:
        an = KernelAnalyzer(image, base, syms, types, funcs, log=log, layout=layout)
        res = an.analyze()
        cached = {"analysis": res, "base": base, "kallsyms": tabmeta,
                  "symbols_count": len(syms), "image_size": len(image)}
        _ANALYSIS_CACHE[key] = cached
    return cached


# ---------------------------------------------------------------------------
# deteccao/validacao/extracao de containers (uImage, AImage, tar, squashfs)
# ---------------------------------------------------------------------------
UIMAGE_MAGIC = b"\x27\x05\x19\x56"
FDT_MAGIC = b"\xd0\x0d\xfe\xed"


def parse_fit_image(blob):
    """Extrai kernel comprimido de um FIT/FDT (Roku AImage kind 0x18 em 15.3.4+).

    O payload comeca com FDT (magic 0xd00dfeed, big-endian) e contem um membro
    gzip (ou xz) com o kernel cru; nao e um uImage classico.
    """
    if len(blob) < 40 or blob[:4] != FDT_MAGIC:
        raise ValueError("magic FDT/FIT ausente")
    total = struct.unpack_from(">I", blob, 4)[0]
    if total < 40 or total > len(blob):
        raise ValueError("FDT totalsize invalido (0x%x > %d)" % (total, len(blob)))
    fit = blob[:total]
    raw = None
    comp_name = None
    off = -1
    consumed = 0
    gz_off = fit.find(b"\x1f\x8b\x08")
    if gz_off >= 0:
        try:
            d = zlib.decompressobj(16 + zlib.MAX_WBITS)
            raw = d.decompress(fit[gz_off:]) + d.flush()
            comp_name = "gzip"
            off = gz_off
            consumed = len(fit) - gz_off - len(d.unused_data)
        except Exception:
            raw = None
            off = -1
    if raw is None:
        for magic, cname, wbits in ((b"\xfd7zXZ\x00", "xz", None), (b"\x5d\x00\x00", "lzma", lzma.FORMAT_ALONE)):
            p = fit.find(magic)
            if p < 0:
                continue
            try:
                if magic.startswith(b"\xfd7zXZ"):
                    raw = lzma.decompress(fit[p:])
                else:
                    raw = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE).decompress(fit[p:])
                comp_name = cname
                off = p
                consumed = len(fit) - p
                break
            except Exception:
                raw = None
    if raw is None or len(raw) < 1024 * 1024:
        raise ValueError("kernel comprimido (gzip/xz) nao encontrado no FIT/FDT")
    return {
        "format": "FIT/FDT",
        "fdt_size": total,
        "compression": comp_name,
        "compressed_offset": "0x%x" % off,
        "compressed_size": consumed,
        "compressed_sha256": sha256(fit[off:off + consumed]),
        "raw_size": len(raw),
        "raw_kernel": raw,
    }



def _looks_like_kernel_image(raw):
    """Assinatura minima de um kernel Linux cru/ELF/uImage (para validar descompressao)."""
    if len(raw) < 512:
        return False
    head = raw[:4096]
    if b"Linux version " in raw[:min(len(raw), 16 * 1024 * 1024)]:
        return True
    if head[:4] == b"\x7fELF" or head[:4] == UIMAGE_MAGIC or head[:4] == FDT_MAGIC:
        return True
    return False


def extract_embedded_kernel(data, log=None):
    """Extrai kernel Linux de um container auto-extraivel (stub ARM + LZMA/xz/gzip).

    Alguns uImages Roku antigos (ex.: 3.0.82-grsec do 4200X) declaram
    compression="none" no header, mas o payload e' um stub ARM que
    descomprime um stream LZMA embutido. Procura um stream valido e valida
    que o resultado parece kernel Linux. Retorna dict ou None.
    """
    if not isinstance(data, (bytes, bytearray)):
        return None
    data = bytes(data)
    attempts = 0

    def accept(out, comp, off, consumed):
        if len(out) < 1024 * 1024 and not _looks_like_kernel_image(out):
            return None
        if not _looks_like_kernel_image(out):
            return None
        info = {"raw": out, "inner_compression": comp,
                "inner_offset": "0x%x" % off,
                "inner_compressed_size": consumed}
        if log:
            log("[uimage] stub auto-extraivel detectado: %s em +0x%x -> %d B" % (
                comp, off, len(out)))
        return info

    # LZMA "alone" (FORMAT_ALONE): 1 byte props (0..224) + 4 bytes dict size LE.
    pos = 0
    while attempts < 64:
        pos = data.find(b"\x5d", pos)
        if pos < 0 or pos + 5 >= len(data):
            break
        props = data[pos]
        dict_size = struct.unpack_from("<I", data, pos + 1)[0]
        start = pos
        pos += 1
        if props >= 225 or dict_size < 0x1000 or dict_size > 0x10000000:
            continue
        attempts += 1
        try:
            dec = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
            out = dec.decompress(data[start:start + 128 * 1024 * 1024], max_length=128 * 1024 * 1024)
            if not dec.eof:
                # max_length pode ter parado antes do EOF; continua limitado
                pass
            consumed = len(data) - start - len(dec.unused_data)
            got = accept(out, "lzma", start, consumed)
            if got:
                return got
        except Exception:
            pass

    # XZ e gzip tambem podem estar embutidos apos stub
    for magic, fmt in ((b"\xfd7zXZ\x00", "xz"), (b"\x1f\x8b\x08", "gzip")):
        pos = 0
        tries = 0
        while tries < 16:
            pos = data.find(magic, pos)
            if pos < 0:
                break
            tries += 1
            try:
                if fmt == "xz":
                    dec = lzma.LZMADecompressor(format=lzma.FORMAT_XZ)
                    out = dec.decompress(data[pos:pos + 128 * 1024 * 1024], max_length=128 * 1024 * 1024)
                    consumed = len(data) - pos - len(dec.unused_data)
                else:
                    dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
                    out = dec.decompress(data[pos:pos + 128 * 1024 * 1024])
                    out += dec.flush()
                    consumed = len(data) - pos - len(dec.unused_data)
                got = accept(out, fmt, pos, consumed)
                if got:
                    return got
            except Exception:
                pass
            pos += 1
    return None


def parse_uimage(blob, log=None):
    """Valida e descompacta um uImage. Retorna dict ou levanta ValueError."""
    if len(blob) < 64 or blob[:4] != UIMAGE_MAGIC:
        raise ValueError("magic uImage ausente")
    magic, hcrc, dtime, usize, load, ep, dcrc, os_, arch, itype, comp, name = struct.unpack(
        ">IIIIIIIBBBB32s", blob[:64])
    hdr = bytearray(blob[:64])
    hdr[4:8] = b"\0\0\0\0"
    hcrc_calc = zlib.crc32(hdr) & 0xffffffff
    if hcrc_calc != hcrc:
        raise ValueError("uImage header CRC invalido (0x%08x != 0x%08x)" % (hcrc_calc, hcrc))
    if 64 + usize > len(blob):
        raise ValueError("uImage truncado (%d < %d)" % (len(blob), 64 + usize))
    payload = blob[64:64 + usize]
    dcrc_calc = zlib.crc32(payload) & 0xffffffff
    if dcrc_calc != dcrc:
        raise ValueError("uImage data CRC invalido (0x%08x != 0x%08x)" % (dcrc_calc, dcrc))
    comp_name = {0: "none", 1: "gzip", 2: "bzip2", 3: "lzma", 4: "lzo", 5: "lz4"}.get(comp & 0x0f, str(comp))
    raw = None
    if comp in (1, 2) and payload[:2] == b"\x1f\x8b":
        try:
            raw = gzip.decompress(payload)
        except Exception as e:
            raise ValueError("gzip do uImage falhou: %s" % e)
    elif comp == 2 and payload[:2] == b"BZ":
        try:
            import bz2
            raw = bz2.decompress(payload)
        except Exception as e:
            raise ValueError("bzip2 do uImage falhou: %s" % e)
    elif comp == 3 or payload[:1] == b"\x5d" or payload[:6] == b"\xfd7zXZ\x00":
        try:
            if payload[:6] == b"\xfd7zXZ\x00":
                raw = lzma.decompress(payload)
            else:
                raw = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE).decompress(payload)
        except Exception as e:
            try:
                raw = lzma.decompress(payload)
            except Exception as e2:
                raise ValueError("lzma/xz do uImage falhou: %s / %s" % (e, e2))
    elif comp == 0:
        raw = payload
        # uImage com header compression="none", mas payload e' stub ARM
        # auto-extraivel + LZMA (issue #11 / Roku 3.0.82-grsec).
        if not _looks_like_kernel_image(payload):
            emb = extract_embedded_kernel(payload, log=log)
            if emb:
                raw = emb.pop("raw")
                return {
                    "header_crc": "0x%08x" % hcrc, "header_crc_valid": True,
                    "data_crc": "0x%08x" % dcrc, "data_crc_valid": True,
                    "compression": comp_name, "self_extracting": True,
                    "self_extracting_format": emb.get("inner_compression"),
                    "self_extracting_offset": emb.get("inner_offset"),
                    "size": usize, "load": "0x%08x" % load,
                    "entry": "0x%08x" % ep, "os": os_, "arch": arch, "type": itype,
                    "name": name.split(b"\0")[0].decode("latin-1", "replace"),
                    "date_ts": dtime, "date_utc": utc_from_ts(dtime),
                    "compressed_sha256": sha256(payload), "raw_kernel": raw,
                }
    else:
        raise ValueError("compressao uImage nao suportada: %s" % comp_name)
    return {
        "header_crc": "0x%08x" % hcrc, "header_crc_valid": True,
        "data_crc": "0x%08x" % dcrc, "data_crc_valid": True,
        "compression": comp_name, "size": usize, "load": "0x%08x" % load,
        "entry": "0x%08x" % ep, "os": os_, "arch": arch, "type": itype,
        "name": name.split(b"\0")[0].decode("latin-1", "replace"),
        "date_ts": dtime, "date_utc": utc_from_ts(dtime),
        "compressed_sha256": sha256(payload), "raw_kernel": raw,
    }


def detect_kernel_version(raw):
    info = {}
    m = re.search(rb"Linux version ([0-9][^\s]*) \(([^)]*)\) \(gcc version ([^)]*)\) ([^\x00\n]*)", raw)
    if m:
        info["version"] = m.group(1).decode("latin-1", "replace")
        info["compiler_user"] = m.group(2).decode("latin-1", "replace")
        info["gcc"] = m.group(3).decode("latin-1", "replace")
        info["build_line"] = m.group(4).decode("latin-1", "replace")
        info["linux_version"] = m.group(0).decode("latin-1", "replace")
    m2 = re.search(rb"([0-9]+\.[0-9]+\.[0-9]+[^\x00\n]*?) (SMP[^\x00\n]*)", raw)
    if m2 and "build_line" not in info:
        info["build_line"] = m2.group(0).decode("latin-1", "replace")
    # build-info tipo DDG.04E05537A_@20251007_20:18 ou DDG.14E38300A
    bids = sorted(set(m.group(0).decode("latin-1", "replace") for m in
                      re.finditer(rb"[A-Z]{3}\.[0-9A-F]{8,}[A-Z]", raw)))
    if bids:
        info["build_ids"] = bids[:10]
    b = re.search(rb"(DDG\.[0-9A-F]{8,}[A-Z])_@([0-9]{8})_([0-9]{2}:[0-9]{2})", raw)
    if b:
        info["build_info"] = {
            "id": b.group(1).decode(), "date": b.group(2).decode(),
            "time": b.group(3).decode(),
        }
    dates = sorted(set(m.group(0).decode() for m in re.finditer(rb"20[0-9]{6}", raw)))
    if dates:
        info["date_strings"] = dates[:10]
    return info


def _metadata_from_aimage_or_blob(data):
    """Procura build-info embutido no AImage/membro (ex.: DDG.14E38300A + data/hora)."""
    out = {}
    ids = sorted(set(m.group(0).decode() for m in re.finditer(rb"DDG\.[0-9A-F]{8,}[A-Z]", data)))
    if ids:
        out["build_ids"] = ids
        m = re.search(rb"DDG\.([0-9A-F]{8,}[A-Z])", data)
        if m:
            win = data[max(0, m.start() - 32):m.end() + 512]
            d = re.search(rb"20[0-9]{6}", win)
            t = re.search(rb"(?<![0-9])[0-2][0-9]:[0-5][0-9](?![0-9])", win)
            bi = {"id": m.group(0).decode()}
            if d:
                bi["date"] = d.group(0).decode()
            if t:
                bi["time"] = t.group(0).decode()
            out["build_info"] = bi
    return out


def parse_aimage(data, source="aimage", role=None, context=None, log=print, live_syms=None):
    """Parseia container Roku AImage (imgARMcCprod) e processa secoes de kernel."""
    report = {"source": source, "format": "Roku AImage (imgARMcCprod)", "sections": [],
              "kernels": [], "warnings": [], "metadata": {}}
    report["metadata"].update(_metadata_from_aimage_or_blob(data))
    off = 0
    idx = 0
    while off + 256 <= len(data):
        if data[off + 8:off + 16] != b"imgARMcC":
            break
        f = struct.unpack_from("<15I", data, off)
        release, platform, kind, length, dlen, start, link, entry, flags, ts, host = f[4:]
        sec = {
            "index": idx, "offset": "0x%x" % off, "kind": "0x%x" % kind,
            "type": AIMAGE_TYPES.get(kind, "unknown"), "length": "0x%x" % length,
            "data_length": "0x%x" % dlen, "start": "0x%x" % start,
            "link": "0x%x" % link, "entry": "0x%x" % entry, "flags": "0x%x" % flags,
            "encryption_field": (flags >> 6) & 7,
            "timestamp": ts, "time_utc": utc_from_ts(ts),
            "release_id": "0x%x" % release, "platform_id": "0x%x" % platform,
        }
        if length < 256 or off + length > len(data) or start < 0 or start >= length:
            report["warnings"].append("secao AImage invalida em offset 0x%x (len=0x%x start=0x%x)" % (off, length, start))
            break
        payload = data[off + start:off + length]
        sec["payload_size"] = len(payload)
        sec["payload_sha256"] = sha256(payload)
        sec["payload_md5"] = md5(payload)
        report["sections"].append(sec)
        if kind == 24 or payload[:4] in (UIMAGE_MAGIC, FDT_MAGIC):
            if payload[:4] == FDT_MAGIC:
                try:
                    fit = parse_fit_image(payload)
                    raw = fit.pop("raw_kernel")
                    sec["fit"] = fit
                    verdict = analyze_kernel_blob(raw, origin="%s section%d kind=0x18" % (source, idx),
                                                  role=role, container="Roku AImage/FIT+FDT",
                                                  log=log, live_syms=live_syms)
                    verdict["aimage_metadata"] = report.get("metadata", {})
                    verdict["fit"] = fit
                    report["kernels"].append(verdict)
                except Exception as e:
                    report["warnings"].append("secao %d kind=0x%x FIT/FDT rejeitada: %s" % (idx, kind, e))
                    sec["kernel_error"] = str(e)
            else:
                try:
                    ui = parse_uimage(payload)
                    raw = ui.pop("raw_kernel")
                    sec["uimage"] = ui
                    verdict = analyze_kernel_blob(raw, origin="%s section%d kind=0x18" % (source, idx),
                                                  role=role, container="Roku AImage/uImage", log=log,
                                                  live_syms=live_syms)
                    verdict["aimage_metadata"] = report.get("metadata", {})
                    report["kernels"].append(verdict)
                except Exception as e:
                    report["warnings"].append("secao %d kind=0x%x candidata a kernel rejeitada: %s" % (idx, kind, e))
                    sec["kernel_error"] = str(e)
        off += length
        idx += 1
        # Firmware AImage em blocos alinhados (ex.: 04H.14E01227A) tem padding
        # zero entre imagens; procura o proximo cabecalho AImage apenas se o
        # intervalo for totalmente zero (nunca escaneia dentro de payload).
        if off + 256 <= len(data) and data[off + 8:off + 16] != b"imgARMcC":
            hit = data.find(b"imgARMcC", off + 8)
            if hit >= 0:
                cand = hit - 8
                if cand > off and all(b in (0, 0xff) for b in data[off:cand]):
                    off = cand
    report["parsed_end"] = "0x%x" % off
    report["remaining_bytes"] = len(data) - off
    return report


def analyze_kernel_blob(raw, origin="kernel", role=None, container="raw",
                        uimage_info=None, log=print, live_syms=None, base_hint=None):
    """Analisa bytes de kernel cru (vmlinux) e retorna dicionario de candidato/report."""
    key = sha256(raw)
    cached = _ANALYSIS_CACHE.get(key)
    try:
        if cached is None or (live_syms and not cached.get("live_checked")):
            an = analyze_raw_kernel(raw, origin=origin, log=log, base_hint=base_hint,
                                    live_syms=live_syms)
            an["live_checked"] = bool(live_syms)
            cached = an
        verdict = {
            "origin": origin, "container": container, "role": role,
            "raw_kernel_size": len(raw), "raw_kernel_sha256": key,
            "raw_kernel_md5": md5(raw),
            "kernel_info": detect_kernel_version(raw),
        }
        if uimage_info:
            verdict["uimage"] = uimage_info
        verdict["base"] = "0x%x" % cached["base"]
        verdict["kallsyms"] = cached["kallsyms"]
        verdict["symbols_count"] = cached["symbols_count"]
        verdict["analysis"] = cached["analysis"]
        if live_syms:
            offs = cached["analysis"].get("offsets", {})
            chk = {"matches": [], "mismatches": [], "checked": []}
            for k in ("_stext", "rb_erase", "current_chrooted"):
                if k in live_syms and isinstance(offs.get(k), int):
                    chk["checked"].append(k)
                    if offs[k] == live_syms[k]:
                        chk["matches"].append(k)
                    else:
                        chk["mismatches"].append({"field": k, "image": "0x%x" % offs[k],
                                                  "live": "0x%x" % live_syms[k]})
            verdict["live_kallsyms_check"] = chk
        return verdict
    except Exception as e:
        errv = {
            "origin": origin, "container": container, "role": role,
            "raw_kernel_size": len(raw), "raw_kernel_sha256": key,
            "raw_kernel_md5": md5(raw),
            "kernel_info": detect_kernel_version(raw),
            "error": "analise de simbolos/offsets falhou: %s" % e,
            "analysis": {"offsets": {}, "superroot": {"grsec_block": "TODO", "grsec_lock": "TODO",
                                                      "flags": {}}, "evidence": {},
                         "todos": [{"field": "*", "why": str(e)}]},
        }
        if uimage_info:
            errv["uimage"] = uimage_info
        return errv


def analyze_blob_recursive(data, origin="blob", role=None, context=None, log=print, depth=0, live_syms=None):
    """Detecta e processa ELF/uImage/gzip/xz/AImage/squashfs em um blob."""
    if depth > 3:
        return {"source": origin, "format": "limite de recursao", "kernels": [], "warnings": []}
    if len(data) >= 16 and data[8:16] == b"imgARMcC":
        return parse_aimage(data, source=origin, role=role, log=log, live_syms=live_syms)
    if data[:4] == FDT_MAGIC:
        rep = {"source": origin, "format": "FIT/FDT", "sections": [], "kernels": [], "warnings": []}
        try:
            fit = parse_fit_image(data)
            raw = fit.pop("raw_kernel")
            v = analyze_kernel_blob(raw, origin=origin, role=role, container="FIT/FDT",
                                    log=log, live_syms=live_syms)
            v["fit"] = fit
            rep["kernels"].append(v)
        except Exception as e:
            rep["warnings"].append("FIT/FDT rejeitado: %s" % e)
        return rep
    if data[:4] == UIMAGE_MAGIC:
        rep = {"source": origin, "format": "uImage", "sections": [], "kernels": [], "warnings": []}
        try:
            ui = parse_uimage(data)
            raw = ui.pop("raw_kernel")
            v = analyze_kernel_blob(raw, origin=origin, role=role, container="uImage",
                                    uimage_info=ui, log=log)
            rep["kernels"].append(v)
        except Exception as e:
            rep["warnings"].append("uImage rejeitado: %s" % e)
        return rep
    if data[:4] == b"\x7fELF":
        v = analyze_kernel_blob(data, origin=origin, role=role, container="ELF", log=log)
        return {"source": origin, "format": "ELF", "sections": [], "kernels": [v], "warnings": []}
    if data[:2] == b"\x1f\x8b":
        try:
            raw = gzip.decompress(data)
            if b"Linux version" in raw or raw[8:16] in (b"", b"") or True:
                v = analyze_kernel_blob(raw, origin=origin, role=role, container="gzip", log=log)
                return {"source": origin, "format": "gzip", "sections": [], "kernels": [v], "warnings": []}
        except Exception as e:
            return {"source": origin, "format": "gzip", "sections": [], "kernels": [],
                    "warnings": ["gzip falhou: %s" % e]}
    if data[:6] == b"\xfd7zXZ\x00" or data[:1] == b"\x5d":
        try:
            raw = lzma.decompress(data)
            v = analyze_kernel_blob(raw, origin=origin, role=role, container="lzma/xz", log=log)
            return {"source": origin, "format": "lzma/xz", "sections": [], "kernels": [v], "warnings": []}
        except Exception as e:
            return {"source": origin, "format": "lzma/xz", "sections": [], "kernels": [],
                    "warnings": ["lzma/xz falhou: %s" % e]}
    if data[:4] == b"hsqs":
        rep = {"source": origin, "format": "squashfs", "sections": [], "kernels": [], "warnings": []}
        tmp = tempfile.mkdtemp(prefix="miragem-sqfs-")
        try:
            if shutil_which("unsquashfs"):
                sq = os.path.join(tmp, "img.squashfs")
                open(sq, "wb").write(data)
                dst = os.path.join(tmp, "root")
                p = subprocess.run(["unsquashfs", "-q", "-d", dst, sq], capture_output=True, text=True, timeout=180)
                rep["steps"] = ["unsquashfs rc=%d" % p.returncode]
                if p.returncode == 0:
                    for root, _, files in os.walk(dst):
                        for fn in files:
                            if re.search(r"(uImage|zImage|vmlinux|Image|kernel|build-info|BUILD_PLID)", fn, re.I):
                                fp = os.path.join(root, fn)
                                sub = open(fp, "rb").read()
                                if len(sub) < 128 * 1024 * 1024:
                                    ch = analyze_blob_recursive(sub, origin=fp, role=role, log=log, depth=depth + 1)
                                    rep["kernels"].extend(ch.get("kernels", []))
                                    rep["warnings"].extend(ch.get("warnings", []))
            else:
                rep["warnings"].append("unsquashfs ausente")
        except Exception as e:
            rep["warnings"].append("squashfs: %s" % e)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        return rep
    if data[:4] == b"UBI#":
        return {"source": origin, "format": "UBI", "sections": [], "kernels": [],
                "warnings": ["UBI detectado; extraia/analise as imagens (ubidump/ubireader) e passe --kernel"]}
    # kernel auto-extraivel (stub ARM + LZMA/xz/gzip) sem header uImage
    if len(data) >= 1024 and not _looks_like_kernel_image(data):
        emb = extract_embedded_kernel(data, log=log)
        if emb:
            raw = emb.pop("raw")
            v = analyze_kernel_blob(raw, origin=origin, role=role,
                                    container="raw(self-extracting-%s)" % emb.get("inner_compression"),
                                    log=log)
            v["self_extracting"] = emb
            return {"source": origin, "format": "self-extracting(%s)" % emb.get("inner_compression"),
                    "sections": [], "kernels": [v], "warnings": [], "metadata": {"embedded": emb}}
    # candidato a kernel cru (ARM Linux): precisa ter kallsyms ou Linux version
    if data[:4] == b"\x01\x90\x8f\xe2" or (b"Linux version" in data and len(data) > 2 * 1024 * 1024):
        v = analyze_kernel_blob(data, origin=origin, role=role, container="raw", log=log)
        return {"source": origin, "format": "raw kernel", "sections": [], "kernels": [v], "warnings": []}
    # fallback: procurar uImage com CRC valido dentro do blob/dump (ex.: particao MTD)
    return scan_blob_for_uimages(data, origin=origin, role=role, log=log)


def scan_blob_for_uimages(data, origin="blob", role=None, log=print, max_candidates=8):
    rep = {"source": origin, "format": "raw blob/particao", "sections": [], "kernels": [],
           "warnings": [], "uimage_scan": {"magic_hits": 0, "crc_valid": 0, "rejected": []}}
    hits = []
    i = 0
    while True:
        i = data.find(UIMAGE_MAGIC, i)
        if i < 0:
            break
        hits.append(i)
        if len(hits) >= 128:
            break
        i += 1
    rep["uimage_scan"]["magic_hits"] = len(hits)
    seen = set()
    for off in hits:
        try:
            if off + 64 > len(data):
                continue
            blob = data[off:]
            hdr = blob[:64]
            fields = struct.unpack(">IIIIIIIBBBB32s", hdr)
            if fields[3] == 0 or fields[3] > len(data):
                raise ValueError("tamanho invalido")
            ui_blob = data[off:off + 64 + fields[3]]
            ui = parse_uimage(ui_blob)
            rep["uimage_scan"]["crc_valid"] += 1
            raw = ui.pop("raw_kernel")
            key = sha256(raw)
            if key in seen:
                continue
            seen.add(key)
            if len(rep["kernels"]) >= max_candidates:
                break
            v = analyze_kernel_blob(raw, origin="%s+0x%x" % (origin, off), role=role,
                                    container="uImage(em blob)", uimage_info=ui, log=log)
            v.setdefault("uimage", {})["offset"] = "0x%x" % off
            rep["kernels"].append(v)
        except Exception as e:
            if len(rep["uimage_scan"]["rejected"]) < 20:
                rep["uimage_scan"]["rejected"].append({"offset": "0x%x" % off, "reason": str(e)})
    if not rep["kernels"]:
        rep["warnings"].append("nenhum uImage valido (CRC32 cabecalho+dados) no blob")
    return rep


def shutil_which(x):
    for d in os.environ.get("PATH", "").split(os.pathsep):
        p = os.path.join(d, x)
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return None


# ---------------------------------------------------------------------------
# update.roku (AES-128-CBC externo -> TAR -> manifest/AImage/uImage)
# ---------------------------------------------------------------------------
def _looks_like_tar(data):
    return len(data) >= 512 and (data[257:262] == b"ustar" or data[:8] == b"manifest")


def _decrypt_update_to_temp(path, log=print):
    size = os.path.getsize(path)
    if size < 32 or size % 16 != 0:
        raise ValueError("update.roku criptografado deve ter tamanho multiplo de 16 (got %d)" % size)
    fd, tmp = tempfile.mkstemp(prefix="miragem-update-", suffix=".tar")
    os.close(fd)
    t0 = time.time()
    try:
        try:
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
            from cryptography.hazmat.backends import default_backend
            dec = Cipher(algorithms.AES(ROKU_UPDATE_AES_KEY), modes.CBC(b"\0" * 16),
                         backend=default_backend()).decryptor()
            with open(path, "rb") as fin, open(tmp, "wb") as fout:
                total = 0
                while True:
                    b = fin.read(1024 * 1024)
                    if not b:
                        break
                    out = dec.update(b)
                    fout.write(out)
                    total += len(out)
                out = dec.finalize()
                fout.write(out)
            # remove PKCS7
            with open(tmp, "r+b") as f:
                f.seek(-16, os.SEEK_END)
                tail = f.read(16)
                pad = tail[-1]
                if not (1 <= pad <= 16) or tail[-pad:] != bytes([pad]) * pad:
                    raise ValueError("padding PKCS7 invalido apos decriptar (chave errada?)")
                f.truncate(size - pad)
        except ImportError:
            if not shutil_which("openssl"):
                raise ValueError("necessita cryptography ou openssl para decriptar update.roku")
            subprocess.run(["openssl", "enc", "-d", "-aes-128-cbc",
                            "-K", ROKU_UPDATE_AES_KEY.hex(), "-iv", "0" * 32,
                            "-in", path, "-out", tmp], check=True)
        log("[update] decriptado %s -> temp (%d B em %.1fs)" % (path, os.path.getsize(tmp), time.time() - t0))
        return tmp
    except Exception:
        try:
            os.unlink(tmp)
        except Exception:
            pass
        raise


def parse_manifest_text(raw):
    info = {}
    text = raw.decode("latin-1", "replace")
    for line in text.splitlines():
        m = re.match(r"^([A-Za-z0-9_/()\-\.]+)=(.*)$", line.replace("\r", ""))
        if m:
            k, v = m.group(1), m.group(2)
            # evita lixo binario apos additional_data
            if k.lower() == "additional_data":
                info[k] = v[:64]
                break
            if all(32 <= ord(c) < 127 or c in "\t" for c in v):
                info[k] = v
    return info


def inspect_tar_update(tar_path, log=print, source_name=None):
    """Analisa TAR de update (membro manifest + AImages/main/rescue)."""
    report = {"source": source_name or tar_path, "format": "TAR (update.roku)",
              "manifest": {}, "members": [], "images": [], "kernels": [],
              "warnings": [], "metadata": {}}
    manifest = {}
    members = []
    with tarfile.open(tar_path, "r:") as tf:
        for m in tf:
            if not m.isfile():
                continue
            rec = {"name": m.name, "size": m.size, "tar_offset": m.offset,
                   "tar_data_offset": m.offset_data}
            members.append(rec)
            if m.name == "manifest" or m.size < 4096 and re.search(r"manifest_id=", (tf.extractfile(m).read(4096) or b"").decode("latin-1", "replace")):
                raw = tf.extractfile(m).read() if m.size < 1024 * 64 else b""
                rec["sha256"] = sha256(raw)
                manifest = parse_manifest_text(raw)
                report["manifest"] = manifest
                txt = raw.decode("latin-1", "replace").split("additional_data=", 1)[0]
                report["manifest_text"] = txt.encode("ascii", "replace").decode("ascii")
                continue
            # hash streaming
            fobj = tf.extractfile(m)
            h = hashlib.sha256()
            head = fobj.read(4096)
            h.update(head)
            while True:
                b = fobj.read(1024 * 1024)
                if not b:
                    break
                h.update(b)
            rec["sha256"] = h.hexdigest()
            # decide se vale carregar (AImage/ELF/uImage/gzip/raw pequeno)
            if head[:4] == b"\x7fELF" or head[:4] == UIMAGE_MAGIC or head[:2] == b"\x1f\x8b" or head[8:16] == b"imgARMcC":
                fobj2 = tf.extractfile(m)
                data = fobj2.read()
                if len(data) > 128 * 1024 * 1024:
                    report["warnings"].append("membro %s grande demais (%d B) para carregar" % (m.name, len(data)))
                    continue
                ch = analyze_blob_recursive(data, origin="%s:%s" % (os.path.basename(tar_path), m.name),
                                            role=None, log=log)
                rec["analysis_format"] = ch.get("format")
                rec["sections"] = ch.get("sections", [])
                rec["warnings"] = ch.get("warnings", [])
                report["images"].append({"member": m.name, "format": ch.get("format"),
                                         "sections": ch.get("sections", []),
                                         "metadata": ch.get("metadata", {}),
                                         "warnings": ch.get("warnings", [])})
                for k in ch.get("kernels", []):
                    k["member"] = m.name
                    report["kernels"].append(k)
            elif m.name.endswith(".tar"):
                rec["note"] = "TAR aninhado (plugins); ignorado para kernel"
            elif head[8:16] == b"imgARMcC":
                pass
            else:
                rec["note"] = "membro sem kernel/container reconhecido (head=%s)" % head[:16].hex()
    report["members"] = members
    # marcar papel main/rescue usando manifest
    def _norm_member(s):
        return os.path.basename(str(s or "")).lstrip("./")
    main_member = _norm_member(manifest.get("/dev/mtd2"))
    rescue_member = None
    for k, v in manifest.items():
        if k.startswith("/dev/") and "Rescue" in k and isinstance(v, str):
            rescue_member = _norm_member(v)
    report["main_member"] = main_member
    report["rescue_member"] = rescue_member
    for k in report["kernels"]:
        mem = _norm_member(k.get("member"))
        if mem and mem == main_member and k.get("role") is None:
            k["role"] = "main"
        elif mem and mem == rescue_member and k.get("role") is None:
            k["role"] = "rescue"
    # metadados de build-info a partir do manifest/imagens/membros
    build_ids = set()
    build_infos = []
    for im in report["images"]:
        md = im.get("metadata", {}) or {}
        for bid in md.get("build_ids", []):
            build_ids.add(bid)
        if md.get("build_info"):
            build_infos.append(md["build_info"])
            if md["build_info"].get("id"):
                build_ids.add(md["build_info"]["id"])
    for k in report["kernels"]:
        for bid in k.get("kernel_info", {}).get("build_ids", []):
            build_ids.add(bid)
        md = k.get("aimage_metadata") or {}
        for bid in md.get("build_ids", []):
            build_ids.add(bid)
        if md.get("build_info"):
            build_infos.append(md["build_info"])
    if manifest.get("update_name"):
        mm = re.search(r"([A-Z0-9]{3}\.[0-9A-F]{8,}[A-Z])", manifest["update_name"])
        if mm:
            build_ids.add(mm.group(1))
    report["metadata"]["build_ids"] = sorted(build_ids)
    if build_infos:
        report["metadata"]["build_info"] = build_infos[0]
    if build_ids:
        ids = sorted(build_ids)
        main_id = next((x for x in ids if x.startswith("DDG.")), ids[0])
        report["metadata"]["build_info_id"] = main_id
    # hashes declarados no manifest (confere membros)
    checks = {}
    for k, v in manifest.items():
        m = re.match(r"^sha256\(([^)]+)\)$", k)
        if m:
            target = manifest.get(m.group(1)) or manifest.get(m.group(1).replace("/dev/", "/dev/mtd_"))
            checks[m.group(1)] = {"expected": v, "file": target}
    for c in checks.values():
        t = (c.get("file") or "").lstrip("./")
        for mem in members:
            if mem["name"] == t:
                c["actual"] = mem.get("sha256")
                c["match"] = mem.get("sha256") == c["expected"]
    report["manifest_checks"] = checks
    return report


def inspect_update_roku(path, outdir, log=print, keep_temp=False):
    """Analisa update.roku local (criptografado ou TAR/AImage/ELF direto)."""
    info = {"path": path, "size": os.path.getsize(path),
            "sha256": hash_file(path), "md5": hash_file(path, "md5"),
            "steps": [], "warnings": [], "kernels": [], "report": None}
    with open(path, "rb") as f:
        head = f.read(4096)
    if head[:4] == b"\x7fELF" or head[:4] == UIMAGE_MAGIC or head[8:16] == b"imgARMcC" or head[:2] == b"\x1f\x8b":
        rep = analyze_blob_recursive(head + open(path, "rb").read()[len(head):], origin=path, log=log)
        info["report"] = rep
        info["kernels"] = rep.get("kernels", [])
        info["format"] = rep.get("format")
        return info
    if _looks_like_tar(head):
        info["steps"].append("TAR em claro detectado")
        rep = inspect_tar_update(path, log=log, source_name=path)
        info["report"] = rep
        info["kernels"] = rep.get("kernels", [])
        info["format"] = "TAR"
        return info
    # possivel container externo AES-128-CBC
    info["steps"].append("conteudo externo nao e TAR/kernel claro; tentando AES-128-CBC (IV zero, chave publica Unixtract)")
    tmp = None
    try:
        tmp = _decrypt_update_to_temp(path, log=log)
        with open(tmp, "rb") as f:
            dh = f.read(4096)
        info["steps"].append("decriptado; assinatura inicial: %s" % dh[:32].hex())
        if _looks_like_tar(dh):
            info["steps"].append("TAR valido apos decriptar")
            rep = inspect_tar_update(tmp, log=log, source_name=path)
            rep["decrypted_tar_sha256"] = hash_file(tmp)
            rep["outer_format"] = "AES-128-CBC, IV zero, PKCS7, TAR"
            info["report"] = rep
            info["kernels"] = rep.get("kernels", [])
            info["format"] = "AES/TAR"
            return info
        else:
            rep = analyze_blob_recursive(open(tmp, "rb").read(), origin=path, log=log)
            info["report"] = rep
            info["kernels"] = rep.get("kernels", [])
            info["format"] = "AES/" + str(rep.get("format"))
            return info
    except Exception as e:
        info["warnings"].append("falha ao decriptar/extrair: %s" % e)
        info["instructions"] = ("Se o update.roku nao for extraido automaticamente, siga "
                                "docs/PORTING.md: extraia TAR/AImage/uImage (binwalk/unsquashfs/"
                                "uImage) e passe o kernel com --kernel. NUNCA faca flash/MTD/U-Boot.")
        return info
    finally:
        if tmp and not keep_temp:
            try:
                os.unlink(tmp)
            except Exception:
                pass


def inspect_local_file(path, outdir, log=print):
    """Analisa arquivo local: kernel/uImage/ELF/dump MTD/AImage/squashfs/update."""
    base = os.path.basename(path)
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        head = f.read(4096)
    # update.roku criptografado (sem assinatura clara reconhecida)
    known_magic = (head[8:16] == b"imgARMcC" or head[:4] in (b"\x7fELF", UIMAGE_MAGIC, FDT_MAGIC) or
                   head[:2] == b"\x1f\x8b" or head[:4] in (b"hsqs", b"UBI#") or
                   head[:6] == b"\xfd7zXZ\x00" or head[:1] == b"\x5d" or
                   head[:4] == b"\x01\x90\x8f\xe2" or _looks_like_tar(head))
    if path.lower().endswith(".roku") and not known_magic:
        return inspect_update_roku(path, outdir, log=log)
    if known_magic or size <= 160 * 1024 * 1024:
        data = open(path, "rb").read()
        rep = analyze_blob_recursive(data, origin=path, log=log)
        return {"path": path, "file": base, "size": size, "sha256": sha256(data),
                "format": rep.get("format"), "report": rep, "kernels": rep.get("kernels", [])}
    info = inspect_update_roku(path, outdir, log=log)
    return info


# ---------------------------------------------------------------------------
# coleta via uid501 (compativel com fluxo anterior) + MTD read-only
# ---------------------------------------------------------------------------
def dump_mtd(c, summary, outdir, names, chunk_size=4 * 1024 * 1024,
             max_bytes=0, progress=True):
    """Le particoes MTD (somente leitura) via READCHUNK. NUNCA escreve/flasha."""
    mtd = summary["exec"].get("proc_mtd", {}).get("out", "")
    parts = {}
    for line in mtd.splitlines():
        m = re.match(r"^(mtd\d+):\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+\"([^\"]+)\"", line.strip())
        if m:
            parts[m.group(1)] = {"size": int(m.group(2), 16), "name": m.group(4)}
    by_name = {v["name"]: k for k, v in parts.items()}
    dumped = []
    chunk_size = max(1, min(8 * 1024 * 1024, int(chunk_size)))
    for want in names:
        dev = want if want in parts else by_name.get(want)
        if not dev:
            print("[mtd ] nao existe:", want)
            continue
        size = parts[dev]["size"]
        limit = min(size, max_bytes) if max_bytes else size
        path = "/dev/mtdblock_" + parts[dev]["name"]
        out = os.path.join(outdir, "mtd_%s_%s.bin" % (dev, parts[dev]["name"]))
        print("[mtd ] lendo %s (%s, %d bytes, limite %d) -> %s" % (
            path, parts[dev]["name"], size, limit, out))
        got_total = 0
        h_md5 = hashlib.md5()
        h_sha = hashlib.sha256()
        t0 = time.time()
        lastp = -1
        try:
            with open(out, "wb") as f:
                off = 0
                while off < limit:
                    n = min(chunk_size, limit - off)
                    d = c.readchunk(path, off, n)
                    if not d:
                        break
                    f.write(d)
                    h_md5.update(d)
                    h_sha.update(d)
                    off += len(d)
                    got_total += len(d)
                    if progress and limit >= 2 * chunk_size:
                        pct = int(100 * got_total / limit)
                        if pct >= lastp + 10:
                            lastp = pct
                            el = time.time() - t0
                            print("[mtd ] %3d%% %d/%d B (%.1f MB/s)" % (
                                pct, got_total, limit, (got_total / 1e6) / max(el, 0.001)))
                    if len(d) < n:
                        break
            rec = {"dev": dev, "name": parts[dev]["name"], "path": path,
                   "size": size, "limit": limit, "bytes": got_total, "file": out,
                   "md5": h_md5.hexdigest(), "sha256": h_sha.hexdigest(),
                   "seconds": round(time.time() - t0, 3), "method": "u501-READCHUNK read-only"}
            dumped.append(rec)
            print("[mtd ] ok %d/%d bytes md5=%s sha256=%s (%.1fs)" % (
                got_total, limit, rec["md5"], rec["sha256"], rec["seconds"]))
        except Exception as e:
            print("[mtd ] erro:", e)
            dumped.append({"dev": dev, "name": parts[dev]["name"], "error": str(e)})
    summary["mtd_dumps"] = dumped
    return dumped


def _read_u501_chunks(c, path, off, n, chunk_size):
    out = bytearray()
    while len(out) < n:
        want = min(chunk_size, n - len(out))
        d = c.readchunk(path, off + len(out), want)
        if not d:
            break
        out += d
        if len(d) < want:
            break
    return bytes(out)


def scan_mtd_kernel(c, summary, outdir, names, chunk_size=4 * 1024 * 1024,
                    max_bytes=0, progress=True, log=print, live_syms=None):
    """Extrai kernel(s) de particao MTD via uid501 READCHUNK read-only.

    Otimizado: se a particao comeca com AImage, le apenas cabecalhos de secao
    (256 B cada) e a secao do kernel (uImage); se nao, faz varredura streaming
    validando CRC32 de uImage. Retorna lista de candidatos (report + raw_kernel).
    """
    mtd = summary["exec"].get("proc_mtd", {}).get("out", "")
    parts = {}
    for line in mtd.splitlines():
        m = re.match(r"^(mtd\d+):\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+\"([^\"]+)\"", line.strip())
        if m:
            parts[m.group(1)] = {"size": int(m.group(2), 16), "name": m.group(4)}
    by_name = {v["name"]: k for k, v in parts.items()}
    chunk_size = max(1, min(8 * 1024 * 1024, int(chunk_size)))
    results = []
    for want in names:
        dev = want if want in parts else by_name.get(want)
        if not dev:
            log("[mtd ] nao existe: %s" % want)
            continue
        name = parts[dev]["name"]
        size = parts[dev]["size"]
        limit = min(size, max_bytes) if max_bytes else size
        path = "/dev/mtdblock_" + name
        t0 = time.time()
        bytes_read = 0
        info = {"dev": dev, "name": name, "path": path, "size": size, "limit": limit,
                "method": "u501-READCHUNK read-only", "sections": [], "kernels": [],
                "warnings": [], "role": "main" if name.lower() in ("firmware",) else
                ("rescue" if name.lower() == "rescue" else None)}
        try:
            st = c.stat(path)
            info["stat"] = st
            head = _read_u501_chunks(c, path, 0, min(256, limit), chunk_size)
            bytes_read += len(head)
            if len(head) >= 256 and head[8:16] == b"imgARMcC":
                log("[mtd ] %s: AImage detectado; lendo cabecalhos/secoes via uid501" % name)
                off = 0
                idx = 0
                while off + 256 <= limit:
                    hdr = _read_u501_chunks(c, path, off, 256, chunk_size)
                    bytes_read += len(hdr)
                    if len(hdr) < 256 or hdr[8:16] != b"imgARMcC":
                        break
                    f = struct.unpack_from("<15I", hdr, 0)
                    release, platform, kind, length, dlen, start, link, entry, flags, ts, host = f[4:]
                    sec = {"index": idx, "offset": "0x%x" % off, "kind": "0x%x" % kind,
                           "type": AIMAGE_TYPES.get(kind, "unknown"),
                           "length": "0x%x" % length, "data_length": "0x%x" % dlen,
                           "start": "0x%x" % start, "flags": "0x%x" % flags,
                           "encryption_field": (flags >> 6) & 7,
                           "timestamp": ts, "time_utc": utc_from_ts(ts)}
                    if length < 256 or off + length > limit or start < 0 or start >= length:
                        info["warnings"].append("secao invalida em 0x%x" % off)
                        break
                    info["sections"].append(sec)
                    if kind == 24:
                        plen = length - start
                        log("[mtd ] %s secao %d kind=0x18 FIT/uImage em 0x%x (%d B); READCHUNK kernel..." % (
                            name, idx, off + start, plen))
                        payload = _read_u501_chunks(c, path, off + start, plen, chunk_size)
                        bytes_read += len(payload)
                        sec["payload_sha256"] = sha256(payload)
                        try:
                            ls = live_syms if info.get("role") == "main" else None
                            if payload[:4] == FDT_MAGIC:
                                fit = parse_fit_image(payload)
                                raw = fit.pop("raw_kernel")
                                sec["fit"] = fit
                                v = analyze_kernel_blob(raw, origin="%s:%s+0x%x" % (path, name, off + start),
                                                        role=info["role"], container="MTD AImage/FIT+FDT",
                                                        log=log, live_syms=ls)
                                v["fit"] = fit
                                info["kernels"].append(v)
                                log("[mtd ] kernel FIT/FDT OK: compressed=%s raw=%d sha256=%s" % (
                                    fit.get("compression"), len(raw), v.get("raw_kernel_sha256", "")[:16]))
                            else:
                                ui = parse_uimage(payload)
                                raw = ui.pop("raw_kernel")
                                v = analyze_kernel_blob(raw, origin="%s:%s+0x%x" % (path, name, off + start),
                                                        role=info["role"], container="MTD AImage/uImage",
                                                        uimage_info=ui, log=log, live_syms=ls)
                                v["partition"] = name
                                info["kernels"].append(v)
                                log("[mtd ] kernel uImage OK: compressed=%s raw=%d sha256=%s" % (
                                    ui.get("compression"), len(raw), v.get("raw_kernel_sha256", "")[:16]))
                        except Exception as e:
                            info["warnings"].append("kernel da secao %d rejeitado: %s" % (idx, e))
                    off += length
                    idx += 1
                if progress:
                    log("[mtd ] %s: %d secoes, %d kernel(s), %d bytes lidos via uid501 em %.1fs" % (
                        name, len(info["sections"]), len(info["kernels"]), bytes_read, time.time() - t0))
            else:
                # varredura streaming do blob/dump (somente READCHUNK, sem salvar particao)
                log("[mtd ] %s: sem AImage; varrendo uImages validos (limite %d B)" % (name, limit))
                overlap = 64
                buf = b""
                base_off = 0
                processed_hits = set()
                while base_off < limit:
                    n = min(chunk_size, limit - base_off)
                    chunk = _read_u501_chunks(c, path, base_off, n, chunk_size)
                    if not chunk:
                        break
                    bytes_read += len(chunk)
                    data = buf + chunk
                    data_base = base_off - len(buf)
                    i = 0
                    while True:
                        i = data.find(UIMAGE_MAGIC, i)
                        if i < 0:
                            break
                        abs_off = data_base + i
                        i += 1
                        if abs_off in processed_hits:
                            continue
                        processed_hits.add(abs_off)
                        try:
                            # le 64B + payload via READCHUNK (read-only)
                            hdr = _read_u501_chunks(c, path, abs_off, 64, chunk_size)
                            bytes_read += len(hdr)
                            if len(hdr) < 64:
                                continue
                            fields = struct.unpack(">IIIIIIIBBBB32s", hdr)
                            usize = fields[3]
                            if usize == 0 or usize > 64 * 1024 * 1024 or abs_off + 64 + usize > size:
                                raise ValueError("tamanho invalido")
                            # valida header CRC antes de ler payload
                            hb = bytearray(hdr); hb[4:8] = b"\0\0\0\0"
                            if zlib.crc32(hb) & 0xffffffff != fields[1]:
                                raise ValueError("header CRC invalido")
                            payload = _read_u501_chunks(c, path, abs_off + 64, usize, chunk_size)
                            bytes_read += len(payload)
                            ui = parse_uimage(hdr + payload)
                            raw = ui.pop("raw_kernel")
                            ls = live_syms if info.get("role") == "main" else None
                            v = analyze_kernel_blob(raw, origin="%s:%s+0x%x" % (path, name, abs_off),
                                                    role=info["role"], container="MTD uImage scan",
                                                    uimage_info=ui, log=log, live_syms=ls)
                            v["partition"] = name
                            ui["offset"] = "0x%x" % abs_off
                            info["kernels"].append(v)
                            log("[mtd ] kernel uImage valido em 0x%x (%s) via uid501" % (
                                abs_off, ui.get("name")))
                        except Exception as e:
                            if len(info["warnings"]) < 40:
                                info["warnings"].append("uImage magic 0x%x rejeitado: %s" % (abs_off, e))
                    # manter so ultimos 64 bytes para magic na fronteira
                    buf = data[-overlap:] if len(data) >= overlap else data
                    base_off += len(chunk)
                    if progress and limit >= 2 * chunk_size:
                        log("[mtd ] %s: %d/%d B lidos" % (name, min(base_off, limit), limit))
            info["bytes_read"] = bytes_read
            info["seconds"] = round(time.time() - t0, 3)
            results.append(info)
            summary.setdefault("mtd_scans", []).append({
                "dev": dev, "name": name, "path": path, "size": size,
                "method": info["method"], "bytes_read": bytes_read,
                "seconds": info["seconds"], "sections": info["sections"],
                "kernels": [{k: v for k, v in c.items() if k not in ("analysis", "kallsyms")}
                            for c in info["kernels"]],
                "warnings": info["warnings"],
            })
        except Exception as e:
            info["error"] = str(e)
            info["bytes_read"] = bytes_read
            results.append(info)
            log("[mtd ] erro em %s: %s" % (name, e))
    return results


def collect(host, port, outdir, get_libs=True, dump_mtd_names=None, scan_mtd_names=None,
            chunk_bytes=4 * 1024 * 1024, max_bytes=0, progress=True, artifacts=None,
            log=print):
    os.makedirs(outdir, exist_ok=True)
    c = U501Client(host, port)
    summary = {"host": host, "port": port, "banner": c.banner,
               "time": time.strftime("%Y-%m-%d %H:%M:%S"),
               "exec": {}, "files": {}, "access": {}, "kallsyms_symbols": {}}
    print("[u501]", c.banner)
    cmds = {
        "id": "id",
        "uname": "uname -a",
        "proc_version": "cat /proc/version",
        "build_plid": "cat /etc/BUILD_PLID 2>&1",
        "build_info": "cat /etc/build-info 2>&1",
        "cmdline": "cat /proc/cmdline 2>&1",
        "proc_mtd": "cat /proc/mtd 2>&1",
        "proc_modules": "head -n 40 /proc/modules 2>&1",
        "self_maps": "cat /proc/self/maps 2>&1 | head -n 20",
        "ls_root": "ls -la / 2>&1 | head -n 60",
        "ls_lib": "ls -la /lib/libBrightScript.so /lib/libc.so.6 2>&1",
        "root_proc": "for p in /proc/[0-9]*; do c=$(cat $p/comm 2>/dev/null); echo \"${p#/proc/} $c\"; done | head -n 40",
        "kptr": "cat /proc/sys/kernel/kptr_restrict 2>&1",
    }
    for k, cmd in cmds.items():
        try:
            out, rc = c.exec_cmd(cmd)
        except Exception as e:
            out, rc = "", -1
            summary["exec"][k] = {"rc": rc, "error": repr(e)}
            continue
        summary["exec"][k] = {"cmd": cmd, "rc": rc, "out": out[:4000]}
        open(os.path.join(outdir, "cmd_%s.txt" % k), "w").write(out)
        print("[cmd] %-14s rc=%s" % (k, rc))
    open(os.path.join(outdir, "proc_version.txt"), "w").write(
        summary["exec"].get("proc_version", {}).get("out", ""))
    open(os.path.join(outdir, "proc_cmdline.txt"), "w").write(
        summary["exec"].get("cmdline", {}).get("out", ""))
    open(os.path.join(outdir, "build_info.txt"), "w").write(
        summary["exec"].get("build_plid", {}).get("out", "") + "\n" +
        summary["exec"].get("build_info", {}).get("out", ""))

    paths = ["/proc/kcore", "/boot", "/proc/config.gz", "/proc/kallsyms",
             "/proc/iomem", "/proc/modules", "/proc/mtd", "/dev/mtd",
             "/dev/mtd0", "/dev/mtd0ro", "/dev/mtd1", "/dev/mtdblock0",
             "/dev/mtdblock_Firmware", "/dev/mtdblock_Rescue",
             "/dev/mtdblock_Boot", "/nvram", "/nvram/incoming", "/nvram/miragem"]
    for i in range(11):
        paths.append("/dev/mtd%d" % i)
        paths.append("/dev/mtdblock%d" % i)
    seen = set()
    for p in paths:
        if p in seen:
            continue
        seen.add(p)
        st = c.stat(p)
        acc = {"stat": st}
        if st.startswith("STAT") and ("type=chr" in st or "type=blk" in st):
            try:
                data = c.head(p, 32)
                acc["head_hex"] = data.hex()
                acc["head_ascii"] = "".join(chr(b) if 32 <= b < 127 else "." for b in data)
            except Exception as e:
                acc["head_error"] = str(e)
        summary["access"][p] = acc
        print("[stat]", p, "->", st[:90])

    live_syms = None
    files = ["/proc/version", "/proc/cmdline", "/etc/BUILD_PLID", "/etc/build-info",
             "/proc/kallsyms", "/proc/modules", "/proc/mtd", "/proc/self/maps"]
    if get_libs:
        files += ["/lib/libBrightScript.so", "/lib/libc.so.6"]
    for p in files:
        try:
            data = c.get(p)
        except Exception as e:
            summary["files"][p] = {"error": str(e)}
            print("[get ] %-28s ERRO %s" % (p, e))
            continue
        name = p.strip("/").replace("/", "_")
        fp = os.path.join(outdir, name)
        open(fp, "wb").write(data)
        rec = {"bytes": len(data), "md5": md5(data), "saved": fp}
        summary["files"][p] = rec
        print("[get ] %-28s %d bytes md5=%s" % (p, len(data), rec["md5"]))
        if p == "/proc/kallsyms":
            syms = parse_kallsyms(data.decode("latin-1", "replace"))
            live_syms = syms
            summary["kallsyms_symbols"] = {
                "count": len(syms),
                "targets": {k: ("0x%08x" % syms[n]) for k, names in SYMBOL_MAP.items()
                            for n in names if n in syms},
                "some": {n: ("0x%08x" % syms[n]) for n in [
                    "_stext", "init_cred", "init_task", "__per_cpu_offset",
                    "runqueues", "rb_erase", "current_chrooted", "tcp_wmem"] if n in syms},
            }
            open(os.path.join(outdir, "kallsyms_symbols.json"), "w").write(
                json.dumps({k: "0x%08x" % v for k, v in syms.items()}, indent=0))

    if dump_mtd_names:
        dump_mtd(c, summary, outdir, dump_mtd_names, chunk_size=chunk_bytes,
                 max_bytes=max_bytes, progress=progress)
    if scan_mtd_names:
        arts = scan_mtd_kernel(c, summary, outdir, scan_mtd_names, chunk_size=chunk_bytes,
                               max_bytes=max_bytes, progress=progress, log=log,
                               live_syms=live_syms)
        if artifacts is not None:
            artifacts.extend(arts)
    c.close()
    draft = build_draft(summary)
    open(os.path.join(outdir, "kernels.draft.json"), "w").write(json.dumps(draft, indent=2) + "\n")
    open(os.path.join(outdir, "collect.json"), "w").write(json.dumps(summary, indent=2) + "\n")
    print("[out ]", outdir)
    print("[out ] collect.json / kernels.draft.json")
    return summary


# ---------------------------------------------------------------------------
# montagem de kernels.json / port-report.json
# ---------------------------------------------------------------------------
def load_known_kernels(path=None):
    if not path:
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "kernels.json")
    try:
        return json.load(open(path)), path
    except Exception:
        return None, path


def compare_with_known(candidate, known=None):
    if not known:
        return None
    offs = candidate.get("analysis", {}).get("offsets", {})
    sr = candidate.get("analysis", {}).get("superroot", {})
    out = []
    for t in known.get("targets", []):
        ko = t.get("offsets", {})
        ks = t.get("superroot", {})
        matches = []
        mismatches = []
        missing = []
        fields = ["_stext", "init_cred", "tcp_wmem_data", "tcp_wmem_orig",
                  "__per_cpu_offset", "runqueues",
                  "rq_curr", "rq_idle", "task_fs", "task_nsproxy", "task_real_cred",
                  "task_cred", "fs_root", "mnt_namespace_root", "rb_erase",
                  "current_chrooted", "page_offset", "task_size", "thread_size",
                  "ghost_buf", "init_task", "init_fs", "init_nsproxy", "panic_on_oops"]
        for k in fields:
            a = offs.get(k, "TODO")
            b = ko.get(k)
            if isinstance(a, int):
                a = "0x%x" % a
            if isinstance(b, int):
                b = "0x%x" % b
            if b is None:
                continue
            if not isinstance(a, str) or a == "TODO":
                missing.append(k)
            elif str(a).lower() == str(b).lower():
                matches.append(k)
            else:
                mismatches.append({"field": k, "generated": str(a), "known": str(b)})
        for pk in ("plist_iov", "plist_addr_off", "plist_namelen"):
            if pk not in t:
                continue
            a = offs.get(pk, candidate.get(pk, "TODO"))
            b = t.get(pk)
            if isinstance(a, int):
                a = str(a)
            if isinstance(b, int):
                b = str(b)
            if not isinstance(a, str) or a == "TODO":
                missing.append(pk)
            elif str(a).lower() == str(b).lower():
                matches.append(pk)
            else:
                mismatches.append({"field": pk, "generated": str(a), "known": str(b)})
        sr_matches = []
        sr_mismatches = []
        for k in ["grsec_block", "grsec_lock"]:
            a = sr.get(k, "TODO")
            b = ks.get(k)
            if isinstance(a, int):
                a = "0x%x" % a
            if str(a).lower() == str(b).lower():
                sr_matches.append(k)
            else:
                sr_mismatches.append({"field": k, "generated": str(a), "known": str(b)})
        kflags = ks.get("flags", {})
        gflags = sr.get("flags", {})
        for f, expected in kflags.items():
            got = gflags.get(f)
            if isinstance(got, int):
                got = "0x%x" % got
            if got is None:
                sr_mismatches.append({"field": "flags." + f, "generated": None, "known": expected})
            elif str(got).lower() != str(expected).lower():
                sr_mismatches.append({"field": "flags." + f, "generated": got, "known": expected})
            else:
                sr_matches.append("flags." + f)
        out.append({
            "known_target": t.get("id"), "offsets_matches": matches,
            "offsets_mismatches": mismatches, "offsets_missing": missing,
            "superroot_matches": sr_matches, "superroot_mismatches": sr_mismatches,
            "exact_match": not mismatches and not missing and not sr_mismatches,
        })
    return out


GHOSTLOCK_V1_OFFSETS = [
    "_stext", "init_cred", "tcp_wmem_data", "__per_cpu_offset", "runqueues",
    "rq_curr", "rq_idle", "task_fs", "task_nsproxy", "task_real_cred",
    "task_cred", "fs_root", "mnt_namespace_root", "rb_erase",
    "current_chrooted", "page_offset", "task_size", "thread_size",
]
GHOSTLOCK_V2_OFFSETS = [
    "ghost_buf", "init_task", "init_fs", "init_nsproxy", "panic_on_oops",
]
GHOSTLOCK_V3_OFFSETS = [
    "_stext", "init_cred", "tcp_wmem_data", "tcp_wmem_orig",
    "__per_cpu_offset", "runqueues", "rq_curr", "rq_idle",
    "task_fs", "task_nsproxy", "task_real_cred", "task_cred",
    "init_task", "init_fs", "init_nsproxy",
    "page_offset", "task_size", "thread_size",
]


def is_legacy_h536x_identity(tid, build, kernel):
    return (tid == "h536x-15.0.4.5537" and kernel == "4.9.118" and
            "04E05537A" in str(build or ""))


DEFAULT_H536X_MODEL_IDS = ["H536X", "PTV24G5YR2CP"]
DEFAULT_H536X_MODEL_NUMBERS = ["H536X"]
DEFAULT_H536X_MODEL_NAMES = ["PTV24G5YR2CP"]
DEFAULT_H536X_HW_MODELS = ["H000X"]
GENERIC_MODEL_IDS = {"", "?", "UNKNOWN", "UNKNOWNMODEL", "GENERIC", "ROKU",
                     "ROKUTV", "TV", "NONE", "N/A", "NA", "TODO", "DEFAULT",
                     "DEVICE", "MODEL", "MODELO", "UNNAMED"}


def _split_model_tokens(value):
    parts = []
    if isinstance(value, (list, tuple)):
        raw_items = list(value)
    elif isinstance(value, str):
        raw_items = re.split(r"[,/\s]+", value)
    elif value is None:
        raw_items = []
    else:
        raw_items = [value]
    for item in raw_items:
        s = str(item or "").strip().upper()
        if s in GENERIC_MODEL_IDS:
            continue
        for tok in re.split(r"[^A-Z0-9._-]+", s):
            if len(tok) >= 2 and tok not in GENERIC_MODEL_IDS and tok not in parts:
                parts.append(tok)
    return parts


def normalize_model_ids(value, model=None, model_numbers=None, model_names=None):
    """Lista normalizada de modelo (model_ids) para o alvo.

    H536X NAO pode ser aprovado por H000X/OS/build sozinhos: model_ids do
    H536X e' H536X/PTV24G5YR2CP; o par especifico vai em model_numbers/
    model_names (H000X fica so' em hw_models, informativo).
    """
    parts = _split_model_tokens(value)
    if not parts and model and str(model).strip().upper() not in GENERIC_MODEL_IDS:
        toks = _split_model_tokens(str(model))
        if any(t in ("H536X", "PTV24G5YR2CP") for t in toks):
            parts = list(DEFAULT_H536X_MODEL_IDS)
        else:
            parts = toks
    return parts


def normalize_target_model_fields(opts, model):
    opts = opts or {}
    model_tokens = _split_model_tokens(model)
    known_h536x = any(t in ("H536X", "PTV24G5YR2CP") for t in model_tokens) or any(
        t in ("H536X", "PTV24G5YR2CP") for t in _split_model_tokens(opts.get("model_ids") or opts.get("modelIds")))
    model_ids = normalize_model_ids(opts.get("model_ids") or opts.get("modelIds"), model,
                                    opts.get("model_numbers"), opts.get("model_names"))
    if any(t in ("H536X", "PTV24G5YR2CP") for t in model_ids):
        known_h536x = True
    model_numbers = _split_model_tokens(opts.get("model_numbers") or opts.get("modelNumbers"))
    if not model_numbers and known_h536x:
        model_numbers = list(DEFAULT_H536X_MODEL_NUMBERS)
    model_names = _split_model_tokens(opts.get("model_names") or opts.get("modelNames"))
    if not model_names and known_h536x:
        model_names = list(DEFAULT_H536X_MODEL_NAMES)
    hw_models = _split_model_tokens(opts.get("hw_models") or opts.get("hwModels"))
    if not hw_models and known_h536x:
        hw_models = list(DEFAULT_H536X_HW_MODELS)
    bad = {"G000X", "E450AC58R"}
    if known_h536x and (set(model_ids + model_numbers + model_names) & bad):
        raise ValueError("H536X nao pode incluir G000X/E450AC58R em model_ids/model_numbers/model_names")
    return model_ids, model_numbers, model_names, hw_models


def make_target_entry(candidate, opts=None, index=0):
    opts = opts or {}
    info = candidate.get("kernel_info", {})
    ana = candidate.get("analysis", {})
    offs = ana.get("offsets", {})
    sr = ana.get("superroot") or {}
    build = opts.get("build") or candidate.get("member") or ""
    suffix = ""
    if build and "." in build:
        suffix = build.split(".", 1)[1]
    # build-info alternativo (DDG.xxx)
    bids = info.get("build_ids", [])
    if not build and bids:
        build = bids[0]
    if not build:
        build = "TODO"
    osver = opts.get("os_version")
    if not osver:
        osver = "TODO (nao esta em claro no update/MTD; confirmar na TV)"
    model = opts.get("model") or "TODO"
    tid = opts.get("target_id")
    if not tid:
        safe_model = re.sub(r"[^a-z0-9]+", "-", model.lower()).strip("-")
        safe_build = re.sub(r"[^a-z0-9.]+", "-", build.lower()).strip("-")
        tid = "%s-%s" % (safe_model if safe_model and model != "TODO" else "novo-alvo", safe_build)
    # GhostLock explicito: v1 legacy = somente H536X 15.0.4.5537; v2 = 4.6+;
    # v3 = Linux 3.x/plist (absoluto). Se omitido, infere pelo kernel.
    kernel_ver = info.get("version") or "TODO"
    glv = opts.get("ghostlock_version")
    if glv is None:
        if is_legacy_h536x_identity(tid, build, kernel_ver):
            glv = 1
        elif str(kernel_ver).startswith("3.") or "plist_iov" in offs:
            glv = 3
        else:
            glv = 2
    try:
        glv = int(glv)
    except Exception:
        raise ValueError("ghostlock_version invalido: %r" % (glv,))
    legacy = is_legacy_h536x_identity(tid, build, kernel_ver)
    if glv == 1:
        if not legacy:
            raise ValueError("ghostlock_version=1 somente para h536x-15.0.4.5537/4.9.118/04E05537A")
        offset_keys = GHOSTLOCK_V1_OFFSETS
    elif glv == 2:
        if legacy:
            raise ValueError("GhostLock v2 proibido no alvo legacy h536x-15.0.4.5537")
        offset_keys = GHOSTLOCK_V1_OFFSETS + GHOSTLOCK_V2_OFFSETS
    elif glv == 3:
        if legacy:
            raise ValueError("GhostLock v3 proibido no alvo legacy h536x-15.0.4.5537")
        for k in ("ghost_buf", "panic_on_oops"):
            if offs.get(k) not in (None, "", "TODO"):
                raise ValueError("GhostLock v3 nao aceita campo v2 %s" % k)
        for k in ("stamp_mode", "dance_mode", "stamp_iov", "stamp_shift"):
            if opts.get(k) not in (None, ""):
                raise ValueError("GhostLock v3 nao aceita %s" % k)
        offset_keys = GHOSTLOCK_V3_OFFSETS
    else:
        raise ValueError("ghostlock_version invalido: %r" % (glv,))
    # normaliza offsets
    norm_offs = {}
    for k in offset_keys:
        v = offs.get(k, "TODO")
        if isinstance(v, int):
            v = "0x%x" % v
        norm_offs[k] = v
    plist = {}
    if glv == 3:
        for k in ("plist_iov", "plist_addr_off", "plist_namelen"):
            v = opts.get(k, offs.get(k, "TODO"))
            if isinstance(v, bool):
                v = "TODO"
            if isinstance(v, int):
                plist[k] = v
            elif isinstance(v, str) and v not in ("", "TODO"):
                try:
                    plist[k] = int(v, 0)
                except ValueError:
                    plist[k] = "TODO"
            else:
                plist[k] = "TODO"
        if all(isinstance(plist[k], int) for k in plist):
            pi, pa, pn = plist["plist_iov"], plist["plist_addr_off"], plist["plist_namelen"]
            if (pi < 0 or pi > 8 or pa < 8 or pa > 16 or
                    pn < (0x10 - pa) + 4 or pa + pn > 0x28 or 0x0c - pa < 0):
                raise ValueError("layout plist v3 invalido (iov 0..8, addr_off 8..16, namelen sem tocar task/lock)")
    flags = sr.get("flags", {})
    norm_flags = {}
    for k, v in flags.items():
        norm_flags[k] = ("0x%x" % v) if isinstance(v, int) else str(v)
    grsec_block = sr.get("grsec_block", "TODO")
    grsec_lock = sr.get("grsec_lock", "TODO")
    if isinstance(grsec_block, int):
        grsec_block = "0x%x" % grsec_block
    if isinstance(grsec_lock, int):
        grsec_lock = "0x%x" % grsec_lock
    model_ids, model_numbers, model_names, hw_models = normalize_target_model_fields(opts, model)
    entry = {
        "id": tid,
        "ghostlock_version": glv,
    }
    if glv == 3:
        entry.update(plist)
    entry.update({
        "model": model,
        "model_ids": model_ids,
        "model_numbers": model_numbers,
        "model_names": model_names,
        "hw_models": hw_models,
        "os": osver,
        "build": build,
        "build_suffix": opts.get("build_suffix") or suffix,
        "kernel": info.get("version") or "TODO",
        "arch": opts.get("arch") or "armv7",
        "kimage": (opts.get("kimage") or
                   "TODO: validar KASLR na TV (imagem estatica base=%s; _stext=%s)" % (
                       candidate.get("base", "TODO"), norm_offs.get("_stext", "TODO"))),
        "verified": list(opts.get("verified") or []),
        "offsets": norm_offs,
        "superroot": {
            "method": sr.get("method") or ("ghostlock-v3-plist-tcp-wmem-zero" if glv == 3 else "ghostlock-u32-write"),
            "grsec_block": grsec_block,
            "grsec_lock": grsec_lock,
            "apply": list(sr.get("apply") or APPLY_FLAGS),
            "flags": norm_flags,
            "left_enabled": list(sr.get("left_enabled") or LEFT_ENABLED),
            "verified": list(opts.get("superroot_verified") or []),
            "lock_optional": bool(opts.get("lock_optional", False)),
            "note": opts.get("superroot_note") or (
                "offsets/flags derivados estaticamente por tools/fallback_kernel.py; "
                "NAO testados na TV. Validar read/root/chroot-escape/superroot em "
                "docs/PORTING.md e docs/SUPERROOT.md antes de considerar o alvo verificado."),
        },
    })
    if not entry["verified"]:
        entry["_draft"] = True
        entry["_unverified"] = True
    bi = (candidate.get("kernel_info", {}).get("build_info") or
          candidate.get("aimage_metadata", {}).get("build_info"))
    if bi:
        entry["build_info_image"] = bi
    if ana.get("todos"):
        entry["_todos"] = ana["todos"]
    return entry


def write_outputs(outdir, summary, candidates, inputs_report, opts=None, emit_json=None):
    os.makedirs(outdir, exist_ok=True)
    opts = opts or {}
    log = print
    # dedupe candidatos por raw_kernel_sha256 (mantendo origens)
    uniq = []
    by_sha = {}
    for c in candidates:
        sha = c.get("raw_kernel_sha256")
        if sha and sha in by_sha:
            by_sha[sha].setdefault("also_origins", []).append(c.get("origin"))
            continue
        if sha:
            by_sha[sha] = c
        uniq.append(c)
    known, known_path = load_known_kernels()
    # escolher principal: role=main, senao primeiro kernel com offsets uteis
    main = next((c for c in uniq if c.get("role") == "main"), None)
    if main is None:
        main = next((c for c in uniq if c.get("analysis", {}).get("offsets", {}).get("init_cred", "TODO") != "TODO"), None)
    if main is None and uniq:
        main = uniq[0]
    targets = []
    if main:
        targets.append(make_target_entry(main, opts, 0))
    generated = {"schema": 1, "updated": time.strftime("%Y-%m-%d"), "targets": targets}
    # port report
    report = {
        "tool": "tools/fallback_kernel.py",
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "host_collection": None,
        "inputs": inputs_report,
        "candidates": [],
        "generated_targets": [t["id"] for t in targets],
        "known_kernels_compare": {},
        "notes": [
            "Derivacao estaticamente por kallsyms embutido + disassembly Thumb-2 + ctl_table.",
            "Um alvo gerado NUNCA e verificado na TV por este script; _draft/_unverified=true.",
        ],
    }
    if summary:
        report["host_collection"] = {
            "host": summary.get("host"), "port": summary.get("port"),
            "banner": summary.get("banner"), "time": summary.get("time"),
            "files": summary.get("files", {}),
            "exec_summary": {k: {"rc": v.get("rc"), "error": v.get("error")}
                             for k, v in summary.get("exec", {}).items()},
            "kallsyms_symbols": summary.get("kallsyms_symbols", {}),
            "mtd_dumps": summary.get("mtd_dumps", []),
            "mtd_scans": summary.get("mtd_scans", []),
        }
    for c in uniq:
        cr = {k: v for k, v in c.items() if k not in ("analysis", "kallsyms")}
        cr["kallsyms"] = c.get("kallsyms")
        cr["analysis"] = c.get("analysis")
        cr["known_compare"] = compare_with_known(c, known)
        report["candidates"].append(cr)
    if main:
        report["known_kernels_compare"] = compare_with_known(main, known) or []
    if known:
        report["known_kernels_file"] = known_path
    report["warnings"] = []
    if not main:
        report["warnings"].append("nenhum candidato de kernel encontrado/analisado")
    elif opts.get("target_id") and any(c.get("role") == "rescue" for c in uniq):
        report["warnings"].append("alvo principal gerado so para o kernel main; rescue fica no relatorio")
    open(os.path.join(outdir, "kernels.generated.json"), "w").write(json.dumps(generated, indent=2) + "\n")
    open(os.path.join(outdir, "port-report.json"), "w").write(json.dumps(report, indent=2) + "\n")
    if emit_json:
        dest = emit_json if emit_json != "" else os.path.join(outdir, "kernels.generated.json")
        if os.path.abspath(dest) != os.path.abspath(os.path.join(outdir, "kernels.generated.json")):
            open(dest, "w").write(json.dumps(generated, indent=2) + "\n")
    # tambem um patch simples sugerindo entrada em kernels.json
    if targets:
        try:
            patch = ["--- a/kernels.json", "+++ b/kernels.json",
                     "@@ adicionar entrada gerada por tools/fallback_kernel.py @@"]
            patch.append("+  substitua o bloco targets em kernels.json pela entrada em kernels.generated.json")
            open(os.path.join(outdir, "kernels.json.patch"), "w").write("\n".join(patch) + "\n")
        except Exception:
            pass
    log("[out ] kernels.generated.json / port-report.json em %s" % outdir)
    if main:
        log("[out ] alvo gerado: %s (%s)" % (targets[0]["id"], targets[0]["kernel"]))
        if report["known_kernels_compare"]:
            for cmp_ in report["known_kernels_compare"]:
                log("[cmp ] vs %s: exact=%s mismatches=%d missing=%d" % (
                    cmp_["known_target"], cmp_["exact_match"],
                    len(cmp_["offsets_mismatches"]) + len(cmp_["superroot_mismatches"]),
                    len(cmp_["offsets_missing"])))
    return generated, report


# compatibilidade: rascunho antigo a partir da coleta uid501
def build_draft(summary, extra_symbols=None):
    ex = summary.get("exec", {})
    build_raw = ex.get("build_info", {}).get("out", "").strip()
    plid = ex.get("build_plid", {}).get("out", "").strip()
    ver = ex.get("proc_version", {}).get("out", "").strip()
    uname = ex.get("uname", {}).get("out", "").strip()
    m = re.search(r"Linux version ([0-9][0-9A-Za-z.\-+]*)", ver)
    kernel = m.group(1) if m else ""
    m2 = re.search(r"([0-9a-fA-F]{2,})\.[0-9A-Fa-f]+_", build_raw)
    build_suffix = m2.group(1) if m2 else ""
    model = "unknown"
    syms = {}
    kt = summary.get("kallsyms_symbols", {}).get("targets", {})
    for k, v in kt.items():
        syms[k] = v
    if extra_symbols:
        for k, names in SYMBOL_MAP.items():
            for n in names:
                if n in extra_symbols:
                    syms[k] = "0x%08x" % extra_symbols[n]
    offsets = {
        "_stext": syms.get("_stext", "TODO"),
        "init_cred": syms.get("init_cred", "TODO"),
        "tcp_wmem_data": syms.get("tcp_wmem_data", "TODO"),
        "__per_cpu_offset": syms.get("__per_cpu_offset", "TODO"),
        "runqueues": syms.get("runqueues", "TODO"),
        "rb_erase": syms.get("rb_erase", "TODO"),
        "current_chrooted": syms.get("current_chrooted", "TODO"),
        "rq_curr": "TODO", "rq_idle": "TODO", "task_fs": "TODO",
        "task_nsproxy": "TODO", "task_real_cred": "TODO", "task_cred": "TODO",
        "fs_root": "TODO", "mnt_namespace_root": "TODO", "page_offset": "TODO",
        "task_size": "TODO", "thread_size": "TODO",
        "ghost_buf": "TODO", "init_task": "TODO", "init_fs": "TODO",
        "init_nsproxy": "TODO", "panic_on_oops": "TODO",
    }
    return {
        "schema": 1, "updated": time.strftime("%Y-%m-%d"), "_draft": True,
        "_note": ("RASCUNHO gerado por tools/fallback_kernel.py a partir do shell uid501. "
                  "Use --scan-mtd/--dump-mtd ... --analyze-dump/--update-roku/--kernel para "
                  "derivar os offsets; NAO use sem validar na TV (docs/PORTING.md/KERNELS.md)."),
        "targets": [{
            "id": "TODO-<modelo>-%s" % (kernel or "kernel"), "ghostlock_version": 2, "model": model,
            "model_ids": [], "model_numbers": [], "model_names": [], "hw_models": [],
            "os": plid or "TODO", "build": build_raw or "TODO",
            "build_suffix": build_suffix, "kernel": kernel, "uname": uname,
            "arch": "armv7" if "armv7" in uname else "TODO",
            "kimage": "TODO/verificar KASLR", "verified": [],
            "offsets": offsets,
            "superroot": {
                "method": "ghostlock-u32-write", "grsec_block": "TODO",
                "grsec_lock": "TODO", "apply": list(APPLY_FLAGS), "flags": {},
                "left_enabled": list(LEFT_ENABLED), "verified": [],
                "lock_optional": False,
                "note": "TODO: derivar ctl_table grsec com --kernel/--update-roku/--scan-mtd",
            },
        }],
    }


def main():
    ap = argparse.ArgumentParser(
        description="Coleta/analise de kernel Roku via uid501 e update.roku/dumps (somente leitura)")
    ap.add_argument("--host", required=False, help="IP da TV (u501sh ativo na porta 2223)")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--out", default=None)
    ap.add_argument("--no-libs", action="store_true")
    ap.add_argument("--kernel", action="append", default=[], metavar="FILE",
                    help="analisa kernel/uImage/ELF/AImage/dump/update local (pode repetir)")
    ap.add_argument("--system-map", default=None, help="System.map local (compatibilidade)")
    ap.add_argument("--update-roku", action="append", default=[], metavar="FILE",
                    help="analisa update.roku local (decripta AES/TAR/AImage se necessario)")
    ap.add_argument("--dump-mtd", action="append", default=[], metavar="NOME_OU_MTDN",
                    help="dump COMPLETO read-only da particao MTD via uid501 (READCHUNK)")
    ap.add_argument("--scan-mtd", action="append", default=[], metavar="NOME_OU_MTDN",
                    help="extrai kernel da particao MTD via uid501 READCHUNK (le so cabecalhos/secao)")
    ap.add_argument("--analyze-dump", action="store_true",
                    help="analisa os arquivos gerados por --dump-mtd")
    ap.add_argument("--chunk-size", type=int, default=4, metavar="MB",
                    help="tamanho do chunk READCHUNK/dump em MiB (1..8, default 4)")
    ap.add_argument("--max-bytes", type=int, default=0,
                    help="limite de bytes para --dump-mtd/--scan-mtd (0=particao inteira)")
    ap.add_argument("--no-progress", action="store_true")
    ap.add_argument("--emit-json", nargs="?", const="", default=None, metavar="FILE",
                    help="grava kernels.generated.json no OUT (sem valor) ou no FILE")
    ap.add_argument("--report", default=None, help="caminho do port-report.json (default OUT/port-report.json)")
    ap.add_argument("--target-id", default=None)
    ap.add_argument("--model", default=None)
    ap.add_argument("--model-ids", default=None,
                    help="lista CSV de model_ids compativeis (H536X usa H536X,PTV24G5YR2CP); obrigatoria para match seguro")
    ap.add_argument("--model-numbers", default=None,
                    help="lista CSV de model-number especificos (ex.: H536X; OBRIGATORIO para alvo H536X)")
    ap.add_argument("--model-names", default=None,
                    help="lista CSV de model-name especificos (ex.: PTV24G5YR2CP; OBRIGATORIO para alvo H536X)")
    ap.add_argument("--hw-models", default=None,
                    help="lista CSV de HW/models informativos (ex.: H000X; sozinho NUNCA aprova H536X)")
    ap.add_argument("--os-version", default=None)
    ap.add_argument("--build", default=None)
    ap.add_argument("--build-suffix", default=None)
    ap.add_argument("--arch", default="armv7")
    ap.add_argument("--kimage", default=None)
    ap.add_argument("--ghostlock-version", type=int, default=None, choices=(1, 2, 3),
                    help="forca GhostLock v1/v2/v3 (default: infere pelo kernel legado/3.x)")
    ap.add_argument("--verified", default=None,
                    help="lista separada por virgula de verificacoes de hardware ja feitas (ex.: read,root,chroot-escape)")
    ap.add_argument("--superroot-verified", default=None,
                    help="lista separada por virgula de verificacoes do superroot (ex.: mount,proc,dmesg,...)")
    ap.add_argument("--lock-optional", action="store_true",
                    help="marca superroot.lock_optional=true (so se o modo lock foi validado)")
    ap.add_argument("--keep-temp", action="store_true")
    args = ap.parse_args()

    local_inputs = bool(args.kernel or args.update_roku or args.analyze_dump)
    if not args.host and not local_inputs:
        ap.error("informe --host (u501sh) e/ou --kernel/--update-roku/--analyze-dump")
    if (args.dump_mtd or args.scan_mtd) and not args.host:
        ap.error("--dump-mtd/--scan-mtd exigem --host (u501sh na porta --port)")
    base = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "..",
                        "brightscript-re", "fallback")
    outdir = args.out or os.path.join(os.path.abspath(base), "%s-%s" % (
        args.host or "offline", time.strftime("%Y%m%d-%H%M%S")))
    os.makedirs(outdir, exist_ok=True)
    chunk_bytes = max(1, min(8, args.chunk_size)) * 1024 * 1024

    summary = None
    artifacts = []
    if args.host:
        summary = collect(args.host, args.port, outdir, get_libs=not args.no_libs,
                          dump_mtd_names=args.dump_mtd, scan_mtd_names=args.scan_mtd,
                          chunk_bytes=chunk_bytes, max_bytes=args.max_bytes,
                          progress=not args.no_progress, artifacts=artifacts)

    candidates = []
    inputs_report = []
    # candidatos diretos de --scan-mtd
    for scan in artifacts:
        inputs_report.append({k: v for k, v in scan.items() if k != "kernels"})
        candidates.extend(scan.get("kernels", []))
    # analyzes de --dump-mtd
    if args.analyze_dump and summary:
        for d in summary.get("mtd_dumps", []):
            if d.get("error") or not d.get("file"):
                continue
            print("[analyze] dump MTD %s -> %s" % (d.get("name"), d.get("file")))
            r = inspect_local_file(d["file"], outdir)
            inputs_report.append({"kind": "mtd_dump", "dump": d, "format": r.get("format"),
                                  "sha256": r.get("sha256")})
            for k in r.get("kernels", []):
                k["role"] = k.get("role") or ("main" if d.get("name", "").lower() == "firmware" else None)
                candidates.append(k)
    # system map (compat)
    extra_syms = {}
    if args.system_map:
        for line in open(args.system_map, errors="replace"):
            parts = line.split()
            if len(parts) >= 3:
                try:
                    extra_syms[parts[2]] = int(parts[0], 16)
                except ValueError:
                    pass
        print("[sysmap]", len(extra_syms), "simbolos")
    # arquivos locais --kernel
    for kp in args.kernel:
        print("[kernel]", kp)
        r = inspect_local_file(kp, outdir)
        inputs_report.append({"kind": "kernel_file", "path": kp, "size": r.get("size"),
                              "sha256": r.get("sha256"), "format": r.get("format"),
                              "warnings": r.get("warnings", [])})
        candidates.extend(r.get("kernels", []))
        open(os.path.join(outdir, "kernel_analysis.json"), "w").write(json.dumps(r, indent=2) + "\n")
    # update.roku
    for up in args.update_roku:
        print("[update.roku]", up)
        r = inspect_update_roku(up, outdir, log=print, keep_temp=args.keep_temp)
        inputs_report.append({"kind": "update_roku", "path": up, "size": r.get("size"),
                              "sha256": r.get("sha256"), "md5": r.get("md5"),
                              "format": r.get("format"), "steps": r.get("steps"),
                              "warnings": r.get("warnings")})
        rep = r.get("report") or {}
        if rep.get("manifest"):
            print("[manifest]", {k: rep["manifest"].get(k) for k in
                                 ("update_name", "mfr", "date", "manifest_id", "slot")
                                 if k in rep["manifest"]})
        for k in r.get("kernels", []):
            candidates.append(k)
        open(os.path.join(outdir, "update_roku_analysis.json"), "w").write(json.dumps(r, indent=2) + "\n")
    # metadados do alvo: deduzir build do update/main se nao passado
    opts = {"target_id": args.target_id, "model": args.model, "model_ids": args.model_ids,
            "model_numbers": args.model_numbers, "model_names": args.model_names,
            "hw_models": args.hw_models, "os_version": args.os_version,
            "build": args.build, "build_suffix": args.build_suffix, "arch": args.arch,
            "kimage": args.kimage, "ghostlock_version": args.ghostlock_version,
            "verified": [x.strip() for x in (args.verified or "").split(",") if x.strip()],
            "superroot_verified": [x.strip() for x in (args.superroot_verified or "").split(",") if x.strip()],
            "lock_optional": bool(args.lock_optional)}
    # deduzir build/model de update report se nao fornecidos
    if not opts["build"]:
        for c in candidates:
            if c.get("member"):
                opts["build"] = c["member"]
                break
    if not opts["model"]:
        for inp in inputs_report:
            pass
    generated, report = write_outputs(outdir, summary, candidates, inputs_report, opts, emit_json=args.emit_json)
    if args.report:
        open(args.report, "w").write(json.dumps(report, indent=2) + "\n")
    print("Feito. Revise port-report.json, kernels.generated.json e docs/PORTING.md antes de usar qualquer offset.")


if __name__ == "__main__":
    main()
