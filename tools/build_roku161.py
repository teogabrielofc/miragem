#!/usr/bin/env python3
"""build_roku161.py - verifica/sincroniza o helper root_orch3 16.1 (ARMv7 musl
estatico) e opcionalmente recompila a partir de exploit/roku161/root_orch3.c.

Uso:
  python3 tools/build_roku161.py            # valida ELF/md5 do alvo e sincroniza Studio
  python3 tools/build_roku161.py --recompile  # compila com MUSL_CC/ARM_MUSL_CC (se disponivel)

O binario versionado em tools/roku161_root_orch3.arm e o build validado do
root_orch3 com o callback TCP removido (logs apenas em stderr -> /pkgs/out).
Sem TV, sem firmware, sem segredos.
"""
import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TID = "3930br-16.1.4.1227"
TID3 = "4200x-16.1.4.1227"
SRC = os.path.join(ROOT, "exploit", "roku161", "root_orch3.c")
BIN = os.path.join(ROOT, "tools", "roku161_root_orch3.arm")
RES = os.path.join(ROOT, "studio", "www", "resources", "roku161_root_orch3.arm")
SRC3 = os.path.join(ROOT, "exploit", "roku161", "root_orch3_v3.c")
BIN3 = os.path.join(ROOT, "tools", "roku161_root_orch3_v3.arm")
RES3 = os.path.join(ROOT, "studio", "www", "resources", "roku161_root_orch3_v3.arm")
HANDOFF = os.path.join(ROOT, "exploit", "roku161", "handoff.sh")
HANDOFF_RES = os.path.join(ROOT, "studio", "www", "resources", "roku161_handoff.sh")
KJ = os.path.join(ROOT, "kernels.json")


def md5(path):
    h = hashlib.md5()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(65536), b""):
            h.update(b)
    return h.hexdigest()


def target_md5(tid=TID):
    kj = json.load(open(KJ, encoding="utf-8"))
    t = next(x for x in kj["targets"] if x.get("id") == tid)
    return t["root_chain"]["helper_md5"]


def find_cc():
    for env in ("MUSL_CC", "ARM_MUSL_CC"):
        v = os.environ.get(env)
        if v:
            return v
    for name in ("arm-linux-musleabihf-gcc", "musl-gcc"):
        p = shutil.which(name)
        if p:
            return p
    return None


def recompile_one(src, bin_path, tid, label):
    cc = find_cc()
    if not cc:
        raise SystemExit("MUSL_CC/ARM_MUSL_CC/arm-linux-musleabihf-gcc ausente; preservando binario validado")
    tmp = bin_path + ".new"
    cmd = [cc, "-march=armv7-a", "-mfpu=vfpv3-d16", "-O2", "-static", "-no-pie", "-o", tmp, src]
    print("[cc]", " ".join(cmd))
    subprocess.run(cmd, check=True)
    got = md5(tmp)
    exp = target_md5(tid)
    if got != exp:
        os.replace(tmp, bin_path)
        raise SystemExit("%s: md5 recompilado %s difere do alvo %s; atualize kernels.json root_chain.helper_md5 se intencional" % (label, got, exp))
    os.replace(tmp, bin_path)
    print("%s recompilado md5 %s" % (label, got))


def recompile():
    recompile_one(SRC, BIN, TID, "root_orch3")
    recompile_one(SRC3, BIN3, TID3, "root_orch3_v3")


def verify_one(bin_path, res_path, tid, label):
    data = open(bin_path, "rb").read()
    if data[:4] != b"\x7fELF" or data[4] != 1 or data[5] != 1:
        raise SystemExit("%s nao e ELF32 little-endian" % label)
    machine = struct.unpack("<H", data[18:20])[0]
    if machine != 40:
        raise SystemExit("%s nao e ARM (e_machine=%d)" % (label, machine))
    if b"192.168." in data:
        raise SystemExit("%s contem IP LAN hardcoded" % label)
    if b"ROOTSHELL_READY" not in data:
        raise SystemExit("%s sem marcador ROOTSHELL_READY" % label)
    if label == "root_orch3_v3" and b"ORCH3 ghost3" not in data:
        raise SystemExit("%s sem marcador do primitivo plist v3" % label)
    got, exp = md5(bin_path), target_md5(tid)
    if got != exp:
        raise SystemExit("%s md5 %s != kernels.json %s" % (label, got, exp))
    shutil.copyfile(bin_path, res_path)
    os.chmod(res_path, 0o755)
    print("%s 16.1 ok: %d bytes md5 %s" % (label, os.path.getsize(bin_path), got))


def verify():
    if not os.path.isfile(HANDOFF):
        raise SystemExit("handoff.sh ausente")
    verify_one(BIN, RES, TID, "root_orch3")
    verify_one(BIN3, RES3, TID3, "root_orch3_v3")
    shutil.copyfile(HANDOFF, HANDOFF_RES)
    os.chmod(HANDOFF_RES, 0o644)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--recompile", action="store_true")
    args = ap.parse_args()
    if args.recompile:
        recompile()
    verify()


if __name__ == "__main__":
    main()
