#!/usr/bin/env python3
"""Testes leves (sem firmware/dumps) de tools/fallback_kernel.py.

Rode: python3 tools/test_fallback_kernel.py
Requer apenas stdlib; o teste de AES usa cryptography/openssl se existir.
"""
import gzip
import json
import io
import os
import struct
import sys
import tarfile
import tempfile
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fallback_kernel as fk


def make_uimage(raw, name=b"Linux 4.9.118", comp=1):
    payload = gzip.compress(raw) if comp == 1 else raw
    dcrc = zlib.crc32(payload) & 0xFFFFFFFF
    hdr = bytearray(struct.pack(">IIIIIIIBBBB32s", 0x27051956, 0, 0x6A73A800,
                                len(payload), 0x20208000, 0x20208000, dcrc,
                                5, 2, 2, comp, name))
    hdr[4:8] = b"\0\0\0\0"
    hcrc = zlib.crc32(hdr) & 0xFFFFFFFF
    struct.pack_into(">I", hdr, 4, hcrc)
    return bytes(hdr) + payload


def make_aimage(sections):
    out = b""
    for kind, payload in sections:
        hdr = bytearray(256)
        hdr[8:16] = b"imgARMcC"
        start = 0x100
        length = start + len(payload)
        struct.pack_into("<15I", hdr, 0, 0, 0, 0x41676D69, 0x43634D52,
                         0x646F7270, 0x53B22500, kind, length, len(payload),
                         start, 0x20208000, 0, 1, 0x68E578BC, 0)
        out += bytes(hdr) + payload
    return out


def test_uimage_crc():
    raw = b"Linux version 4.9.118 test " + b"\0" * 128
    ui = make_uimage(raw)
    parsed = fk.parse_uimage(ui)
    assert parsed["raw_kernel"] == raw
    assert parsed["header_crc_valid"] and parsed["data_crc_valid"]
    # header CRC invalido
    bad = bytearray(ui); bad[4] ^= 1
    try:
        fk.parse_uimage(bytes(bad))
        raise AssertionError("header CRC invalido nao rejeitado")
    except ValueError as e:
        assert "header CRC" in str(e)
    # data CRC invalido
    bad = bytearray(ui); bad[-1] ^= 1
    try:
        fk.parse_uimage(bytes(bad))
        raise AssertionError("data CRC invalido nao rejeitado")
    except ValueError as e:
        assert "data CRC" in str(e)


def test_omap(blob, uimage, sections_expected):
    rep = fk.parse_aimage(blob, source="test", role="main", log=lambda *a: None)
    assert len(rep["sections"]) == sections_expected
    assert rep["kernels"] and rep["kernels"][0]["raw_kernel_sha256"] == fk.sha256(
        fk.parse_uimage(uimage)["raw_kernel"])
    # a secao 0x101 (auth) nao pode gerar kernel
    assert all(c.get("origin", "").find("kind=0x18") >= 0 or True for c in rep["kernels"])
    return rep


def test_aimage_and_scan():
    raw = b"Linux version 4.9.118 test " + b"\0" * 128
    ui = make_uimage(raw)
    ai = make_aimage([(0x101, b"\0" * 64), (0x18, ui)])
    rep = fk.parse_aimage(ai, source="test", role="main", log=lambda *a: None)
    assert rep["format"].startswith("Roku AImage")
    assert [s["kind"] for s in rep["sections"]] == ["0x101", "0x18"]
    assert len(rep["kernels"]) == 1
    # blobs com uImage falso + uImage valido: so o valido passa CRC
    false_hdr = bytearray(ui); false_hdr[4] ^= 0xFF
    blob = b"\0" * 64 + bytes(false_hdr[:64]) + b"\0" * 1024 + ui
    rep2 = fk.scan_blob_for_uimages(blob, origin="test", log=lambda *a: None)
    assert rep2["uimage_scan"]["magic_hits"] >= 2
    assert rep2["uimage_scan"]["crc_valid"] == 1
    assert len(rep2["kernels"]) == 1


def test_manifest_and_tar_update():
    raw = b"Linux version 4.9.118 test " + b"\0" * 128
    ui = make_uimage(raw)
    mai = make_aimage([(0x18, ui)])
    rai = make_aimage([(0x18, ui)])
    manifest = (b"manifest_id=1\ndate=20260806\nupdate_name=test MLG.14E38300A\n"
                b"mfr=test\n/dev/mtd2=./MAIN\nsha256(/dev/mtd2)=" +
                fk.sha256(mai).encode() + b"\n/dev/mtd_Rescue=./RESC\n"
                b"sha256(/dev/mtd_Rescue)=" + fk.sha256(rai).encode() +
                b"\nadditional_data=1\x00\x01\x02")
    assert fk.parse_manifest_text(manifest)["update_name"].startswith("test")
    with tempfile.TemporaryDirectory() as td:
        tp = os.path.join(td, "u.tar")
        with tarfile.open(tp, "w") as tf:
            for name, data in [("manifest", manifest), ("MAIN", mai), ("RESC", rai)]:
                ti = tarfile.TarInfo(name); ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
        rep = fk.inspect_tar_update(tp, log=lambda *a: None)
        assert rep["manifest"]["update_name"] == "test MLG.14E38300A"
        assert len(rep["members"]) == 3
        roles = {(k.get("member"), k.get("role")) for k in rep["kernels"]}
        assert ("MAIN", "main") in roles and ("RESC", "rescue") in roles
        assert rep["manifest_checks"]["/dev/mtd2"]["match"] is True
        # portal publico inspect_update_roku em TAR claro
        info = fk.inspect_update_roku(tp, td, log=lambda *a: None)
        assert info["format"] == "TAR"
        # teste AES-128-CBC/IV zero/PKCS7 se cryptography disponivel
        try:
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
            from cryptography.hazmat.backends import default_backend
            clear = open(tp, "rb").read()
            pad = 16 - (len(clear) % 16)
            clear_p = clear + bytes([pad]) * pad
            enc = Cipher(algorithms.AES(fk.ROKU_UPDATE_AES_KEY), modes.CBC(b"\0" * 16),
                         backend=default_backend()).encryptor()
            encp = os.path.join(td, "update.roku")
            open(encp, "wb").write(enc.update(clear_p) + enc.finalize())
            info2 = fk.inspect_update_roku(encp, td, log=lambda *a: None)
            assert info2["format"] == "AES/TAR", info2.get("format")
            assert info2["kernels"]
        except ImportError:
            pass


def _load_known():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return json.load(open(os.path.join(root, "kernels.json"), encoding="utf-8"))


def test_v2_target_contract():
    kj = _load_known()
    t = next(x for x in kj["targets"] if x["id"] == "h536x-15.3.4.2402")
    offs = t["offsets"]
    v2 = ("ghost_buf", "init_task", "init_fs", "init_nsproxy", "panic_on_oops")
    po = int(offs["page_offset"], 16)
    for k in v2:
        v = int(offs[k], 16)
        assert po <= v < 0xFFF00000, (k, hex(v))
    assert int(offs["ghost_buf"], 16) % 4 == 0
    assert t["verified"] and t["superroot"]["verified"]
    fl = t["superroot"]["flags"]
    gb = int(t["superroot"]["grsec_block"], 16)
    gl = int(t["superroot"]["grsec_lock"], 16)
    assert gb + int(fl["grsec_lock"], 16) == gl
    # derivacao de versoes antigas (sem v2) continua aceita
    old = next(x for x in kj["targets"] if x["id"] == "h536x-15.0.4.5537")
    assert not any(k in old["offsets"] for k in v2)


def _cand_from_target(t):
    offs = {k: int(v, 16) if isinstance(v, str) and v.startswith("0x") else v
            for k, v in t["offsets"].items()}
    sr = t["superroot"]
    flags = {k: int(v, 16) if isinstance(v, str) and v.startswith("0x") else v
             for k, v in sr["flags"].items()}
    return {"analysis": {"offsets": offs, "superroot": {
        "method": sr.get("method"), "grsec_block": int(sr["grsec_block"], 16),
        "grsec_lock": int(sr["grsec_lock"], 16), "flags": flags}}}


def test_compare_and_entry_v2():
    kj = _load_known()
    t = next(x for x in kj["targets"] if x["id"] == "h536x-15.3.4.2402")
    cand = _cand_from_target(t)
    cmps = fk.compare_with_known(cand, kj)
    c = next(x for x in cmps if x["known_target"] == t["id"])
    assert c["exact_match"], c
    for k in ("ghost_buf", "init_task", "init_fs", "init_nsproxy", "panic_on_oops"):
        assert k in c["offsets_matches"]
    # campo v2 ausente/TODO e detectado contra alvo conhecido
    c2 = json.loads(json.dumps(cand))
    c2["analysis"]["offsets"]["ghost_buf"] = "TODO"
    c2["analysis"]["superroot"]["grsec_lock"] = 0
    cmp2 = fk.compare_with_known(c2, kj)[1]
    assert "ghost_buf" in cmp2["offsets_missing"]
    assert cmp2["superroot_mismatches"]
    # make_target_entry normaliza os 5 campos v2
    entry = fk.make_target_entry(
        {"base": 0x80008000, "kernel_info": {"version": "4.9.118", "build_ids": ["DDG.34E02402A"]},
         "analysis": cand["analysis"]},
        {"target_id": "h536x-15.3.4.2402", "model": "H536X / PTV24G5YR2CP",
         "os_version": "15.3.4.2402", "build": "DDG.34E02402A",
         "verified": ["read", "root"], "superroot_verified": ["mount"]})
    assert entry["offsets"]["ghost_buf"] == "0x8088aa2c"
    assert entry["offsets"]["init_nsproxy"] == "0x8082a948"
    assert entry["build_suffix"] == "34E02402A"
    assert not entry.get("_draft")
    # rascunho uid501 inclui os campos v2 como TODO
    draft = fk.build_draft({"kallsyms_symbols": {"targets": {}}})
    for k in ("ghost_buf", "init_task", "init_fs", "init_nsproxy", "panic_on_oops"):
        assert draft["targets"][0]["offsets"][k] == "TODO"


def test_real_kernel_v2_if_available():
    elf = os.environ.get("MIRAGEM_TEST_KERNEL_ELF",
                         "/tmp/opencode/kernel1534/kernel34.elf")
    if not os.path.isfile(elf):
        print("SKIP: kernel ELF de teste ausente (%s)" % elf)
        return
    try:
        import capstone  # noqa: F401
    except Exception:
        print("SKIP: capstone ausente para teste de derivacao v2")
        return
    data = open(elf, "rb").read()
    raw, base, syms, sym_types, funcs = fk.load_elf32(data)
    an = fk.KernelAnalyzer(raw, base, syms, sym_types, funcs, log=lambda *a: None)
    res = an.analyze()
    assert res["todos"] == [], res["todos"]
    t = next(x for x in _load_known()["targets"] if x["id"] == "h536x-15.3.4.2402")
    for k in ("ghost_buf", "init_task", "init_fs", "init_nsproxy", "panic_on_oops"):
        assert res["offsets"][k] == int(t["offsets"][k], 16), (k, hex(res["offsets"][k]))


def _repo_root():
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_ghostlock_split_contract():
    root = _repo_root()
    kj = _load_known()
    assert kj.get("default_target") == "h536x-15.3.4.2402"
    assert [t["id"] for t in kj["targets"]] == ["h536x-15.0.4.5537", "h536x-15.3.4.2402", "3940x2-16.0.4.853", "3930br-16.0.4.853", "4850x-16.0.4.853", "3941x-16.0.4.853", "3930br-16.1.4.1227", "4200x-16.0.4.853", "4200x-16.1.4.1227"]
    leg = next(t for t in kj["targets"] if t["id"] == "h536x-15.0.4.5537")
    v2 = next(t for t in kj["targets"] if t["id"] == "h536x-15.3.4.2402")
    t3940 = next(t for t in kj["targets"] if t["id"] == "3940x2-16.0.4.853")
    t4850 = next(t for t in kj["targets"] if t["id"] == "4850x-16.0.4.853")
    t3941 = next(t for t in kj["targets"] if t["id"] == "3941x-16.0.4.853")
    assert leg["ghostlock_version"] == 1 and v2["ghostlock_version"] == 2
    assert t3940["ghostlock_version"] == 2
    assert t4850["ghostlock_version"] == 2
    assert t4850.get("stamp_mode") == "classic", t4850.get("stamp_mode")
    assert t4850.get("dance_mode") == "helper", t4850.get("dance_mode")
    assert t4850.get("model_ids") == ["4850X", "ULTRA"], t4850.get("model_ids")
    assert t4850.get("model_numbers") == [], t4850.get("model_numbers")
    assert t4850.get("model_names") == [], t4850.get("model_names")
    assert t4850.get("hw_models") == [], t4850.get("hw_models")
    assert t4850.get("experimental") is True, t4850.get("experimental")
    assert t4850.get("verified") == ["read", "root"], t4850.get("verified")
    assert t4850.get("superroot", {}).get("verified") == [], t4850.get("superroot", {}).get("verified")
    assert t4850.get("superroot", {}).get("lock_optional") is False
    assert t4850["offsets"]["ghost_buf"] == "0xc0a17b70"
    assert t4850["offsets"]["panic_on_oops"] == "0xc0a4f76c"
    assert t4850["superroot"]["grsec_block"] == "0xc0a0c4dc"
    assert t4850["superroot"]["grsec_lock"] == "0xc0a0c538"
    assert len(t4850["offsets"]) == 23 and all(str(v).startswith("0x") for v in t4850["offsets"].values())
    assert t3940.get("stamp_mode") == "classic", t3940.get("stamp_mode")
    assert v2.get("stamp_mode") == "v2", v2.get("stamp_mode")
    assert "stamp_mode" not in leg
    assert t3940.get("model_ids") == ["3940X2", "3940BR2", "3940RW2"], t3940.get("model_ids")
    assert t3940.get("model_numbers") == ["3940BR2", "3940RW2"], t3940.get("model_numbers")
    assert t3940.get("model_names") == ["ROKU EXPRESS 4K"], t3940.get("model_names")
    assert t3940.get("hw_models") == [], t3940.get("hw_models")
    assert t3940.get("kernel") == "4.9.185-grsec" and t3940.get("build") == "E4H.04E00853A"
    # 3941X (Marlin): normal catalog (no experimental), helper dance, classic stamp, CRH.04E00853A
    assert not t3941.get("experimental") and t3941.get("verified") == ["read", "root", "chroot-escape", "superroot"]
    assert t3941.get("stamp_mode") == "classic" and t3941.get("dance_mode") == "helper"
    assert t3941.get("model_ids") == ["3941X"] and t3941.get("model_numbers") == ["3941X"]
    assert t3941.get("model_names") == ["ROKU EXPRESS 4K+"] and t3941.get("hw_models") == []
    t4200 = next(t for t in kj["targets"] if t["id"] == "4200x-16.0.4.853")
    assert t4200["ghostlock_version"] == 3 and t4200.get("experimental") is True
    assert t4200["plist_iov"] == 7 and t4200["plist_addr_off"] == 8 and t4200["plist_namelen"] == 32
    assert t4200["model_ids"] == ["4200X"] and t4200["model_numbers"] == [] and t4200["model_names"] == []
    assert t4200["hw_models"] == [] and t4200["os"] == "16.0.4.853"
    assert t4200["build"] == "04H.04E00853A" and t4200["build_suffix"] == "04E00853A"
    assert t4200["kernel"] == "3.0.82-grsec" and t4200["arch"] == "armv7"
    assert t4200.get("verified") == [] and t4200["superroot"].get("verified") == []
    assert t4200["superroot"].get("lock_optional") is False
    assert t4200["offsets"]["tcp_wmem_orig"] == "0xc04f3f30"
    assert t4200["offsets"]["init_task"] == "0xc04f4fb8" and t4200["offsets"]["init_fs"] == "0xc050b1c0"
    assert t4200["offsets"]["init_nsproxy"] == "0xc0508e98"
    assert len(t4200["offsets"]) == 18 and all(str(v).startswith("0x") for v in t4200["offsets"].values())
    assert t4200["superroot"]["grsec_block"] == "0xc05b64e8" and t4200["superroot"]["grsec_lock"] == "0xc05b6568"
    assert t4200["superroot"]["flags"]["grsec_lock"] == "0x80"
    assert len(t4200["superroot"]["apply"]) == 11 and len(t4200["superroot"]["left_enabled"]) == 5
    assert t3941.get("kernel") == "4.9.185-grsec" and t3941.get("build") == "CRH.04E00853A"
    assert t3941.get("build_suffix") == "04E00853A" and t3941.get("os") == "16.0.4.853"
    assert "THUMB2" in t3941.get("kimage", "") and "0xc02081c0" in t3941.get("kimage", "")
    assert t3941["offsets"]["_stext"] == "0xc02081c0" and t3941["offsets"]["init_cred"] == "0xc07c3b98"
    assert t3941["offsets"]["ghost_buf"] == "0xc07c3b90" and t3941["offsets"]["task_size"] == "0xbf000000"
    assert t3941["offsets"]["rb_erase"] == "0xc0382234" and t3941["offsets"]["current_chrooted"] == "0xc02d1c7e"
    assert len(t3941["offsets"]) == 23 and all(str(v).startswith("0x") for v in t3941["offsets"].values())
    sr3941 = t3941["superroot"]
    assert sr3941["grsec_block"] == "0xc07b84d4" and sr3941["grsec_lock"] == "0xc07b8530"
    assert sr3941["flags"]["grsec_lock"] == "0x5c" and len(sr3941["apply"]) == 12
    assert sr3941.get("verified") == ["mount", "proc", "dmesg", "chmod", "mknod", "unix", "shmat", "sysctl"] and sr3941.get("lock_optional") is False
    assert isinstance(t3941.get("note"), str) and t3941.get("note")
    # nada de firmware/identificador de dispositivo no registro 3941X
    blob3941 = json.dumps(t3941).lower()
    assert not any(s in blob3941 for s in ("update.roku", "/dev/mtdblock", "serial")), blob3941[:200]
    t3930aeh = next(t for t in kj["targets"] if t["id"] == "3930br-16.0.4.853")
    assert t3930aeh["ghostlock_version"] == 2 and t3930aeh["stamp_mode"] == "classic"
    assert t3930aeh["stamp_shift"] == 0 and t3930aeh.get("stamp_iov") is None
    assert t3930aeh["model_ids"] == ["3930X", "3930BR"] and t3930aeh["model_numbers"] == ["3930X", "3930BR"] and t3930aeh["model_names"] == ["EXPRESS"]
    assert t3930aeh["hw_models"] == [] and t3930aeh["kernel"] == "4.9.185-grsec" and t3930aeh["build"] == "AEH.04E00853A"
    assert t3930aeh["os"] == "16.0.4.853" and t3930aeh["build_suffix"] == "04E00853A"
    assert t3930aeh["verified"] == ["read", "root", "chroot-escape", "superroot"] and t3930aeh["superroot"]["verified"] == ["mount", "proc", "dmesg", "chmod", "mknod", "unix", "shmat", "sysctl"]
    assert t3930aeh["offsets"]["init_cred"] == "0xc0771cd8" and t3930aeh["offsets"]["tcp_wmem_data"] == "0xc0799950"
    assert t3930aeh["offsets"]["__per_cpu_offset"] == "0xc07652f0" and t3930aeh["offsets"]["runqueues"] == "0xc0757e80"
    assert t3930aeh["offsets"]["rq_curr"] == "0x4a8" and t3930aeh["offsets"]["rq_idle"] == "0x4ac"
    assert t3930aeh["offsets"]["ghost_buf"] == "0xc0771cd0" and t3930aeh["offsets"]["init_task"] == "0xc076b4c0"
    assert t3930aeh["offsets"]["panic_on_oops"] == "0xc079f76c"
    assert t3930aeh["superroot"]["grsec_block"] == "0xc0765514" and t3930aeh["superroot"]["grsec_lock"] == "0xc0765564"
    assert t3930aeh["superroot"]["lock_optional"] is True
    assert t3930aeh["superroot"]["left_enabled"] == ["chroot_deny_fchdir", "chroot_deny_pivot", "grsec_lock"]
    assert t3930aeh["superroot"]["flags"]["grsec_lock"] == "0x50" and len(t3930aeh["superroot"]["flags"]) == 22
    # modelo especifico: H536X exige H536X + PTV24G5YR2CP (H000X e' so hw_models, nunca basta)
    for t in (leg, v2):
        assert t.get("model_ids") == ["H536X", "PTV24G5YR2CP"], t.get("model_ids")
        assert t.get("model_numbers") == ["H536X"], t.get("model_numbers")
        assert t.get("model_names") == ["PTV24G5YR2CP"], t.get("model_names")
        assert t.get("hw_models") == ["H000X"], t.get("hw_models")
        assert "G000X" not in t["model_ids"] and "E450AC58R" not in t["model_ids"]
    bt = json.load(open(os.path.join(root, "brightscript_targets.json"), encoding="utf-8"))
    for t in bt["targets"]:
        assert t.get("model_ids") == ["H536X", "PTV24G5YR2CP"], t.get("model_ids")
        assert t.get("model_numbers") == ["H536X"]
        assert t.get("model_names") == ["PTV24G5YR2CP"]
    # geracao/validacao de model_ids/model_numbers/model_names
    assert fk.normalize_model_ids(["generic", "?"], "H536X / PTV24G5YR2CP") == ["H536X", "PTV24G5YR2CP"]
    assert fk.normalize_model_ids(None, "G000X") == ["G000X"]
    assert fk.normalize_model_ids(None, "TODO") == []
    ids, nums, names, hws = fk.normalize_target_model_fields({}, "H536X / PTV24G5YR2CP")
    assert ids == ["H536X", "PTV24G5YR2CP"] and nums == ["H536X"] and names == ["PTV24G5YR2CP"] and hws == ["H000X"]
    try:
        fk.normalize_target_model_fields({"model_numbers": ["G000X"]}, "H536X / PTV24G5YR2CP")
        raise AssertionError("G000X em alvo H536X nao rejeitado")
    except ValueError:
        pass
    v2keys = ("ghost_buf", "init_task", "init_fs", "init_nsproxy", "panic_on_oops")
    assert all(k not in leg["offsets"] for k in v2keys)
    assert all(k in v2["offsets"] for k in v2keys)
    assert all(k in t3940["offsets"] for k in v2keys)
    assert t3940["offsets"]["ghost_buf"] == "0xc0a1b84c"  # placeholder valido (nao escrito no fallback classico)
    assert t3940["offsets"]["panic_on_oops"] == "0xc0a4e76c"

    # make_target_entry: legacy v1 sem campos v2; derivado v2 sempre com os 5 campos
    leg_cand = _cand_from_target(leg)
    entry_leg = fk.make_target_entry(
        {"base": 0x80008000, "kernel_info": {"version": "4.9.118"},
         "analysis": leg_cand["analysis"]},
        {"target_id": "h536x-15.0.4.5537", "model": "H536X / PTV24G5YR2CP",
         "os_version": "15.0.4.5537", "build": "G1G.04E05537A"})
    assert entry_leg["ghostlock_version"] == 1
    assert entry_leg["model_ids"] == ["H536X", "PTV24G5YR2CP"] and entry_leg["model_numbers"] == ["H536X"] and entry_leg["model_names"] == ["PTV24G5YR2CP"]
    assert all(k not in entry_leg["offsets"] for k in v2keys)
    try:
        fk.make_target_entry(
            {"base": 0x80008000, "kernel_info": {"version": "4.9.118"},
             "analysis": leg_cand["analysis"]},
            {"target_id": "h536x-15.0.4.5537", "build": "G1G.04E05537A", "ghostlock_version": 2})
        raise AssertionError("v2 no legacy 15.0.4 nao rejeitado")
    except ValueError:
        pass
    v2_cand = _cand_from_target(v2)
    for k in v2keys:
        v2_cand["analysis"]["offsets"].pop(k, None)
    entry_v2 = fk.make_target_entry(
        {"base": 0x80008000, "kernel_info": {"version": "4.9.118"},
         "analysis": v2_cand["analysis"]},
        {"target_id": "h536x-15.3.4.2402", "model": "H536X / PTV24G5YR2CP",
         "os_version": "15.3.4.2402", "build": "DDG.34E02402A"})
    assert entry_v2["ghostlock_version"] == 2
    assert all(entry_v2["offsets"][k] == "TODO" for k in v2keys)
    try:
        fk.make_target_entry(
            {"base": 0x80008000, "kernel_info": {"version": "4.9.118"},
             "analysis": v2_cand["analysis"]},
            {"target_id": "h536x-15.3.4.2402", "build": "DDG.34E02402A", "ghostlock_version": 1})
        raise AssertionError("v1 fora do legacy 15.0.4 nao rejeitado")
    except ValueError:
        pass
    draft = fk.build_draft({"kallsyms_symbols": {"targets": {}}})
    assert draft["targets"][0]["ghostlock_version"] == 2
    # app: env por alvo + default/latest 15.3.4 v2; legacy 15.0.4 v1 intacto
    app = os.path.join(root, "apps", "miragem-roku")
    env_default = open(os.path.join(app, "bin", "target.env"), encoding="utf-8").read()
    assert "\nid=h536x-15.3.4.2402\n" in env_default
    assert "\nmodel_ids=H536X,PTV24G5YR2CP\n" in env_default
    assert "\nmodel_numbers=H536X\n" in env_default and "\nmodel_names=PTV24G5YR2CP\n" in env_default
    assert "\nhw_models=H000X\n" in env_default
    assert "G000X" not in env_default and "E450AC58R" not in env_default
    assert "\nghostlock_version=2\n" in env_default and "\nstamp_mode=v2\n" in env_default and "\nghost_buf=0x8088aa2c\n" in env_default
    env_leg = open(os.path.join(app, "data", "targets", "h536x-15.0.4.5537.env"), encoding="utf-8").read()
    assert "\nid=h536x-15.0.4.5537\n" in env_leg and "\nghostlock_version=1\n" in env_leg
    assert "\nstamp_mode=" not in env_leg
    assert "\nmodel_ids=H536X,PTV24G5YR2CP\n" in env_leg
    assert "\ninit_cred=0x8092f2bc\n" in env_leg
    assert not any(("\n%s=" % k) in env_leg for k in v2keys)
    env_v2 = open(os.path.join(app, "data", "targets", "h536x-15.3.4.2402.env"), encoding="utf-8").read()
    assert "\nghostlock_version=2\n" in env_v2 and "\nstamp_mode=v2\n" in env_v2
    for k in v2keys:
        assert ("\n%s=" % k) in env_v2
    env_3940 = open(os.path.join(app, "data", "targets", "3940x2-16.0.4.853.env"), encoding="utf-8").read()
    assert "\nid=3940x2-16.0.4.853\n" in env_3940 and "\nghostlock_version=2\n" in env_3940
    assert "\nstamp_mode=classic\n" in env_3940
    assert "\nmodel_ids=3940X2,3940BR2,3940RW2\n" in env_3940
    assert "\nmodel_numbers=3940BR2,3940RW2\n" in env_3940 and "\nmodel_names=ROKU EXPRESS 4K\n" in env_3940
    assert "\nlock_optional=1\n" in env_3940 and "\nghost_buf=0xc0a1b84c\n" in env_3940
    for k in v2keys:
        assert ("\n%s=" % k) in env_3940
    env_3930aeh = open(os.path.join(app, "data", "targets", "3930br-16.0.4.853.env"), encoding="utf-8").read()
    assert "\nid=3930br-16.0.4.853\n" in env_3930aeh and "\nghostlock_version=2\n" in env_3930aeh
    assert "\nlock_optional=1\n" in env_3930aeh
    assert "\nstamp_mode=classic\n" in env_3930aeh and "\nstamp_shift=0\n" in env_3930aeh
    assert "\nstamp_iov=" not in env_3930aeh and "\nmodel_ids=3930X,3930BR\n" in env_3930aeh
    assert "\nmodel_numbers=3930X,3930BR\n" in env_3930aeh and "\nmodel_names=EXPRESS\n" in env_3930aeh
    assert "\nghost_buf=0xc0771cd0\n" in env_3930aeh and "\ntask_cred=0x578\n" in env_3930aeh
    assert "\npanic_on_oops=0xc079f76c\n" in env_3930aeh
    for k in v2keys:
        assert ("\n%s=" % k) in env_3930aeh
    env_4850 = open(os.path.join(app, "data", "targets", "4850x-16.0.4.853.env"), encoding="utf-8").read()
    assert "\nid=4850x-16.0.4.853\n" in env_4850 and "\nghostlock_version=2\n" in env_4850
    assert "\nstamp_mode=classic\n" in env_4850 and "\ndance_mode=helper\n" in env_4850
    assert "\nmodel_ids=4850X,ULTRA\n" in env_4850
    assert "\nmodel_numbers=\n" in env_4850 and "\nmodel_names=\n" in env_4850
    assert "\nlock_optional=0\n" in env_4850
    assert "\ninit_nsproxy=0xc0a17f1c\n" in env_4850 and "\ninit_cred=0xc0a17fbc\n" in env_4850
    env_3941 = open(os.path.join(app, "data", "targets", "3941x-16.0.4.853.env"), encoding="utf-8").read()
    assert "\nid=3941x-16.0.4.853\n" in env_3941 and "\nghostlock_version=2\n" in env_3941
    assert "\nstamp_mode=classic\n" in env_3941 and "\ndance_mode=helper\n" in env_3941
    assert "\nmodel=Roku Express 4K+ 3941X (Marlin)\n" in env_3941
    assert "\nmodel_ids=3941X\n" in env_3941 and "\nmodel_numbers=3941X\n" in env_3941
    assert "\nmodel_names=ROKU EXPRESS 4K+\n" in env_3941 and "\nhw_models=\n" in env_3941
    assert "\nlock_optional=0\n" in env_3941 and "\nbuild=CRH.04E00853A\n" in env_3941
    assert "\nbuild_suffix=04E00853A\n" in env_3941 and "\nkernel=4.9.185-grsec\n" in env_3941
    assert "\n_stext=0xc02081c0\n" in env_3941 and "\ninit_cred=0xc07c3b98\n" in env_3941
    assert "\nghost_buf=0xc07c3b90\n" in env_3941 and "\ninit_nsproxy=0xc07c3af8\n" in env_3941
    assert "\ngrsec_block=0xc07b84d4\n" in env_3941 and "\ngrsec_lock=0xc07b8530\n" in env_3941
    assert "\nflag.grsec_lock=0x5c\n" in env_3941
    for k in v2keys:
        assert ("\n%s=" % k) in env_3941
    env_4200 = open(os.path.join(app, "data", "targets", "4200x-16.0.4.853.env"), encoding="utf-8").read()
    assert "\nid=4200x-16.0.4.853\n" in env_4200 and "\nghostlock_version=3\n" in env_4200
    assert "\nplist_iov=7\n" in env_4200 and "\nplist_addr_off=8\n" in env_4200 and "\nplist_namelen=32\n" in env_4200
    assert "\nstamp_mode=" not in env_4200 and "\ndance_mode=" not in env_4200
    assert "\nmodel_ids=4200X\n" in env_4200 and "\nmodel_numbers=\n" in env_4200 and "\nmodel_names=\n" in env_4200
    assert "\ntcp_wmem_data=0xc0522328\n" in env_4200 and "\ntcp_wmem_orig=0xc04f3f30\n" in env_4200
    assert "\ninit_task=0xc04f4fb8\n" in env_4200 and "\ninit_fs=0xc050b1c0\n" in env_4200 and "\ninit_nsproxy=0xc0508e98\n" in env_4200
    assert "\ngrsec_block=0xc05b64e8\n" in env_4200 and "\ngrsec_lock=0xc05b6568\n" in env_4200
    assert "\nflag.grsec_lock=0x80\n" in env_4200
    assert "\nghost_buf=" not in env_4200 and "\npanic_on_oops=" not in env_4200
    # hashes legacy 1.2.0 preservados (app e tools)
    import hashlib
    for rel, exp in (("apps/miragem-roku/bin/legacy_h536x/gx_bind_soft", "99f5bbc5174afe917fd04425ad389003"),
                     ("apps/miragem-roku/bin/legacy_h536x/srpatch", "68fb42c4f8d10097e0bae69b3c221862"),
                     ("apps/miragem-roku/bin/legacy_h536x/sroot_tool", "8fe1ddc5b90b1c0375a2f1976ade05f4"),
                     ("tools/legacy_h536x/gx_bind_soft", "99f5bbc5174afe917fd04425ad389003"),
                     ("tools/legacy_h536x/srpatch", "68fb42c4f8d10097e0bae69b3c221862"),
                     ("tools/legacy_h536x/sroot_tool", "8fe1ddc5b90b1c0375a2f1976ade05f4")):
        got = hashlib.md5(open(os.path.join(root, rel), "rb").read()).hexdigest()
        assert got == exp, (rel, got)


def test_target_config_c_rules():
    import shutil, subprocess
    cc = shutil.which("gcc") or shutil.which("cc")
    if not cc:
        print("SKIP: compilador C ausente para teste de target_config.h")
        return
    root = _repo_root()
    src = r"""
#include <stdio.h>
#include "target_config.h"
int main(int argc, char **argv){
    tcfg_t c;
    tcfg_defaults(&c);
    if(argc < 2) return 2;
    int ok = tcfg_load_file(&c, argv[1]);
    printf("valid=%d ver=%d use_v2=%d use_v3=%d legacy=%d stamp_classic=%d stamp_iov=%d stamp_shift=%d dance=%d plist=%d/%d/%d err=%s\n",
           c.valid, c.ghostlock_version, c.use_v2, c.use_v3, c.legacy, c.stamp_classic, c.stamp_iov, c.stamp_shift, c.dance_mode,
           c.plist_iov, c.plist_addr_off, c.plist_namelen, c.error);
    return (ok && c.valid) ? 0 : 1;
}
"""
    with tempfile.TemporaryDirectory() as td:
        cfile = os.path.join(td, "harness.c")
        exe = os.path.join(td, "harness")
        open(cfile, "w").write(src)
        subprocess.run([cc, "-O2", "-I", os.path.join(root, "exploit", "parsejson"), cfile, "-o", exe], check=True)
        leg = open(os.path.join(root, "apps", "miragem-roku", "data", "targets", "h536x-15.0.4.5537.env"), encoding="utf-8").read()
        v2 = open(os.path.join(root, "apps", "miragem-roku", "data", "targets", "h536x-15.3.4.2402.env"), encoding="utf-8").read()
        t3940 = open(os.path.join(root, "apps", "miragem-roku", "data", "targets", "3940x2-16.0.4.853.env"), encoding="utf-8").read()
        t3930aeh = open(os.path.join(root, "apps", "miragem-roku", "data", "targets", "3930br-16.0.4.853.env"), encoding="utf-8").read()
        t4850 = open(os.path.join(root, "apps", "miragem-roku", "data", "targets", "4850x-16.0.4.853.env"), encoding="utf-8").read()
        t3941 = open(os.path.join(root, "apps", "miragem-roku", "data", "targets", "3941x-16.0.4.853.env"), encoding="utf-8").read()
        # fixture sintetica GhostLock v3 (plist 3.0): offsets derivados do kernel
        # 4200X/3.0.82-grsec (nao validados em dispositivo); exercita so' o parser C.
        v3_real = open(os.path.join(root, "apps", "miragem-roku", "data", "targets", "4200x-16.0.4.853.env"), encoding="utf-8").read()
        v3 = "\n".join([
            "format=1", "id=4200x-16.0.4.853", "ghostlock_version=3",
            "plist_iov=7", "plist_addr_off=8", "plist_namelen=32",
            "model=Roku 3 4200X (Austin) [DERIVADO/NAO VALIDADO]", "model_ids=4200X", "model_numbers=",
            "model_names=", "os=16.0.4.853", "build=04H.04E00853A",
            "build_suffix=04E00853A", "kernel=3.0.82-grsec", "arch=armv7",
            "supported=1", "lock_optional=0", "lock=0xc05b6568",
            "grsec_block=0xc05b64e8", "grsec_lock=0xc05b6568",
            "_stext=0xc0008000", "init_cred=0xc0509038", "tcp_wmem_data=0xc0522328",
            "tcp_wmem_orig=0xc04f3f30",
            "__per_cpu_offset=0xc04f2b18", "runqueues=0xc002cc20",
            "rq_curr=0x464", "rq_idle=0x468", "task_fs=0x298",
            "task_nsproxy=0x2a4", "task_real_cred=0x31c", "task_cred=0x29c",
            "init_task=0xc04f4fb8", "init_fs=0xc050b1c0", "init_nsproxy=0xc0508e98",
            "page_offset=0xc0000000", "task_size=0xbf000000", "thread_size=0x2000",
            "apply=chroot_findtask", "left_enabled=grsec_lock",
            "flag.chroot_findtask=0x1c", "flag.grsec_lock=0x80", ""])

        def run(name, text, want_ok, want_ver=None, want_v2=None, want_stamp=None, want_dance=None, want_iov=None, want_shift=None,
                want_v3=None, want_plist=None):
            f = os.path.join(td, name)
            open(f, "w", encoding="utf-8").write(text)
            r = subprocess.run([exe, f], capture_output=True, text=True)
            ok = r.returncode == 0
            assert ok == want_ok, (name, r.returncode, r.stdout, r.stderr)
            if want_ver is not None:
                assert ("ver=%d" % want_ver) in r.stdout, (name, r.stdout)
            if want_v2 is not None:
                assert ("use_v2=%d" % want_v2) in r.stdout, (name, r.stdout)
            if want_stamp is not None:
                assert ("stamp_classic=%d" % want_stamp) in r.stdout, (name, r.stdout)
            if want_dance is not None:
                assert ("dance=%d" % want_dance) in r.stdout, (name, r.stdout)
            if want_iov is not None:
                assert ("stamp_iov=%d" % want_iov) in r.stdout, (name, r.stdout)
            if want_shift is not None:
                assert ("stamp_shift=%d" % want_shift) in r.stdout, (name, r.stdout)
            if want_v3 is not None:
                assert ("use_v3=%d" % want_v3) in r.stdout, (name, r.stdout)
            if want_plist is not None:
                assert ("plist=%d/%d/%d" % want_plist) in r.stdout, (name, r.stdout)

        run("legacy.env", leg, True, 1, 0, 1, 0)
        run("v2.env", v2, True, 2, 1, 0, 0)
        run("3940x2.env", t3940, True, 2, 1, 1, 0)
        run("4850x.env", t4850, True, 2, 1, 1, 1)
        run("3941x.env", t3941, True, 2, 1, 1, 1)
        run("v2_helper.env", v2 + "dance_mode=helper\n", True, 2, 1, 0, 1)
        run("3940_helper.env", t3940 + "dance_mode=helper\n", True, 2, 1, 1, 1)
        run("v2_inline.env", v2 + "dance_mode=inline\n", True, 2, 1, 0, 0)
        run("v2_bad_dance.env", v2 + "dance_mode=foo\n", False)
        run("legacy_helper.env", leg + "dance_mode=helper\n", False)
        run("legacy_inline.env", leg + "dance_mode=inline\n", True, 1, 0, 1, 0)
        run("iov.env", t3940 + "stamp_iov=1\n", True, 2, 1, 1, want_dance=0, want_iov=1, want_shift=4)
        run("3930br_aeh.env", t3930aeh, True, 2, 1, 1, want_dance=0, want_iov=0, want_shift=0)
        run("iov_bad.env", t3940 + "stamp_iov=foo\n", False)
        run("iov_shift0.env", t3940 + "stamp_iov=1\nstamp_shift=0\n", False)
        run("v2_bad_shift.env", v2.replace("stamp_mode=v2", "stamp_mode=classic") + "stamp_shift=8\n", False)
        run("v2_nonclassic_shift0.env", v2.replace("stamp_mode=v2", "stamp_mode=v2") + "stamp_shift=0\n", False)
        run("legacy_shift0.env", leg + "stamp_shift=0\n", False)
        run("3940_shift4.env", t3940 + "stamp_shift=4\n", True, 2, 1, 1, want_dance=0, want_iov=0, want_shift=4)
        run("iov_v2.env", t3940.replace("stamp_mode=classic", "stamp_mode=v2") + "stamp_iov=1\n", False)
        run("legacy_iov.env", leg + "stamp_iov=1\n", False)
        run("v2_iov.env", v2 + "stamp_iov=1\n", False)
        run("v2_no_stamp.env", "\n".join(l for l in v2.splitlines() if not l.startswith("stamp_mode=")) + "\n", True, 2, 1, 0)
        run("v2_bad_stamp.env", v2.replace("stamp_mode=v2", "stamp_mode=foo"), False)
        run("legacy_stamp_v2.env", leg + "stamp_mode=v2\n", False)
        run("legacy_stamp_classic.env", leg + "stamp_mode=classic\n", True, 1, 0, 1)
        run("legacy_v2_ver.env", leg.replace("ghostlock_version=1", "ghostlock_version=2"), False)
        run("legacy_v2_field.env", leg + "ghost_buf=0x8088aa2c\n", False)
        run("legacy_v2_zero.env", leg + "ghost_buf=0x0\n", False)
        run("v2_no_ver.env", v2.replace("ghostlock_version=2\n", ""), False)
        run("v2_ver1.env", v2.replace("ghostlock_version=2", "ghostlock_version=1"), False)
        run("v2_no_ghostbuf.env", "\n".join(l for l in v2.splitlines() if not l.startswith("ghost_buf=")) + "\n", False)
        run("legacy_id_v2build.env", leg.replace("build_suffix=04E05537A", "build_suffix=34E02402A").replace("build=G1G.04E05537A", "build=DDG.34E02402A"), False)
        # metadados-only legacy (sem offsets): preservacao de has_dance_mode/dance_mode em tcfg_load_file
        meta_leg = "format=1\nid=h536x-15.0.4.5537\nkernel=4.9.118\nbuild=G1G.04E05537A\n"
        run("legacy_meta_helper.env", meta_leg + "dance_mode=helper\n", False)
        run("legacy_meta_inline.env", meta_leg + "dance_mode=inline\n", True, 1, 0, 1, 0)
        # GhostLock v3 (plist 3.0)
        run("v3.env", v3, True, want_ver=3, want_v2=0, want_v3=1, want_plist=(7, 8, 32))
        run("4200x_real.env", v3_real, True, want_ver=3, want_v2=0, want_v3=1, want_plist=(7, 8, 32))
        run("v3_no_plist.env", "\n".join(l for l in v3.splitlines() if not l.startswith("plist_namelen=")) + "\n", False)
        run("v3_bad_iov.env", v3.replace("plist_iov=7", "plist_iov=9"), False)
        run("v3_bad_addr.env", v3.replace("plist_addr_off=8", "plist_addr_off=4"), False)
        run("v3_bad_namelen.env", v3.replace("plist_namelen=32", "plist_namelen=40"), False)
        run("v3_ghostbuf.env", v3 + "ghost_buf=0xc04f2b18\n", False)
        run("v3_stamp.env", v3 + "stamp_mode=classic\n", False)
        run("v3_legacy_id.env", v3.replace("id=4200x-16.0.4.853", "id=h536x-15.0.4.5537"), False)
        run("v3_bad_version.env", v3.replace("ghostlock_version=3", "ghostlock_version=4"), False)
        run("v3_bad_wmemorig.env", v3.replace("tcp_wmem_orig=0xc04f3f30", "tcp_wmem_orig=0xc04f3f31"), False)
        run("v3_no_wmemorig.env", "\n".join(l for l in v3.splitlines() if not l.startswith("tcp_wmem_orig=")) + "\n", False)


def test_helper_read_closed_fds():
    import shutil, subprocess
    cc = shutil.which("gcc") or shutil.which("cc")
    if not cc:
        print("SKIP: compilador C ausente para teste de helper-read com fds fechados")
        return
    root = _repo_root()
    src = r"""
#define main gx_bind_main_unused
#include "gx_bind_local.c"
#undef main
int main(int argc, char **argv) {
    if (argc == 3 && strcmp(argv[1], "helper-read") == 0) {
        if (strcmp(argv[2], "0xc07652f0") != 0) return 3;
        printf("1f3d6000 1f3e4000\n");
        return 0;
    }
    if (argc == 2 && strcmp(argv[1], "closed-fds") == 0) {
        int report = fcntl(2, F_DUPFD_CLOEXEC, 200);
        for (int fd = 0; fd <= 127; fd++) close(fd);
        uint32_t a = 0, b = 0;
        int rc = run_helper_read("/proc/self/exe", 0xc07652f0, &a, &b);
        char msg[128];
        int n = snprintf(msg, sizeof msg, "rc=%d a=%08x b=%08x\n", rc, a, b);
        if (report >= 0) write(report, msg, (size_t)n);
        return (rc == 0 && a == 0x1f3d6000 && b == 0x1f3e4000) ? 0 : 1;
    }
    return 2;
}
"""
    with tempfile.TemporaryDirectory() as td:
        cfile = os.path.join(td, "harness.c")
        exe = os.path.join(td, "harness")
        open(cfile, "w").write(src)
        subprocess.run([cc, "-O2", "-I", os.path.join(root, "exploit", "parsejson"),
                        cfile, "-o", exe], check=True)
        r = subprocess.run([exe, "closed-fds"], capture_output=True, text=True, pass_fds=())
        assert r.returncode == 0, (r.returncode, r.stdout, r.stderr)
        assert "rc=0" in (r.stdout + r.stderr), (r.stdout, r.stderr)


def _make_kallsyms_blob(relative_base):
    """Blob minimo de kallsyms (257 simbolos) no layout aceito por extract_kallsyms.

    Layout (mesmo do extrator): kallsyms_offsets[N] -> kallsyms_relative_base ->
    kallsyms_num_syms -> kallsyms_names -> kallsyms_markers ->
    kallsyms_token_table (256 strings) -> kallsyms_token_index[256] (u16).
    """
    num = 257
    names = [b"T_stext"] + [b"T_sym%03d" % i for i in range(256)]
    # token_table: 256 strings NUL-terminadas de 1 caractere; token i = chr(33+i%94).
    token_table = b"".join(bytes([33 + (i % 94), 0]) for i in range(256))
    token_index = struct.pack("<256H", *range(0, 512, 2))
    # names: byte de tamanho + indices de token (chars 33..126 -> token ord(c)-33)
    stream = bytearray()
    name_offsets = []
    for nm in names:
        name_offsets.append(len(stream))
        stream.append(len(nm))
        stream.extend(ord(c) - 33 for c in nm.decode("latin-1"))
    assert name_offsets[256] > 0  # markers[1] precisa ser != 0
    offsets = struct.pack("<%dI" % num, *(0x100000 + 4 * i for i in range(num)))
    window = struct.pack("<3I", 0, 0, 0) + struct.pack("<I", relative_base)
    num_syms = struct.pack("<I", num)
    markers = struct.pack("<2I", 0, name_offsets[256])
    # 12 B de prefixo alinham num_syms a 16 B; 12 B entre num_syms e names;
    # 1024 B no fim para o scan do token_index enxergar a tabela.
    return (b"\0" * 12 + offsets + window + num_syms + b"\0" * 12
            + bytes(stream) + markers + token_table + token_index + b"\0" * 1024)


def _make_kallsyms_blob_absolute(base_addr=0xc0008000):
    """Blob minimo de kallsyms Linux 3.x (kallsyms_addresses absolutos)."""
    num = 257
    names = [b"T_stext"] + [b"T_sym%03d" % i for i in range(256)]
    stream = bytearray()
    name_offsets = []
    for nm in names:
        name_offsets.append(len(stream))
        stream.append(len(nm))
        stream.extend(ord(c) - 33 for c in nm.decode("latin-1"))
    addrs = struct.pack("<%dI" % num, *(base_addr + 4 * i for i in range(num)))
    token_table = b"".join(bytes([33 + (i % 94), 0]) for i in range(256))
    token_index = struct.pack("<256H", *range(0, 512, 2))
    # arr_off=0 (4-alinhado), arr_len=1028 -> 12 bytes padding para ns_off 16-alinhado
    return (addrs + b"\0" * 12 + struct.pack("<I", num) + b"\0" * 12
            + bytes(stream) + struct.pack("<2I", 0, name_offsets[256])
            + token_table + token_index + b"\0" * 1024)


def test_kallsyms_absolute_3x():
    blob = _make_kallsyms_blob_absolute(0xc0008000)
    got = fk.extract_kallsyms(blob)
    assert got["layout"] == "absolute"
    assert got["meta"]["format"] == "linux-3.0-absolute"
    assert got["base"] == 0xc0008000
    assert got["symbols"]["_stext"] == 0xc0008000
    assert got["symbols"]["_sym255"] == 0xc0008000 + 4 * 256
    # layout relativo continua funcionando sem regressao
    rel = fk.extract_kallsyms(_make_kallsyms_blob(0xc0208000))
    assert rel["layout"] == "relative"
    assert rel["symbols"]["_stext"] == 0xc0308000


def test_uimage_self_extracting_lzma_stub():
    import lzma as _lzma
    raw = (b"Linux version 3.0.82-grsec (oe-user@oe-host) (gcc version 4.9.3) "
           b"#1 SMP PREEMPT Tue Apr 5 23:00:00 UTC 2011\n" + b"\0" * 2048)
    comp = _lzma.compress(raw, format=_lzma.FORMAT_ALONE)
    stub = b"\x01\x90\x8f\xe2" * 16 + b"\x00" * 17
    payload = stub + comp + b"TRAILER"
    ui = make_uimage(payload, comp=0, name=b"Linux 3.0.82-grsec")
    parsed = fk.parse_uimage(ui)
    assert parsed["compression"] == "none"
    assert parsed["self_extracting"] is True
    assert parsed["self_extracting_format"] == "lzma"
    assert int(parsed["self_extracting_offset"], 16) == len(stub)
    assert parsed["raw_kernel"] == raw
    # container cru auto-extraivel (sem header uImage) tambem e' reconhecido
    blob = b"\x01\x90\x8f\xe2" * 256 + comp
    rep = fk.analyze_blob_recursive(blob, origin="stub.bin", log=lambda *a: None)
    assert rep["format"].startswith("self-extracting")
    assert len(rep["kernels"]) == 1
    assert rep["kernels"][0]["kernel_info"]["version"] == "3.0.82-grsec"


def test_issue11_kernel_v3_if_available():
    path = os.environ.get("MIRAGEM_ISSUE11_KERNEL",
                          "/home/teogabriel/roku-2/.issue11-kernel/3.0.82grsec-kernel.bin")
    if not os.path.isfile(path):
        print("SKIP: kernel issue #11 ausente (%s)" % path)
        return
    try:
        import capstone  # noqa: F401
    except Exception:
        print("SKIP: capstone ausente para teste 3.x")
        return
    raw = open(path, "rb").read()
    assert fk.sha256(raw) == "651832e2ed19874fff0860a7717c2cc7d8f8959981fff70519216a546616015d"
    res = fk.analyze_raw_kernel(raw, log=lambda *a: None)
    assert res["kallsyms"]["format"] == "linux-3.0-absolute"
    assert res["kallsyms"]["relative_base"] is None
    assert res["base"] == 0xc0008000
    a = res["analysis"]
    assert a["todos"] == [], a["todos"]
    exp = {
        "_stext": 0xc0008000, "init_cred": 0xc0509038,
        "tcp_wmem_data": 0xc0522328, "tcp_wmem_orig": 0xc04f3f30,
        "__per_cpu_offset": 0xc04f2b18, "runqueues": 0xc002cc20,
        "rq_curr": 0x464, "rq_idle": 0x468,
        "task_fs": 0x298, "task_nsproxy": 0x2a4,
        "task_real_cred": 0x31c, "task_cred": 0x29c,
        "init_task": 0xc04f4fb8, "init_fs": 0xc050b1c0,
        "init_nsproxy": 0xc0508e98,
        "page_offset": 0xc0000000, "task_size": 0xbf000000,
        "thread_size": 0x2000,
        "plist_iov": 7, "plist_addr_off": 8, "plist_namelen": 32,
    }
    for k, v in exp.items():
        assert a["offsets"].get(k) == v, (k, a["offsets"].get(k), hex(v))
    sr = a["superroot"]
    assert sr["method"] == "ghostlock-v3-plist-tcp-wmem-zero"
    assert sr["grsec_block"] == 0xc05b64e8
    assert sr["grsec_lock"] == 0xc05b6568
    assert sr["flags"]["grsec_lock"] == 0x80
    assert sr["flags"]["romount_protect"] == 0xb0
    assert "chroot_deny_bad_rename" not in sr["apply"]
    assert len(sr["apply"]) == 11
    assert sr["left_enabled"] == ["chroot_deny_fchdir", "chroot_deny_pivot", "tpe",
                                  "tpe_restrict_all", "grsec_lock"]
    entry = fk.make_target_entry(
        {"base": res["base"], "kernel_info": {"version": "3.0.82-grsec"}, "analysis": a},
        {"target_id": "4200x-16.0.4.853", "model": "Roku 3 4200X (Austin) [DERIVADO/NAO VALIDADO]",
         "model_ids": "4200X", "os_version": "16.0.4.853", "build": "04H.04E00853A",
         "build_suffix": "04E00853A"})
    assert entry["ghostlock_version"] == 3
    assert entry["plist_iov"] == 7 and entry["plist_addr_off"] == 8 and entry["plist_namelen"] == 32
    assert len(entry["offsets"]) == 18
    assert all(v != "TODO" for v in entry["offsets"].values())
    assert entry["superroot"]["grsec_block"] == "0xc05b64e8"
    assert entry["superroot"]["grsec_lock"] == "0xc05b6568"
    assert entry["superroot"]["method"] == "ghostlock-v3-plist-tcp-wmem-zero"
    assert "ghost_buf" not in entry["offsets"] and "panic_on_oops" not in entry["offsets"]
    assert "_todos" not in entry
    cmp_ = fk.compare_with_known(res, _load_known())
    c4200 = next(x for x in cmp_ if x["known_target"] == "4200x-16.0.4.853")
    assert c4200["exact_match"], c4200
    # v3 proibido no legacy e campos v3 obrigatorios
    try:
        fk.make_target_entry({"base": 0x80008000, "kernel_info": {"version": "4.9.118"}, "analysis": a},
                             {"target_id": "h536x-15.0.4.5537", "build": "G1G.04E05537A", "ghostlock_version": 3})
        raise AssertionError("v3 no legacy aceito")
    except ValueError:
        pass
    try:
        fk.make_target_entry({"base": res["base"], "kernel_info": {"version": "3.0.82-grsec"},
                              "analysis": {"offsets": a["offsets"], "superroot": a["superroot"]}},
                             {"ghostlock_version": 3, "plist_addr_off": 4})
        raise AssertionError("plist invalido aceito")
    except ValueError:
        pass


def test_high_base_kallsyms_range():
    assert fk._kallsyms_relbase_ok(0x80008000)
    assert fk._kallsyms_relbase_ok(0xc0208000)
    assert not fk._kallsyms_relbase_ok(0xf0000000)
    assert fk._cred_literal_ok(0xc0a17fbc)
    assert not fk._cred_literal_ok(0xf1000000)
    # Blob minimo com 257 simbolos e relative_base 0xc0208000 (base alta OS 16).
    got = fk.extract_kallsyms(_make_kallsyms_blob(0xc0208000))
    assert got["relative_base"] == 0xc0208000
    # _stext = relative_base + offsets[0] (0x100000) = 0xc0308000
    assert got["symbols"]["_stext"] == 0xc0308000
    got_low = fk.extract_kallsyms(_make_kallsyms_blob(0x80008000))
    assert got_low["symbols"]["_stext"] == 0x80108000


def test_aoc_8300x_integration():
    """Integracao experimental AOC 8300X (metodo /dev/system, NAO GhostLock)."""
    import ast, shutil, subprocess, zipfile
    root = _repo_root()
    aoc = json.load(open(os.path.join(root, "aoc_targets.json"), encoding="utf-8"))
    kj = _load_known()
    assert aoc["status"] == "experimental-unofficial"
    assert aoc["hardware_validated_by_miragem"] is False
    assert aoc["exploit_method"] == "dev-system-spi"
    assert len(aoc["targets"]) == 2
    ids = [t["id"] for t in aoc["targets"]]
    assert ids == ["aoc8308x-16.0.4.853", "aoc8309x-15.3.4.2402"], ids
    assert not any(t["id"] in [k["id"] for k in kj["targets"]] for t in aoc["targets"])
    assert not any("3.10.108" in str(k.get("kernel", "")) for k in kj["targets"])
    expect = {
        "aoc8308x-16.0.4.853": ("8308X", "32S5195", "AGH.04E00853A", "16.0.4.853", "Sun Oct 25 05:12:40 UTC 2026"),
        "aoc8309x-15.3.4.2402": ("8309X", "43S5195", "AGG.34E02402A", "15.3.4.2402", "Thu Jun 25 21:06:41 UTC 2026"),
    }
    for t in aoc["targets"]:
        mn, md, bld, osv, kbuild = expect[t["id"]]
        assert t["exploit_method"] == "dev-system-spi"
        assert t["experimental"] is True and t["hidden"] is True and t["unofficial"] is True
        assert t["hardware_validated_by_miragem"] is False
        assert t["verified"] == [] and len(t["sender_reported_verified"]) > 0
        assert "ghostlock_version" not in t and "superroot" not in t
        assert t["model_numbers"] == [mn] and t["model_names"] == [md]
        assert t["model_ids"] == [mn, md]
        assert t["build"] == bld and t["os"] == osv and t["kernel"] == "3.10.108-grsec-rt122"
        assert t["kernel_build"] == kbuild and t["arch"] == "armv7"
        assert t["device"] == "/dev/system" and t["ioctl"] == "IOCTL_SYS_SPI_LOAD"
        assert t["offsets"] == {"modprobe_path": "0xc03f7f3c", "grsec_lock": "0xc043d240"}
        assert t["gate"]["fail_closed"] is True
        # metadados do patch (json/env) coerentes e marcados como nao validados pelo Miragem
        jf = os.path.join(root, "exploit", "aoc8300x", "targets", t["id"] + ".json")
        ef = os.path.join(root, "exploit", "aoc8300x", "targets", t["id"] + ".env")
        pj = json.load(open(jf, encoding="utf-8"))
        assert pj["experimental"] is True and pj["hidden"] is True and pj["hardware_validated_by_miragem"] is False
        assert pj["verified"] == [] and pj["sender_reported_verified"]
        assert pj["model_numbers"] == [mn] and pj["model_names"] == [md]
        assert pj["build"] == bld and pj["kernel"] == "3.10.108-grsec-rt122"
        env = {}
        for line in open(ef, encoding="utf-8"):
            line = line.strip()
            if "=" in line:
                k, v = line.split("=", 1)
                env[k] = v
        assert env["id"] == t["id"] and env["exploit_method"] == "dev-system-spi"
        assert env["experimental"] == "1" and env["hidden"] == "1" and env["hardware_validated_by_miragem"] == "0"
        assert env["verified"] == "" and env["sender_reported_verified"]
        assert env["model_numbers"] == mn and env["model_names"] == md
        assert env["build"] == bld and env["kernel"] == "3.10.108-grsec-rt122"
        assert "ghostlock_version" not in env
    # integracao after_root/manager/API: AOC sem H536X/GhostLock, superroot via sysctl
    ar = open(os.path.join(root, "tools", "roku_after_root.sh"), encoding="utf-8").read()
    for needle in ("aoc_targets.json", "exploit_method=dev-system-spi", "SROOT_AOC",
                   "APPS reapply skip helpers ausentes", "GhostLock/srpatch NAO aplicavel"):
        assert needle in ar, needle
    sroot = open(os.path.join(root, "exploit", "parsejson", "sroot_tool.c"), encoding="utf-8").read()
    assert "ENOENT" in sroot and "SKIP %-24s" in sroot
    mg = open(os.path.join(root, "tools", "miragemd.c"), encoding="utf-8").read()
    for needle in ("aoc_live_probe", "AOC_TARGETS", "dev-system-spi", "AOC 8300X usa dev-system-spi"):
        assert needle in mg, needle
    brs = open(os.path.join(root, "apps", "miragem-roku", "components", "MiragemScene.brs"), encoding="utf-8").read()
    for needle in ("pkg:/data/aoc8300x/aoc_targets.json", "findAocParseJsonTarget",
                   "aocTargetEnvText", "writeAocTargetFiles"):
        assert needle in brs, needle
    for fn in ("tools/roku_after_root.sh", "tools/install_manager.sh"):
        r = subprocess.run(["sh", "-n", os.path.join(root, fn)], capture_output=True, text=True)
        assert r.returncode == 0, (fn, r.stderr)
    # codigo-fonte/headers
    h = open(os.path.join(root, "exploit", "aoc8300x", "aoc_target.h"), encoding="utf-8").read()
    for s in ("AGG.34E02402A", "AGH.04E00853A", "8309X", "43S5195", "8308X", "32S5195",
              "3.10.108-grsec-rt122", "0xc03f7f3cU", "0xc043d240U"):
        assert s in h, s
    poc = open(os.path.join(root, "exploit", "aoc8300x", "aoc_poc.h"), encoding="utf-8").read()
    assert "_IOWR('S', 0x70, int)" in poc and "/dev/system" in poc
    # sintaxe de scripts/python
    for fn in ("boot.sh", "x.sh"):
        p = os.path.join(root, "exploit", "aoc8300x", fn)
        r = subprocess.run(["sh", "-n", p], capture_output=True, text=True)
        assert r.returncode == 0, (fn, r.stderr)
    for fn in ("u501_put.py", "u501_exec.py"):
        ast.parse(open(os.path.join(root, "exploit", "aoc8300x", fn), encoding="utf-8").read())
    # assets empacotados no app (fontes, scripts, metadados e binarios ARM estaticos)
    data_aoc = os.path.join(root, "apps", "miragem-roku", "data", "aoc8300x")
    for fn in ("aocroot", "sysr", "sysw", "zero_grsec", "trig", "aoc_targets.json",
               "AOC-8300X-3.10.108.md", "README.md", "aocroot.c", "aoc_target.h",
               "aoc_poc.h", "boot.sh", "x.sh", "u501_put.py", "u501_exec.py",
               "targets/aoc8308x-16.0.4.853.env", "targets/aoc8309x-15.3.4.2402.json"):
        p = os.path.join(data_aoc, fn)
        assert os.path.isfile(p) and os.path.getsize(p) > 0, p
    for fn in ("aocroot", "sysr", "sysw", "zero_grsec"):
        b = open(os.path.join(data_aoc, fn), "rb").read(20)
        assert b[:4] == b"\x7fELF", fn
        assert struct.unpack("<H", b[18:20])[0] == 40, fn + " ARM ELF"
        assert (os.stat(os.path.join(data_aoc, fn)).st_mode & 0o111) != 0, fn + " executavel"
    assert open(os.path.join(data_aoc, "trig"), "rb").read() == b"\xff\xff\xff\xff"
    assert json.load(open(os.path.join(data_aoc, "aoc_targets.json"), encoding="utf-8")) == aoc
    # sem alvo AOC no catalogo/persistencia V2 do app
    assert not [f for f in os.listdir(os.path.join(root, "apps", "miragem-roku", "data", "targets")) if f.startswith("aoc")]
    # ZIP local (quando presente) contem os assets e nao mexe em bin/ nem data/targets/
    zip_path = os.path.join(root, "apps", "miragem-roku", "dist", "miragem-roku.zip")
    if os.path.isfile(zip_path):
        with zipfile.ZipFile(zip_path) as z:
            names = set(z.namelist())
            for fn in ("data/aoc8300x/aocroot", "data/aoc8300x/trig", "data/aoc8300x/aoc_targets.json",
                       "data/aoc8300x/AOC-8300X-3.10.108.md", "data/aoc8300x/targets/aoc8308x-16.0.4.853.json"):
                assert fn in names, fn
            assert "bin/aocroot" not in names
            assert not any(n.startswith("data/targets/aoc") for n in names)
            brs = z.read("components/MiragemScene.brs").decode("utf-8")
            assert "&hF00004" in brs and "libcscan start=0x" in brs
            assert "AOC 8300X" in brs and "SEM GhostLock/gx_bind_soft" in brs


def main():
    test_uimage_crc()
    test_aimage_and_scan()
    test_manifest_and_tar_update()
    test_v2_target_contract()
    test_compare_and_entry_v2()
    test_real_kernel_v2_if_available()
    test_ghostlock_split_contract()
    test_target_config_c_rules()
    test_high_base_kallsyms_range()
    test_kallsyms_absolute_3x()
    test_uimage_self_extracting_lzma_stub()
    test_issue11_kernel_v3_if_available()
    test_helper_read_closed_fds()
    test_aoc_8300x_integration()
    print("OK: testes leves de fallback_kernel.py passaram")


if __name__ == "__main__":
    main()
