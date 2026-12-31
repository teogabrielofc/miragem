#!/usr/bin/env python3
"""Testes leves do alvo experimental Roku 16.1.4.1227 (AEH.14E01227A) e do
metodo portal DCL + GhostLock 16.1. Sem TV, sem firmware, sem segredos.

Rode: python3 tools/test_roku161.py
"""
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TID = "3930br-16.1.4.1227"
V3TID = "4200x-16.1.4.1227"


def rd(p):
    return open(os.path.join(ROOT, p), "rb").read()


def rdjson(p):
    return json.loads(rd(p).decode("utf-8"))


def md5(data):
    return hashlib.md5(data).hexdigest()


def test_target_contract():
    kj = rdjson("kernels.json")
    assert kj["schema"] == 1 and kj.get("default_target") == "h536x-15.3.4.2402"
    ids = [t["id"] for t in kj["targets"]]
    assert ids == [
        "h536x-15.0.4.5537", "h536x-15.3.4.2402", "3940x2-16.0.4.853",
        "3930br-16.0.4.853", "4850x-16.0.4.853", "3941x-16.0.4.853", TID,
        "4200x-16.0.4.853", "4200x-16.1.4.1227",
    ], ids
    t = next(x for x in kj["targets"] if x["id"] == TID)
    # oculto/experimental/nao oficial, fora do catalogo normal
    assert t["experimental"] is True and t["hidden"] is True and t["unofficial"] is True
    assert t["root_method"] == "dev-portal-dcl-ghostlock"
    assert t["parsejson_uaf"] == "patched"
    assert t["ghostlock_version"] == 2
    assert t["stamp_mode"] == "classic" and t["stamp_shift"] == 0
    assert "stamp_iov" not in t
    # modelo/build/OS/kernel exatos; nao colide com AEH 16.0.4
    assert t["model_ids"] == ["3930X", "3930BR"]
    assert t["model_numbers"] == ["3930X", "3930BR"]
    assert t["model_names"] == ["EXPRESS"]
    assert t["os"] == "16.1.4.1227"
    assert t["build"] == "AEH.14E01227A" and t["build_suffix"] == "14E01227A"
    assert t["kernel"] == "4.9.185-grsec" and t["arch"] == "armv7"
    old = next(x for x in kj["targets"] if x["id"] == "3930br-16.0.4.853")
    assert old["build"] == "AEH.04E00853A" and old["os"] == "16.0.4.853"
    assert t["build"] != old["build"] and t["os"] != old["os"]
    # offsets 16.1 validados: mesmos dados do 16.0.4 exceto rb_erase +0x40
    assert t["offsets"]["_stext"] == "0xc02081c0"
    assert t["offsets"]["rb_erase"] == "0xc0386774"
    assert old["offsets"]["rb_erase"] == "0xc0386734"
    assert int(t["offsets"]["rb_erase"], 16) == int(old["offsets"]["rb_erase"], 16) + 0x40
    for k in ("init_cred", "tcp_wmem_data", "__per_cpu_offset", "runqueues",
              "rq_curr", "rq_idle", "task_fs", "task_nsproxy", "task_real_cred",
              "task_cred", "fs_root", "mnt_namespace_root", "current_chrooted",
              "page_offset", "task_size", "thread_size", "ghost_buf", "init_task",
              "init_fs", "init_nsproxy", "panic_on_oops"):
        assert t["offsets"][k] == old["offsets"][k], k
    assert len(t["offsets"]) == 23
    # superroot derivado estaticamente, nao reivindicado
    assert t["superroot"]["grsec_block"] == "0xc0765514"
    assert t["superroot"]["grsec_lock"] == "0xc0765564"
    assert t["superroot"]["lock_optional"] is False
    assert t["superroot"]["verified"] == ["mount", "proc", "dmesg", "chmod", "mknod", "unix", "shmat", "sysctl"]
    assert t["verified"] == ["read", "root", "chroot-escape", "superroot", "handoff", "persistence"]
    assert t["root_chain"]["handoff_verified"] == ["manager-8090", "ssh-22"]
    assert t["root_chain"]["persistence_verified"] == ["nvram-hook", "root_orch3-boot", "superroot-auto", "handoff-auto"]
    assert t["superroot"]["lock_optional"] is False
    rc = t["root_chain"]
    assert rc["task_comm_offset"] == "0x3b8"
    assert rc["init_uts_ns"] == "0xc076b2e0"
    assert rc["v_rq"] == "0xdfb2e324"
    assert rc["root_port"] == 23230
    assert rc["helper"] == "roku161_root_orch3.arm"
    # sem firmware/serial/MAC/chave/senha no alvo
    blob = json.dumps(t).lower()
    for bad in ("/dev/mtd", "update.roku", "serial", "mac:", "password", "telinux", "blockd.zip"):
        assert bad not in blob, bad
    # os outros alvos continuam intactos
    for keep in ("h536x-15.0.4.5537", "h536x-15.3.4.2402", "3940x2-16.0.4.853", "3941x-16.0.4.853"):
        x = next(y for y in kj["targets"] if y["id"] == keep)
        assert x.get("root_method") is None and x.get("parsejson_uaf") is None


def test_v3_target_contract():
    kj = rdjson("kernels.json")
    t = next(x for x in kj["targets"] if x["id"] == V3TID)
    assert t["ghostlock_version"] == 3
    assert t["plist_iov"] == 7 and t["plist_addr_off"] == 8 and t["plist_namelen"] == 32
    assert t["experimental"] is True and t["hidden"] is True and t["unofficial"] is True
    assert t["root_method"] == "dev-portal-dcl-ghostlock" and t["parsejson_uaf"] == "patched"
    assert t["os"] == "16.1.4.1227" and t["build"] == "04H.14E01227A" and t["build_suffix"] == "14E01227A"
    assert t["kernel"] == "3.0.82-grsec" and t["arch"] == "armv7"
    assert t["model_ids"] == ["4200X"] and t["model_numbers"] == [] and t["model_names"] == []
    assert t["verified"] == [] and t["superroot"]["verified"] == []
    assert t["root_chain"]["helper"] == "roku161_root_orch3_v3.arm"
    assert t["root_chain"]["impl"] == "root_orch3_v3"
    assert t["root_chain"]["init_uts_ns"] == "0xc04ffcac"
    assert t["root_chain"]["task_comm_offset"] == "0x1f0"
    assert t["root_chain"]["v_rq"] == "0x0"
    assert t["root_chain"]["root_port"] == 23230
    offs = t["offsets"]
    assert offs["_stext"] == "0xc0008000"
    assert offs["init_cred"] == "0xc05130f8"
    assert offs["tcp_wmem_data"] == "0xc052cd08"
    assert offs["tcp_wmem_orig"] == "0xc04fdfd8"
    assert offs["__per_cpu_offset"] == "0xc04fcb18"
    assert offs["runqueues"] == "0xc002cc40"
    assert offs["init_task"] == "0xc04ff058"
    assert offs["init_fs"] == "0xc0515ba0"
    assert offs["init_nsproxy"] == "0xc0512f58"
    assert offs["rq_curr"] == "0x464" and offs["rq_idle"] == "0x468"
    assert offs["task_fs"] == "0x298" and offs["task_nsproxy"] == "0x2a4"
    assert offs["task_real_cred"] == "0x31c" and offs["task_cred"] == "0x29c"
    assert t["superroot"]["grsec_block"] == "0xc05c20c8"
    assert t["superroot"]["grsec_lock"] == "0xc05c2148"
    assert t["superroot"]["flags"]["grsec_lock"] == "0x80"
    assert t["superroot"]["flags"]["romount_protect"] == "0xb0"
    assert "chroot_deny_bad_rename" not in t["superroot"]["flags"]
    assert len(t["superroot"]["apply"]) == 11
    # helper v3 + fonte estatica
    helper = rd("tools/roku161_root_orch3_v3.arm")
    assert helper[:4] == b"\x7fELF" and helper[4] == 1 and helper[5] == 1
    assert struct.unpack("<H", helper[18:20])[0] == 40
    assert md5(helper) == t["root_chain"]["helper_md5"]
    assert rd("studio/www/resources/roku161_root_orch3_v3.arm") == helper
    for needle in (b"ROOTSHELL_READY", b"ORCH3 ghost3", b"3.0.82-grsec", b"04H.14E01227A"):
        assert needle in helper, needle
    assert b"192.168." not in helper
    src = rd("exploit/roku161/root_orch3_v3.c").decode()
    for needle in ("/proc/version", "/etc/build-info", "verify_kernel_build", "ghost_dance_plist3", "wmem_orig", "v3_state", "G_PLIST_IOV"):
        assert needle in src, needle
    assert "HOST_IP" not in src and "connect(" not in src


def test_helper_and_resources():
    t = next(x for x in rdjson("kernels.json")["targets"] if x["id"] == TID)
    helper = rd("tools/roku161_root_orch3.arm")
    assert helper[:4] == b"\x7fELF" and helper[4] == 1 and helper[5] == 1
    assert struct.unpack("<H", helper[18:20])[0] == 40  # EM_ARM
    assert md5(helper) == t["root_chain"]["helper_md5"], md5(helper)
    assert rd("studio/www/resources/roku161_root_orch3.arm") == helper
    assert b"ROOTSHELL_READY" in helper
    # callback IP removido (sem IP LAN hardcoded)
    assert b"192.168." not in helper
    # fonte + handoff presentes e sincronizados
    handoff = rd("exploit/roku161/handoff.sh")
    assert handoff == rd("studio/www/resources/roku161_handoff.sh")
    assert b"roku161-handoff.log" in handoff and b"miragemd" in handoff
    assert b"srpatch" not in handoff and b"/dev/mtd" not in handoff
    src = rd("exploit/roku161/root_orch3.c").decode()
    assert "0xc0771c24u" in src and "0xdfb2e324u" in src and "192.168" not in src
    # helper parametrizado: defaults 16.1.4 preservados (compat 6/9 args) + args 10..15
    for needle in ("G_RQ_IDLE", "G_TASK_FS", "G_TASK_REAL_CRED", "G_TASK_CRED", "G_COMM_OFF", "G_ROOT_PORT",
                   "task_comm_off root_port", "argc >= 16", "argv[15]"):
        assert needle in src, needle
    # alvo 16.1.4 validado continua com os mesmos offsets/enderecos
    assert t["offsets"]["task_fs"] == "0x468" and t["offsets"]["init_task"] == "0xc076b4c0"
    assert t["root_chain"]["task_comm_offset"] == "0x3b8" and t["root_chain"]["init_uts_ns"] == "0xc076b2e0"
    # MD5 sincronizado em todas as copias do helper
    for rel in ("tools/roku161_root_orch3.arm", "studio/www/resources/roku161_root_orch3.arm"):
        assert md5(rd(rel)) == t["root_chain"]["helper_md5"], rel
    # analise estatica deriva init_uts_ns/task_comm_offset do kernel 16.1 quando disponivel
    kdir = os.environ.get("MIRAGEM_ROKU161_DIR", os.path.join(os.path.dirname(ROOT), ".roku161-express"))
    kraw = os.path.join(kdir, "kernel_16.1.raw")
    if os.path.isfile(kraw):
        sys.path.insert(0, os.path.join(ROOT, "tools"))
        import fallback_kernel as fk
        res = fk.analyze_raw_kernel(open(kraw, "rb").read(), origin="kernel_16.1.raw", log=lambda *a: None)
        portal = res["analysis"]["portal"]
        assert portal["init_uts_ns"] == int(t["root_chain"]["init_uts_ns"], 16), portal
        assert portal["task_comm_offset"] == int(t["root_chain"]["task_comm_offset"], 16), portal
        assert portal["todos"] == [], portal
    # Studio resources/kernels e app bin/kernels sincronizados com a raiz
    root_kj = rd("kernels.json")
    assert rd("studio/www/resources/kernels.json") == root_kj
    assert rd("apps/miragem-roku/bin/kernels.json") == root_kj
    res_zip = "studio/www/resources/miragem-roku.zip"
    zbytes = rd(res_zip)
    dist_zip = os.path.join(ROOT, "apps/miragem-roku/dist/miragem-roku.zip")
    if os.path.isfile(dist_zip):
        assert rd("apps/miragem-roku/dist/miragem-roku.zip") == zbytes
    with zipfile.ZipFile(os.path.join(ROOT, res_zip)) as z:
        names = set(z.namelist())
        assert "bin/kernels.json" in names
        assert "data/targets/3930br-16.1.4.1227.env" in names
        assert "data/targets/3930br-16.1.4.1227.json" in names
        assert json.loads(z.read("bin/kernels.json").decode()) == rdjson("kernels.json")
        env = z.read("data/targets/3930br-16.1.4.1227.env").decode()
        assert "\nid=" + TID + "\n" in "\n" + env
        assert "\nroot_method=dev-portal-dcl-ghostlock\n" in env
        assert "\nparsejson_uaf=patched\n" in env
        assert "\ninit_uts_ns=0xc076b2e0\n" in env and "\ntask_comm_offset=0x3b8\n" in env and "\nroot_port=23230\n" in env
        assert "data/targets/4200x-16.1.4.1227.env" in names
        assert "data/targets/4200x-16.1.4.1227.json" in names
        for asset in ("data/roku161_root_orch3.arm", "data/roku161_root_orch3_v3.arm", "data/root_persist_after_portal.sh", "data/handoff.sh", "data/root_persist_boot.sh", "data/root_persist_tv.sh"):
            assert asset in names, asset
        env3 = z.read("data/targets/4200x-16.1.4.1227.env").decode()
        assert "\nid=" + V3TID + "\n" in "\n" + env3
        assert "\nghostlock_version=3\n" in env3 and "\nplist_iov=7\n" in env3
        assert "\ntcp_wmem_orig=0xc04fdfd8\n" in env3 and "\ninit_uts_ns=0xc04ffcac\n" in env3
        assert "\ntask_comm_offset=0x1f0\n" in env3 and "\nhelper=roku161_root_orch3_v3.arm\n" in env3
        assert z.read("data/roku161_root_orch3_v3.arm") == rd("tools/roku161_root_orch3_v3.arm")
        tj3 = json.loads(z.read("data/targets/4200x-16.1.4.1227.json").decode())
        assert tj3["id"] == V3TID and tj3["ghostlock_version"] == 3 and tj3["verified"] == []
        boot_src = z.read("data/root_persist_boot.sh").decode()
        assert "portal161" in boot_src and "root_orch3" in boot_src and "gx_bind_soft" in boot_src
        tj = json.loads(z.read("data/targets/3930br-16.1.4.1227.json").decode())
        assert tj["id"] == TID and tj["hidden"] is True and tj["experimental"] is True
        assert tj["root_chain"]["helper_md5"] == t["root_chain"]["helper_md5"]
        assert t["root_chain"]["helper_md5"] == "fa50f5fdcf99160c1f18ea7dc2ad7b42"
        src_tj = json.loads(rd("apps/miragem-roku/data/targets/3930br-16.1.4.1227.json").decode())
        assert src_tj["root_chain"]["helper_md5"] == t["root_chain"]["helper_md5"]
        brs = z.read("components/MiragemScene.brs").decode()
        assert "findPatchedParseJsonTarget" in brs
        assert "isOs161Plus" in brs
        assert "Portal dev DCL" in brs
        assert "ParseJSON UAF corrigido no 16.1" in brs
        assert "Use o Miragem Studio" in brs
        assert "inst_show_portal" in brs
        assert "Portal dev DCL (experimental" in brs
        assert "caminho legado do portal dev" in brs
        # app nao embute senha do portal
        assert "rokudev:" not in brs and "ROKU_PORTAL_PASSWORD" not in brs
    # BRS no app fonte tambem tem o bloqueio/roteamento
    brs = rd("apps/miragem-roku/components/MiragemScene.brs").decode()
    assert "Portal dev DCL" in brs and "16.1 portal DCL" not in brs
    assert "isPatchedParseJsonTarget" in brs
    assert "if isPatchedParseJsonTarget(kt) then return false" in brs
    assert "p161 = findPatchedParseJsonTarget(info)" in brs
    assert "function isOs161Plus" in brs and "if isOs161Plus(info) then" in brs


def test_build_layout_and_docs():
    py = rd("tools/build_parsejson_app.py").decode()
    for s in ("root_method", "parsejson_uaf", "dev-portal-dcl-ghostlock", "patched"):
        assert s in py, s
    # docs/atribuicao/limites
    doc = rd("docs/DEV-PORTAL-DCL.md").decode()
    for s in ("RebeccaSkittles/Telinux", "reimplement", "CVE-2017-11176", "nao se aplica", "4.9.185",
              "AEH.14E01227A", "117", "uid 33", "GhostLock", "16.1", "refcount", "roString",
              "sem flash", "MTD", "nao validado", "experimental", "Telstra TV 2", "legado",
              "versões antigas", "não é conceitualmente exclusiva", "futuros alvos validados",
              "sonda", "auto", "pré-16.1", "pre-16.1", "persist", "SharedObjectNumPages", "root_orch3"):
        assert s in doc, s
    security = rd("SECURITY.md").decode()
    assert "16.1" in security and "RebeccaSkittles/Telinux" in security
    assert "portal" in security.lower()
    assert "Telstra TV 2" in security and "not conceptually 16.1-only" in security
    # root_persist suporta portal161 (root_orch3/NVRAM hook) E ParseJSON UAF (gx_bind_soft)
    for p in ("tools/root_persist.sh", "tools/root_persist_tv.sh"):
        body = rd(p).decode()
        assert "alvo portal 16.1 nao suporta persistencia" not in body, p
    rp = rd("tools/root_persist.sh").decode()
    assert 'mode="portal161"' in rp and "root_orch3.args" in rp and "rootpersist_after.sh" in rp
    rtv = rd("tools/root_persist_tv.sh").decode()
    assert "PORTAL_TARGET" in rtv and 'mode="portal161"' in rtv and "root_orch3.args" in rtv
    boot = rd("tools/root_persist_boot.sh").decode()
    assert "portal161" in boot and "root_orch3" in boot and "gx_bind_soft" in boot
    after = rd("tools/root_persist_after_portal.sh").decode()
    assert "srpatch" in after and "--no-prim" in after and "kread2" not in after and "handoff.sh" in after
    env_path = os.path.join(ROOT, "apps/miragem-roku/data/targets/3930br-16.1.4.1227.env")
    # validate_target_env do root_persist.sh agora aceita o env 16.1 (persistencia via NVRAM hook)
    script = (
        "cd %s\n"
        "source tools/root_persist.sh help >/dev/null 2>&1 || true\n"
        "validate_target_env %s 4.9.185-grsec AEH.14E01227A_@20261223_21:29 >/dev/null 2>&1\n"
        "rc=$?\n"
        "exit $rc\n"
    ) % (json.dumps(ROOT), json.dumps(env_path))
    r = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
    assert r.returncode == 0, "root_persist.sh rejeitou target.env portal 16.1 (deveria aceitar via NVRAM hook)"
    # e continua aceitando env ParseJSON/H536X 15.3.4 (nao quebrar metodo antigo)
    env_ok = os.path.join(ROOT, "apps/miragem-roku/data/targets/h536x-15.3.4.2402.env")
    script_ok = script.replace(json.dumps(env_path), json.dumps(env_ok)).replace("4.9.185-grsec AEH.14E01227A_@20261223_21:29", "4.9.118 DDG.34E02402A_@20260822_18:59")
    r2 = subprocess.run(["bash", "-c", script_ok], capture_output=True, text=True)
    assert r2.returncode == 0, (r2.stdout, r2.stderr)
    # root_persist.sh build_bundle portal161 gera MODE/root_orch3.args/boot.sh e preserva H536X
    with tempfile.TemporaryDirectory() as td:
        wrapper = os.path.join(ROOT, "tools", ".tmp_test_roku161_bundle_%d.sh" % os.getpid())
        out = os.path.join(td, "portal")
        open(wrapper, "w").write(
            "#!/usr/bin/env bash\nset -u\ncd %s\nsource tools/root_persist.sh help >/dev/null 2>&1 || true\n"
            "ZIP=\"$MIRAGEM_APP_ZIP\"; build_bundle \"$ROOT_OUT\"\n" % json.dumps(ROOT))
        envp = dict(os.environ, MIRAGEM_APP_ZIP=os.path.join(ROOT, "apps/miragem-roku/dist/miragem-roku.zip"),
                    MIRAGEM_TARGET_ENV_OVERRIDE=env_path, MIRAGEM_TV_KERNEL="4.9.185-grsec",
                    MIRAGEM_TV_BUILDINFO="AEH.14E01227A_@20261223_21:29", ROOT_OUT=out)
        try:
            rb = subprocess.run(["bash", wrapper], env=envp, capture_output=True, text=True)
        finally:
            try: os.remove(wrapper)
            except OSError: pass
        assert rb.returncode == 0, (rb.stdout, rb.stderr)
        assert open(os.path.join(out, "MODE")).read().strip() == "portal161"
        assert os.path.isfile(os.path.join(out, "appx", "root_orch3"))
        args = open(os.path.join(out, "appx", "root_orch3.args")).read().strip().split()
        assert len(args) == 15 and args[0] == "0xc0771c24" and args[3] == "0xc076b2e0" and args[13] == "0x3b8" and args[14] == "23230", args
        assert "portal161" in open(os.path.join(out, "boot.sh")).read()
        assert os.path.isfile(os.path.join(out, "appx", "rootpersist_after.sh"))
    # v3 target.env aceito por validate_target_env e build_bundle gera helper/args v3
    env_path3 = os.path.join(ROOT, "apps/miragem-roku/data/targets/4200x-16.1.4.1227.env")
    script3 = (
        "cd %s\n"
        "source tools/root_persist.sh help >/dev/null 2>&1 || true\n"
        "validate_target_env %s 3.0.82-grsec 04H.14E01227A_@20261230_21:17 >/dev/null 2>&1\n"
        "rc=$?\n"
        "exit $rc\n"
    ) % (json.dumps(ROOT), json.dumps(env_path3))
    r3 = subprocess.run(["bash", "-c", script3], capture_output=True, text=True)
    assert r3.returncode == 0, "root_persist.sh rejeitou target.env v3 4200X 16.1"
    with tempfile.TemporaryDirectory() as td:
        wrapper = os.path.join(ROOT, "tools", ".tmp_test_roku161_bundle_v3_%d.sh" % os.getpid())
        out = os.path.join(td, "portal3")
        open(wrapper, "w").write(
            "#!/usr/bin/env bash\nset -u\ncd %s\nsource tools/root_persist.sh help >/dev/null 2>&1 || true\n"
            "ZIP=\"$MIRAGEM_APP_ZIP\"; build_bundle \"$ROOT_OUT\"\n" % json.dumps(ROOT))
        envp = dict(os.environ, MIRAGEM_APP_ZIP=os.path.join(ROOT, "apps/miragem-roku/dist/miragem-roku.zip"),
                    MIRAGEM_TARGET_ENV_OVERRIDE=env_path3, MIRAGEM_TV_KERNEL="3.0.82-grsec",
                    MIRAGEM_TV_BUILDINFO="04H.14E01227A_@20261230_21:17", ROOT_OUT=out)
        try:
            rb = subprocess.run(["bash", wrapper], env=envp, capture_output=True, text=True)
        finally:
            try: os.remove(wrapper)
            except OSError: pass
        assert rb.returncode == 0, (rb.stdout, rb.stderr)
        assert open(os.path.join(out, "MODE")).read().strip() == "portal161"
        assert md5(rd(os.path.join(out, "appx", "root_orch3"))) == md5(rd("tools/roku161_root_orch3_v3.arm"))
        args3 = open(os.path.join(out, "appx", "root_orch3.args")).read().strip().split()
        assert len(args3) == 19, args3
        assert args3[0] == "7" and args3[1] == "8" and args3[2] == "32"
        assert args3[3] == "0xc0512f58" and args3[4] == "0xc05130f8" and args3[7] == "0x0"
        assert args3[15] == "0x1f0" and args3[16] == "23230"
        assert args3[17] == "3.0.82-grsec" and args3[18] == "04H.14E01227A"
    # target_config.h aceita o env 16.1 e o env v3 (estrutura valida; app nao executa GhostLock)
    cc = None
    for c in ("gcc", "cc"):
        for d in os.environ.get("PATH", "").split(":"):
            p = os.path.join(d, c)
            if os.path.isfile(p) and os.access(p, os.X_OK):
                cc = p
                break
        if cc:
            break
    if cc:
        with tempfile.TemporaryDirectory() as td:
            src = r'''
#include <stdio.h>
#include "target_config.h"
int main(int argc, char **argv){ tcfg_t c; tcfg_defaults(&c); if(argc<2) return 2; int ok=tcfg_load_file(&c, argv[1]);
 printf("valid=%d ver=%d stamp_classic=%d shift=%d\n", c.valid, c.ghostlock_version, c.stamp_classic, c.stamp_shift);
 return (ok && c.valid) ? 0 : 1; }
'''
            open(os.path.join(td, "h.c"), "w").write(src)
            exe = os.path.join(td, "h")
            subprocess.run([cc, "-O2", "-I", os.path.join(ROOT, "exploit", "parsejson"),
                            os.path.join(td, "h.c"), "-o", exe], check=True)
            r = subprocess.run([exe, env_path], capture_output=True, text=True)
            assert r.returncode == 0, r.stdout
            assert "ver=2 stamp_classic=1 shift=0" in r.stdout
            r3 = subprocess.run([exe, env_path3], capture_output=True, text=True)
            assert r3.returncode == 0, r3.stdout
            assert "ver=3" in r3.stdout


def test_firmware_04h_optional():
    p = os.environ.get("MIRAGEM_FW_4200_161", "/var/tmp/fw161/04H.14E01227A")
    if not os.path.isfile(p):
        print("skip: firmware 04H.14E01227A local ausente")
        return
    raw = open(p, "rb").read()
    assert len(raw) == 49201664
    assert hashlib.sha1(raw).hexdigest() == "7a1e2aba036808c1423764f4261a8a334e040395"
    assert hashlib.sha256(raw).hexdigest() == "b8fd1bc8f9f95f7606c9637f4ab145cf457494943cd82646597fbf676879114e"
    sys.path.insert(0, os.path.join(ROOT, "tools"))
    import fallback_kernel as fk
    rep = fk.analyze_blob_recursive(raw, origin="04H.14E01227A", log=lambda *a: None)
    assert rep["format"] == "Roku AImage (imgARMcCprod)"
    assert len(rep["kernels"]) == 1
    k = rep["kernels"][0]
    assert k["kernel_info"]["version"] == "3.0.82-grsec"
    assert k["raw_kernel_sha256"] == "7658c7bca798b51cfe62e3398ff9fa767adba311ce190fc92fe65e213ae3fba4"
    assert k["analysis"]["portal"]["todos"] == []
    t = next(x for x in rdjson("kernels.json")["targets"] if x["id"] == V3TID)
    offs = k["analysis"]["offsets"]
    for key, val in t["offsets"].items():
        assert "0x%x" % offs[key] == val, (key, hex(offs[key]), val)
    assert offs["plist_iov"] == 7 and offs["plist_addr_off"] == 8 and offs["plist_namelen"] == 32
    assert "0x%x" % k["analysis"]["superroot"]["grsec_block"] == t["superroot"]["grsec_block"]
    assert "0x%x" % k["analysis"]["superroot"]["grsec_lock"] == t["superroot"]["grsec_lock"]
    assert "0x%x" % k["analysis"]["portal"]["init_uts_ns"] == t["root_chain"]["init_uts_ns"]
    assert "0x%x" % k["analysis"]["portal"]["task_comm_offset"] == t["root_chain"]["task_comm_offset"]


def main():
    test_target_contract()
    test_v3_target_contract()
    test_helper_and_resources()
    test_build_layout_and_docs()
    test_firmware_04h_optional()
    print("OK: alvo 16.1.4.1227, portal DCL/handoff/auto-superroot, persistencia NVRAM portal161+ParseJSON e build/app sync")


if __name__ == "__main__":
    main()
