#!/usr/bin/env python3
"""test_apps1534.py - testes estaticos/fixtures para pluglist/apps.sh 15.3.4.

Cobre sem TV:
  - parser de all.attr (JSON concatenado, NUL/newline, length-prefix binario,
    array/pretty, lixo binario, escapes, duplicados);
  - descoberta dinamica do pluglist em processo fixture (vetor valido, attr
    direto sem vetor, vetor antigo invalido com count gigante -> aborta);
  - integracao apps.sh list-slots com layout antigo (*.attr) e novo (all.attr);
  - sintaxe dos scripts, sincronia das copias em apps/miragem-roku/bin e
    presenca do binario ARM tools/pluglist.arm.

Os temporarios ficam sob o repo (nao usa /tmp) e sao removidos no fim.
"""
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOLS = ROOT / "tools"
SOURCE = TOOLS / "pluglist.c"
ARM_BIN = TOOLS / "pluglist.arm"
APPS = TOOLS / "apps.sh"
FIXTURE_C = r'''
#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include <stdlib.h>

static void w32(void *p, uint32_t v){ memcpy(p,&v,4); }
static void putstr(unsigned char *base, uint32_t obj, const char *s){
    size_t n=strlen(s);
    w32(base+obj, (uint32_t)(uintptr_t)(base+obj+8));
    w32(base+obj+4, (uint32_t)n);
    memcpy(base+obj+8, s, n);
}
static void mknod(unsigned char *base, uint32_t addr, const char *key){
    w32(base+addr+8,0); w32(base+addr+0xc,0);
    putstr(base, addr+0x10, key);
    putstr(base, addr+0x28, "v");
}
int main(int argc,char**argv){
    int mode = argc>1 ? atoi(argv[1]) : 0;
    unsigned char *base = mmap((void*)0x20000000UL, 0x20000, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED, -1, 0);
    if(base==MAP_FAILED){ perror("mmap base"); return 1; }
    memset(base,0,0x20000);
    /* area do endereco fixo antigo (15.0.4) com lixo que gerava count gigante */
    unsigned char *fix = mmap((void*)0x41d00000UL, 0x40000, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED, -1, 0);
    if(fix==MAP_FAILED){ perror("mmap fix"); return 1; }
    memset(fix,0,0x40000);
    w32(fix+0x1b1c8,0x1000); w32(fix+0x1b1cc,0xffffff00u); w32(fix+0x1b1d0,0xffffffffu);
    if(mode==0 || mode==1){
        const char *ids[2]={"696778","dev"};
        uint32_t attr[2]={0x4000,0x5000};
        for(int i=0;i<2;i++){
            unsigned char *a=base+attr[i];
            uint32_t root=0x6000+i*0x300;
            w32(a+0x10,0x20000000u+root);
            mknod(base, root, "title");
            mknod(base, root+0x100, "description");
            w32(base+root+8, 0x20000000u+root+0x100);
            mknod(base, root+0x200, "classification");
            w32(base+root+0xc, 0x20000000u+root+0x200);
            putstr(base, attr[i]+0x164, ids[i]);
            uint32_t pl=0x7000+i*0x200;
            w32(base+pl+0xfc, 0x20000000u+attr[i]);
            for(int k=0;k<8;k++) w32(base+pl+8+k*4, 0x11110000u+i*0x100+k);
            w32(base+0x8000+i*8, 0x20000000u+pl);
            w32(base+0x8000+i*8+4, 0xdead0000u+i);
        }
        if(mode==0){
            w32(base+0x9004, 0x20008000u);
            w32(base+0x9008, 0x20008010u);
            w32(base+0x900c, 0x20008010u);
        }
    }
    printf("PID=%d\n", getpid()); fflush(stdout);
    pause();
    return 0;
}
'''

fails = 0
checks = 0

def check(name, cond, extra=""):
    global fails, checks
    checks += 1
    if cond:
        print("  ok   " + name)
    else:
        fails += 1
        print("  FAIL " + name + ((" :: " + str(extra)) if extra else ""))

def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=kw.pop("timeout", 20), **kw)

def attr_obj(pid, title, **extra):
    d = {
        "_id": pid,
        "_install_path": "/tmp/plugin/" + pid.upper() + "/pkg:",
        "_pkg_path": "/nvram/plugins/" + pid + ".zip",
        "_location": "4",
        "_channel_size": "1234",
        "_sync_scope": "1",
        "m.title": title,
        "m.hidden": "1" if pid == "696778" else "0",
        "m._c.has_ui": "0" if pid == "696778" else "1",
        "m._c.has_theme": "1" if pid == "696778" else "0",
        "m._c.has_screensaver": "0",
        "m.classification": "Video",
        "m.channelVersionType": "SDK",
        "m.major_version": "1",
        "m.minor_version": "2",
        "m.build_version": "3",
        "m.ndk_app_path": "" if pid == "696778" else "/bin/foo",
        "m.rom_only": "0",
        "m.bs_libs_provided": "",
        "m.sg_component_libs_provided": "",
        "m.ui_resolutions": "fhd,hd",
        "m.description": "SECRET_SHOULD_NOT_APPEAR_IN_DIAG",
    }
    d.update(extra)
    return d

def make_all_attr_variants(td, objs):
    js = [json.dumps(o, separators=(",", ":")).encode() for o in objs]
    out = {}
    out["concat"] = js[0] + js[1]
    out["newline"] = js[0] + b"\n" + js[1] + b"\n"
    out["nul"] = js[0] + b"\x00" + js[1] + b"\x00"
    out["lenpref_le"] = b"".join(struct.pack("<I", len(x)) + x for x in js)
    out["lenpref_be"] = b"".join(struct.pack(">I", len(x)) + x for x in js)
    out["array"] = b"[" + js[0] + b"," + js[1] + b"]"
    out["pretty"] = json.dumps(objs, indent=2).encode()
    out["garbage"] = b"\x00\xff\x01{\x7b\x22" + js[0] + b"zz\x00\xfe" + js[1] + b"\x7d\x00"
    paths = {}
    for k, data in out.items():
        p = td / (k + ".attr")
        p.write_bytes(data)
        paths[k] = p
    return paths

def test_parser(binpath, td):
    print("== all.attr parser ==")
    a = attr_obj("696778", 'Alpha "Q"', **{"m.description": "line\\nnext {brace}"})
    b = attr_obj("dev", "Beta")
    variants = make_all_attr_variants(td, [a, b])
    for name, path in variants.items():
        r = run([str(binpath), "--attrs-list", str(path)])
        check("list/" + name, r.returncode == 0 and r.stdout.split() == ["696778", "dev"], r.stdout + r.stderr)
        outd = td / ("split_" + name)
        r = run([str(binpath), "--attrs-split", str(path), str(outd)])
        files = sorted(p.name for p in outd.glob("*.attr"))
        check("split/" + name, r.returncode == 0 and files == ["696778.attr", "dev.attr"], (r.returncode, files, r.stderr))
        if files:
            lines = (outd / "696778.attr").read_text().splitlines()
            check("split-normalized/" + name, len(lines) == 1 and json.loads(lines[0])["_id"] == "696778")
    p = variants["concat"]
    r = run([str(binpath), "--attrs-field", str(p), "696778", "m.title"])
    check("field decode quote", r.returncode == 0 and r.stdout.strip() == 'Alpha "Q"', repr(r.stdout))
    r = run([str(binpath), "--attrs-get", str(p), "dev"])
    got = json.loads(r.stdout)
    check("get record", r.returncode == 0 and got["_id"] == "dev" and got["_pkg_path"].endswith("dev.zip"), got)
    r = run([str(binpath), "--attrs-diag", str(p)])
    check("diag ids/offsets", r.returncode == 0 and "records=2" in r.stdout and "id=696778" in r.stdout and "id=dev" in r.stdout, r.stdout)
    check("diag no values leak", "SECRET_SHOULD_NOT_APPEAR_IN_DIAG" not in r.stdout, r.stdout)

    # duplicado: ultimo vence no split
    d1 = json.dumps(attr_obj("dup", "First"), separators=(",", ":")).encode()
    d2 = json.dumps(attr_obj("dup", "Second"), separators=(",", ":")).encode()
    dupf = td / "dup.attr"; dupf.write_bytes(d1 + b"\x00" + d2)
    dupd = td / "dup_split"
    r = run([str(binpath), "--attrs-split", str(dupf), str(dupd)])
    obj = json.loads((dupd / "dup.attr").read_text())
    check("duplicado ultimo vence", r.returncode == 0 and obj["m.title"] == "Second", obj.get("m.title"))

    # sem _id -> erro claro, sem hang
    bad = td / "bad.attr"; bad.write_bytes(b'{"m.title":"no id"}\x00{not json')
    t = time.time(); r = run([str(binpath), "--attrs-split", str(bad), str(td / "bad_split")], timeout=5)
    check("sem _id falha rapido", r.returncode != 0 and time.time() - t < 2, (r.returncode, r.stderr))

def test_process_discovery(binpath, fixture, td):
    print("== pluglist descoberta dinamica (fixture) ==")
    for mode, label, want in [(0, "vetor+attrs", True), (1, "attrs diretos (sem vetor)", True), (2, "so lixo no endereco antigo", False)]:
        p = subprocess.Popen([str(fixture), str(mode)], stdout=subprocess.PIPE, text=True)
        try:
            line = p.stdout.readline().strip()
            pid = int(line.split("=", 1)[1])
            t = time.time(); r = run([str(binpath), str(pid)], timeout=8); dt = time.time() - t
            if want:
                check("descoberta/" + label, r.returncode == 0 and "id='696778'" in r.stdout and "id='dev'" in r.stdout and dt < 3, (r.returncode, r.stdout, r.stderr, dt))
                r2 = run([str(binpath), str(pid), "0x41d1b1c8"], timeout=8)
                check("explicito invalido+cai dinamico/" + label, r2.returncode == 0 and "id='dev'" in r2.stdout, r2.stdout + r2.stderr)
                r3 = run([str(binpath), "--diag", str(pid)], timeout=8)
                check("diag/" + label, r3.returncode == 0 and "regions=" in r3.stderr and "SECRET" not in (r3.stdout + r3.stderr), r3.stderr)
            else:
                check("aborta sem loop/" + label, r.returncode != 0 and dt < 3, (r.returncode, r.stdout, r.stderr, dt))
                r2 = run([str(binpath), str(pid), "0x41d1b1c8"], timeout=8)
                check("explicito invalido aborta/" + label, r2.returncode != 0 and r2.stdout == "", r2.stdout + r2.stderr)
        finally:
            p.kill(); p.wait()

def test_apps_integration(binpath, td):
    print("== apps.sh + all.attr / layout antigo ==")
    a = attr_obj("696778", "Theme Hidden")
    b = attr_obj("dev", "Canais (Launcher)")
    legacy = td / "ipc_legacy"; legacy.mkdir()
    (legacy / "696778.attr").write_text(json.dumps(a, separators=(",", ":")))
    (legacy / "dev.attr").write_text(json.dumps(b, separators=(",", ":")))
    new = td / "ipc_new"; new.mkdir()
    ja = json.dumps(a, separators=(",", ":")).encode()
    jb = json.dumps(b, separators=(",", ":")).encode()
    (new / "all.attr").write_bytes(struct.pack("<I", len(ja)) + ja + struct.pack("<I", len(jb)) + jb)

    results = {}
    for label, ipcdir in [("legacy", legacy), ("new", new)]:
        base = td / ("run_" + label)
        (base / "apps" / "packages").mkdir(parents=True)
        (base / "apps" / "backups").mkdir(parents=True)
        (base / "sess").mkdir()
        (base / "log").mkdir()
        env = dict(os.environ,
                   MIRAGEM_APPS_TV="1",
                   MIRAGEM_APPS_ROOT=str(base / "apps"),
                   MIRAGEM_APPS_SESS=str(base / "sess"),
                   MIRAGEM_IPC_PLUGINS_DIR=str(ipcdir),
                   MIRAGEM_PLUGLIST=str(binpath),
                   MIRAGEM_APPS_LOG=str(base / "log" / "apps.log"))
        r = run(["sh", str(APPS), "list-slots"], env=env)
        try:
            js = json.loads(r.stdout) if r.stdout.strip().startswith("{") else None
        except Exception:
            js = None
        check("list-slots/" + label + " rc0/json", r.returncode == 0 and js and js.get("ok") is True, (r.returncode, r.stdout[:300], r.stderr))
        if js:
            results[label] = js
            ids = [s["id"] for s in js["slots"]]
            check("list-slots/" + label + " ids", "696778" in ids and "dev" in ids, ids)
            m = {s["id"]: s for s in js["slots"]}
            check("list-slots/" + label + " campos", m["696778"]["kind"] == "theme" and m["696778"]["safe"] is True and m["dev"]["ndk"] is True and m["dev"]["name"] == "Canais (Launcher)", m)
        if label == "new":
            cache = base / "sess" / "attrs"
            check("cache all.attr criado", (cache / "696778.attr").exists() and (cache / "dev.attr").exists() and (cache / ".source").exists(), list(cache.glob("*")) if cache.exists() else [])
            log = (base / "log" / "apps.log").read_text() if (base / "log" / "apps.log").exists() else ""
            check("log sincronizou all.attr", "all.attr sincronizado" in log, log[:300])
    if "legacy" in results and "new" in results:
        # comparar campos relevantes (ignora used_by/order)
        def proj(js):
            return {s["id"]: (s.get("name"), s.get("kind"), s.get("safe"), s.get("ndk"), s.get("protected")) for s in js["slots"]}
        check("layout antigo == all.attr", proj(results["legacy"]) == proj(results["new"]), (proj(results["legacy"]), proj(results["new"])))

def extract_funcs(apps_text, names):
    lines = apps_text.splitlines()
    out = []
    for name in names:
        start = None
        for i, line in enumerate(lines):
            if line.strip().startswith(name + "() {"):
                start = i
                break
        if start is None:
            raise SystemExit("funcao ausente em apps.sh: " + name)
        end = None
        for j in range(start + 1, len(lines)):
            if lines[j] == "    }":
                end = j
                break
        if end is None:
            raise SystemExit("fim de funcao ausente: " + name)
        out.extend(lines[start:end + 1])
        out.append("")
    return "\n".join(out)

def test_patch_cache(binpath, td):
    print("== apps.sh: attr_file_of/write_patched_attr_json no cache all.attr ==")
    apps_text = APPS.read_text()
    names = ["attr_has_legacy_files", "attr_mode", "attr_sync_all", "attr_files_list",
             "attr_file_of", "attr_file_field", "plugin_field", "json_esc",
             "clip_attr_sso", "json_set_str", "write_patched_attr_json"]
    try:
        body = extract_funcs(apps_text, names)
    except SystemExit as e:
        check("extrai funcoes apps.sh", False, e)
        return
    ipc = td / "patch_ipc"; ipc.mkdir()
    obj = attr_obj("696778", "Old Theme")
    (ipc / "all.attr").write_bytes(json.dumps(obj, separators=(",", ":")).encode())
    base = td / "patch_run"; (base / "sess").mkdir(parents=True)
    orig_dump = "0 key='title' val='Old Theme' vstr=0 vptr=0 vlen=9\n" \
                "0 key='description' val='Old' vstr=0 vptr=0 vlen=3\n"
    (base / "orig.dump").write_text(orig_dump)
    script = base / "t.sh"
    script.write_text("#!/bin/sh\nset -u\n"
                      "SESS=%s\nIPC_PLUGINS_DIR=%s\nALL_ATTR_FILE=%s\n"
                      "ATTR_CACHE_DIR=$SESS/attrs\nPLUGLIST=%s\n"
                      "log() { :; }\ncopy_tool() { return 1; }\n" % (base / "sess", ipc, ipc / "all.attr", binpath) +
                      body +
                      "\naf=\"$(attr_file_of 696778)\"\n"
                      "[ -n \"$af\" ] || { echo NOFILE; exit 1; }\n"
                      "cp -f \"$af\" \"%s/original.attr.json\"\n"
                      "write_patched_attr_json \"%s/new.json\" \"%s/original.attr.json\" \"%s/orig.dump\" \"NewTitle\" \"NewDesc\" 1 0 1 \"fhd,hd\" 696778 696778 /nvram/plugins/696778.zip \"\" || { echo PATCHFAIL; exit 1; }\n"
                      "cat \"%s/new.json\" > \"$af\"\n"
                      "printf 'ID=%%s\\n' \"$(attr_file_field \"$af\" _id)\"\n"
                      "printf 'TITLE=%%s\\n' \"$(plugin_field 696778 m.title)\"\n"
                      "printf 'PKG=%%s\\n' \"$(attr_file_field \"$af\" _pkg_path)\"\n"
                      "printf 'AF=%%s\\n' \"$af\"\n" % (base, base, base, base, base))
    r = run(["sh", str(script)])
    vals = dict(line.split("=", 1) for line in r.stdout.splitlines() if "=" in line)
    check("write_patched_attr_json em cache", r.returncode == 0 and vals.get("ID") == "696778" and vals.get("TITLE") == "NewTitle", (r.returncode, r.stdout, r.stderr))
    check("cache attr permanece no diretorio de sessao", vals.get("AF", "").startswith(str(base / "sess" / "attrs")), vals)
    check("attr_file_of continua encontrando apos patch", Path(vals.get("AF", "/nonexistent")).exists())

def test_static():
    print("== estatico/sintaxe ==")
    apps = APPS.read_text()
    check("apps.sh usa all.attr/pluglist attrs-split", "--attrs-split" in apps and "all.attr" in apps and "attr_sync_all" in apps)
    check("apps.sh sem loop antigo direto no install", "for _f in /tmp/ipc/plugins/*.attr" not in apps)
    check("apps.sh mantem attr_json/restore", "write_patched_attr_json" in apps and "original.attr.json" in apps)
    for f in ["tools/apps.sh", "tools/zipapp_apply.sh", "tools/dlna_apply.sh",
              "apps/miragem-roku/bin/apps.sh", "apps/miragem-roku/bin/zipapp_apply.sh",
              "apps/miragem-roku/bin/dlna_apply.sh"]:
        r = run(["sh", "-n", str(ROOT / f)])
        check("sh -n " + f, r.returncode == 0, r.stderr)
    for f in ["tools/install_manager.sh", "tools/start_servers.sh", "tools/miragem_bootstrap.sh",
              "tools/zipapp.sh", "apps/miragem-ndk/apply.sh", "apps/doom-ndk/apply.sh",
              "apps/miragem-roku/bin/miragem_bootstrap.sh"]:
        r = run(["bash", "-n", str(ROOT / f)])
        check("bash -n " + f, r.returncode == 0, r.stderr)
    for a, b in [("tools/apps.sh", "apps/miragem-roku/bin/apps.sh"),
                 ("tools/miragem_bootstrap.sh", "apps/miragem-roku/bin/miragem_bootstrap.sh"),
                 ("tools/zipapp_apply.sh", "apps/miragem-roku/bin/zipapp_apply.sh"),
                 ("tools/dlna_apply.sh", "apps/miragem-roku/bin/dlna_apply.sh")]:
        check("copia sincronizada " + b, (ROOT / a).read_bytes() == (ROOT / b).read_bytes())
    check("binario ARM presente", ARM_BIN.exists() and ARM_BIN.stat().st_size > 1000 and ARM_BIN.read_bytes()[:4] == b"\x7fELF")
    src = SOURCE.read_text()
    check("pluglist tem validacao/timeout", "MAX_RESULTS" in src and "alarm(" in src and "timed_out" in src)
    check("pluglist nao usa so endereco fixo", "scan_vectors" in src and "0x41d1b1c8" in src)

def main():
    td = Path(tempfile.mkdtemp(prefix="miragem-apps1534-", dir=str(ROOT)))
    try:
        env = dict(os.environ)
        env["TMPDIR"] = str(td)
        hostbin = td / "pluglist-host"
        r = run(["cc", "-O2", "-o", str(hostbin), str(SOURCE)], env=env)
        check("compila host pluglist", r.returncode == 0, r.stderr)
        if r.returncode != 0:
            return 1
        fixture = td / "fixture"
        fixsrc = td / "fixture.c"; fixsrc.write_text(FIXTURE_C)
        r = run(["cc", "-O2", "-o", str(fixture), str(fixsrc)], env=env)
        check("compila fixture", r.returncode == 0, r.stderr)
        test_parser(hostbin, td)
        if fixture.exists():
            test_process_discovery(hostbin, fixture, td)
        test_apps_integration(hostbin, td)
        test_patch_cache(hostbin, td)
        test_static()
        qemu = shutil.which("qemu-arm")
        if qemu and ARM_BIN.exists():
            p = td / "arm.attr"
            objs = [attr_obj("696778", "ArmTheme"), attr_obj("dev", "ArmDev")]
            p.write_bytes(b"".join(struct.pack("<I", len(json.dumps(o, separators=(",", ":")).encode())) +
                                   json.dumps(o, separators=(",", ":")).encode() for o in objs))
            r = run([qemu, str(ARM_BIN), "--attrs-list", str(p)], timeout=15)
            check("ARM binario parser via qemu-arm", r.returncode == 0 and r.stdout.split() == ["696778", "dev"], (r.returncode, r.stdout, r.stderr))
            r = run([qemu, str(ARM_BIN), "--attrs-field", str(p), "696778", "m.title"], timeout=15)
            check("ARM binario --attrs-field via qemu-arm", r.returncode == 0 and r.stdout.strip() == "ArmTheme", (r.stdout, r.stderr))
    finally:
        shutil.rmtree(td, ignore_errors=True)
    print("\n%d checks, %d falhas" % (checks, fails))
    return 1 if fails else 0

if __name__ == "__main__":
    sys.exit(main())
