#!/usr/bin/env python3
"""test_apps1534.py - testes estaticos/fixtures para pluglist/apps.sh 15.3.4.

Cobre sem TV:
  - parser FlexBuffers de all.attr (--attrs-list/get/field/split/diag) e erro
    claro em arquivo invalido;
  - descoberta dinamica do pluglist em processo fixture no layout 15.3.4
    (PluginAttributes com ID SSO em +0x18 e attr+0x38 -> P -> D);
  - integracao apps.sh list-slots com layout antigo (*.attr) e novo (all.attr);
  - sintaxe dos scripts, sincronia das copias em apps/miragem-roku/bin e
    presenca dos binarios ARM tools/pluglist.arm e tools/patchtool.arm.

Os temporarios ficam sob o repo (nao usa /tmp) e sao removidos no fim.
"""
import base64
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
PATCH_SOURCE = TOOLS / "patchtool.c"
ARM_BIN = TOOLS / "pluglist.arm"
ARM_PATCH = TOOLS / "patchtool.arm"
APPS = TOOLS / "apps.sh"

# all.attr FlexBuffers sintetico (dois plugins: 696778 e dev, sem segredos).
FIXTURE_B64 = "Njk2Nzc4ABIvdG1wL3BsdWdpbi82OTY3NzgABDEyMzQAKDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAAA2RldgASL3RtcC9wbHVnaW4vNjk2Nzc4AAEwAAE0ABkvbnZyYW0vcGx1Z2lucy82OTY3NzguemlwAAExAHRpdGxlAAxUaGVtZSBIaWRkZW4AaGlkZGVuAAExAF9jLmhhc191aQABMABfYy5oYXNfdGhlbWUAATEAX2MuaGFzX3NjcmVlbnNhdmVyAAEwAGNsYXNzaWZpY2F0aW9uAAVWaWRlbwBjaGFubmVsVmVyc2lvblR5cGUAA1NESwBtYWpvcl92ZXJzaW9uAAExAG1pbm9yX3ZlcnNpb24AATIAYnVpbGRfdmVyc2lvbgABMwBuZGtfYXBwX3BhdGgAAAByb21fb25seQABMABic19saWJzX3Byb3ZpZGVkAAAAc2dfY29tcG9uZW50X2xpYnNfcHJvdmlkZWQAAAB1aV9yZXNvbHV0aW9ucwAGZmhkLGhkAGRlc2NyaXB0aW9uACBTRUNSRVRfU0hPVUxEX05PVF9BUFBFQVJfSU5fRElBRwAQAAkBGwEqAX0AqwDnAP8APgBAAdcAyACoAJsAfgBgAWUAIAACABAAGwEzAUUBkQDCAPkAFQFXAF4B7gDfAMAAtwCIAH8BewAUFBQUFBQUFBQUFBQUFBQUCQAIAgQC3AHZAccBxgHFAawBQgAUFBQUFBQUFCUAAgA6AiAAFClkZXYADy90bXAvcGx1Z2luL0RFVgAEMTIzNAAoMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMAADZGV2AA8vdG1wL3BsdWdpbi9ERVYAATAAATQAFi9udnJhbS9wbHVnaW5zL2Rldi56aXAAATEAdGl0bGUAEUNhbmFpcyAoTGF1bmNoZXIpAGhpZGRlbgABMABfYy5oYXNfdWkAATEAX2MuaGFzX3RoZW1lAAEwAF9jLmhhc19zY3JlZW5zYXZlcgABMAAFVmlkZW8AY2hhbm5lbFZlcnNpb25UeXBlAANTREsAbWFqb3JfdmVyc2lvbgABMQBtaW5vcl92ZXJzaW9uAAEyAGJ1aWxkX3ZlcnNpb24AATMACC9iaW4vZm9vAHJvbV9vbmx5AAEwAGJzX2xpYnNfcHJvdmlkZWQAAAAAAAZmaGQsaGQAZGVzY3JpcHRpb24AIFNFQ1JFVF9TSE9VTERfTk9UX0FQUEVBUl9JTl9ESUFHAAAQAMwA3gDtAFQAfQC5AAMDPwADAakAmgCsAnIAggIoAWkCIAACABAA3gD2AAgBaACUAMsA5wBYACEBwACxAJ8AjgB6AEcBfAAUFBQUFBQUFBQUFBQUFBQUCQDKAcYBngGbAYwBiwGKAXQBQgAUFBQUFBQUFCUAAgD5ASAAFCkCAE4ECAIEAAIAAgAWAhQAKSkGJQE="

FIXTURE_C = r"""
#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include <stdlib.h>

static void w32(void *p, uint32_t v){ memcpy(p,&v,4); }
static void put_sso(unsigned char *obj, const char *s){
    size_t n=strlen(s);
    w32(obj,(uint32_t)(uintptr_t)(obj+8));
    w32(obj+4,(uint32_t)n);
    memcpy(obj+8,s,n);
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
        for(int i=0;i<2;i++){
            unsigned char *attr = base + 0x4000 + i*0x1000;
            unsigned char *P = base + 0x8000 + i*0x400;
            unsigned char *D = base + 0x9000 + i*0x800;
            memset(attr,0,0x40); memset(P,0,0x20); memset(D,0,0xa0);
            put_sso(attr, "ABAAAA");
            put_sso(attr+0x18, ids[i]);
            w32(attr+0x38, (uint32_t)(uintptr_t)P);
            w32(P, (uint32_t)(uintptr_t)D);
            D[0x0c]=0;
            put_sso(D+0x2c, "1234");
            put_sso(D+0x80, "/tmp/plg");
            D[0x9c]=0; D[0x9d]=0;
        }
    }
    printf("PID=%d\n", getpid()); fflush(stdout);
    pause();
    return 0;
}
"""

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

def fixture_bytes():
    return base64.b64decode(FIXTURE_B64)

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

def test_parser(binpath, td):
    print("== all.attr parser FlexBuffers ==")
    p = td / "fixture.attr"
    p.write_bytes(fixture_bytes())
    r = run([str(binpath), "--attrs-list", str(p)])
    check("list", r.returncode == 0 and r.stdout.split() == ["696778", "dev"], r.stdout + r.stderr)
    r = run([str(binpath), "--attrs-get", str(p), "696778"])
    got = json.loads(r.stdout) if r.returncode == 0 else {}
    check("get record", got.get("_id") == "696778" and got.get("m.title") == "Theme Hidden"
          and got.get("_pkg_path") == "/nvram/plugins/696778.zip"
          and got.get("m._c.has_theme") == "1" and got.get("m.hidden") == "1", got)
    r = run([str(binpath), "--attrs-field", str(p), "696778", "m.title"])
    check("field title", r.returncode == 0 and r.stdout.strip() == "Theme Hidden", r.stdout + r.stderr)
    r = run([str(binpath), "--attrs-field", str(p), "dev", "m.title"])
    check("field dev title", r.returncode == 0 and r.stdout.strip() == "Canais (Launcher)", r.stdout + r.stderr)
    r = run([str(binpath), "--attrs-diag", str(p)])
    check("diag ids/offsets", r.returncode == 0 and "records=2" in r.stdout and "id=696778" in r.stdout
          and "id=dev" in r.stdout and "flexbuffers" in r.stdout, r.stdout + r.stderr)
    check("diag no values leak", "SECRET_SHOULD_NOT_APPEAR_IN_DIAG" not in r.stdout, r.stdout)
    outd = td / "split_out"
    r = run([str(binpath), "--attrs-split", str(p), str(outd)])
    files = sorted(x.name for x in outd.glob("*.attr"))
    check("split files", r.returncode == 0 and files == ["696778.attr", "dev.attr"], (r.returncode, files, r.stderr))
    if files:
        lines = (outd / "696778.attr").read_text().splitlines()
        obj = json.loads(lines[0]) if len(lines) == 1 else {}
        check("split json normalizado", len(lines) == 1 and obj.get("_id") == "696778"
              and obj.get("m.description") == "SECRET_SHOULD_NOT_APPEAR_IN_DIAG", lines[:1])
    bad = td / "bad.attr"
    bad.write_bytes(b"not a flexbuffers file")
    t = time.time(); r = run([str(binpath), "--attrs-split", str(bad), str(td / "bad_out")], timeout=5)
    check("arquivo invalido falha claro", r.returncode != 0 and "FlexBuffers" in r.stderr and time.time() - t < 2,
          (r.returncode, r.stderr))

def test_process_discovery(binpath, fixture, td):
    print("== pluglist descoberta dinamica 15.3.4 (fixture) ==")
    for mode, label, want in [(0, "attrs 15.3.4", True), (1, "attrs 15.3.4 (modo 1)", True),
                              (2, "so lixo no endereco antigo", False)]:
        p = subprocess.Popen([str(fixture), str(mode)], stdout=subprocess.PIPE, text=True)
        try:
            line = p.stdout.readline().strip()
            pid = int(line.split("=", 1)[1])
            t = time.time(); r = run([str(binpath), str(pid)], timeout=15); dt = time.time() - t
            if want:
                check("descoberta/" + label, r.returncode == 0 and "id='696778'" in r.stdout
                      and "id='dev'" in r.stdout and "mode=direct" in r.stdout and dt < 4,
                      (r.returncode, r.stdout, r.stderr, dt))
                r2 = run([str(binpath), str(pid), "0x41d1b1c8"], timeout=15)
                check("explicito invalido+cai dinamico/" + label, r2.returncode == 0 and "id='dev'" in r2.stdout,
                      r2.stdout + r2.stderr)
                r3 = run([str(binpath), "--diag", str(pid)], timeout=15)
                check("diag/" + label, r3.returncode == 0 and "regions=" in r3.stderr
                      and "SECRET" not in (r3.stdout + r3.stderr), r3.stderr)
            else:
                check("aborta sem loop/" + label, r.returncode != 0 and dt < 5,
                      (r.returncode, r.stdout, r.stderr, dt))
                r2 = run([str(binpath), str(pid), "0x41d1b1c8"], timeout=15)
                check("explicito invalido aborta/" + label, r2.returncode != 0 and r2.stdout == "",
                      r2.stdout + r2.stderr)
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
    (new / "all.attr").write_bytes(fixture_bytes())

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
        check("list-slots/" + label + " rc0/json", r.returncode == 0 and js and js.get("ok") is True,
              (r.returncode, r.stdout[:300], r.stderr))
        if js:
            results[label] = js
            ids = [s["id"] for s in js["slots"]]
            check("list-slots/" + label + " ids", "696778" in ids and "dev" in ids, ids)
            m = {s["id"]: s for s in js["slots"]}
            check("list-slots/" + label + " campos", m["696778"]["kind"] == "theme" and m["696778"]["safe"] is True
                  and m["dev"]["ndk"] is True and m["dev"]["name"] == "Canais (Launcher)", m)
        if label == "new":
            cache = base / "sess" / "attrs"
            check("cache all.attr criado", (cache / "696778.attr").exists() and (cache / "dev.attr").exists()
                  and (cache / ".source").exists(), list(cache.glob("*")) if cache.exists() else [])
            log = (base / "log" / "apps.log").read_text() if (base / "log" / "apps.log").exists() else ""
            check("log sincronizou all.attr", "all.attr sincronizado" in log, log[:300])
    if "legacy" in results and "new" in results:
        def proj(js):
            return {s["id"]: (s.get("name"), s.get("kind"), s.get("safe"), s.get("ndk"), s.get("protected"))
                    for s in js["slots"]}
        check("layout antigo == all.attr", proj(results["legacy"]) == proj(results["new"]),
              (proj(results["legacy"]), proj(results["new"])))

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
        out.extend(lines[start:end + 1]); out.append("")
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
        check("extrai funcoes apps.sh", False, e); return
    ipc = td / "patch_ipc"; ipc.mkdir()
    (ipc / "all.attr").write_bytes(fixture_bytes())
    base = td / "patch_run"; (base / "sess").mkdir(parents=True)
    orig_dump = "0 key='title' val='Theme Hidden' vstr=0 vptr=0 vlen=12\n" \
                "0 key='autoExitTimeoutMinutes' val='60' vstr=0 vptr=0 vlen=2\n" \
                "0 key='description' val='SECRET' vstr=0 vptr=0 vlen=6\n"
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
                      "sed -i 's/\"m.title\"/\"m.autoExitTimeoutMinutes\":\"60\",\"m.title\"/' \"%s/original.attr.json\"\n"
                      "write_patched_attr_json \"%s/new.json\" \"%s/original.attr.json\" \"%s/orig.dump\" \"NewTitle\" \"NewDesc\" 1 0 1 \"fhd,hd\" 696778 696778 /nvram/plugins/696778.zip \"\" || { echo PATCHFAIL; exit 1; }\n"
                      "cat \"%s/new.json\" > \"$af\"\n"
                      "printf 'ID=%%s\\n' \"$(attr_file_field \"$af\" _id)\"\n"
                      "printf 'TITLE=%%s\\n' \"$(plugin_field 696778 m.title)\"\n"
                      "printf 'TIMEOUT=%%s\\n' \"$(plugin_field 696778 m.autoExitTimeoutMinutes)\"\n"
                      "printf 'PKG=%%s\\n' \"$(attr_file_field \"$af\" _pkg_path)\"\n"
                      "printf 'AF=%%s\\n' \"$af\"\n" % (base, base, base, base, base, base))
    r = run(["sh", str(script)])
    vals = dict(line.split("=", 1) for line in r.stdout.splitlines() if "=" in line)
    check("write_patched_attr_json em cache", r.returncode == 0 and vals.get("ID") == "696778"
          and vals.get("TITLE") == "NewTitle" and vals.get("TIMEOUT") == "-1", (r.returncode, r.stdout, r.stderr))
    check("cache attr permanece no diretorio de sessao", vals.get("AF", "").startswith(str(base / "sess" / "attrs")), vals)
    check("attr_file_of continua encontrando apos patch", Path(vals.get("AF", "/nonexistent")).exists())

def test_pkg_check(td):
    print("== apps.sh: app_pkg_ok (zip restaurado/stale) ==")
    apps_text = APPS.read_text()
    try:
        body = extract_funcs(apps_text, ["meta_get", "file_md5", "app_pkg_ok"])
    except SystemExit as e:
        check("extrai funcoes app_pkg_ok", False, e); return
    view = td / "pkgview"; view.mkdir()
    meta = td / "aria.meta"
    z = view / "291714.zip"
    z.write_bytes(b"aria-package")
    import hashlib
    good = hashlib.md5(b"aria-package").hexdigest()
    meta.write_text("id=aria\nruntime_id=291714\nmd5=%s\n" % good)
    script = td / "pkg.sh"
    script.write_text("#!/bin/sh\nset -u\nPLUG_VIEW=%s\n%s\n"
                      "app_pkg_ok %s 291714 && echo GOOD || echo BAD\n"
                      "app_pkg_ok %s 696778 && echo GOOD2 || echo BAD2\n" % (view, body, meta, meta))
    r = run(["sh", str(script)])
    lines = r.stdout.split()
    check("app_pkg_ok md5 confere", r.returncode == 0 and hashlib.md5(z.read_bytes()).hexdigest() == good
          and lines[:1] == ["GOOD"] and lines[1:2] == ["BAD2"], (r.returncode, r.stdout, r.stderr))
    z.write_bytes(b"original-theme")
    r = run(["sh", str(script)])
    check("app_pkg_ok detecta zip restaurado", r.returncode == 0 and r.stdout.split()[:1] == ["BAD"],
          (r.returncode, r.stdout, r.stderr))

def test_lock_helpers(td):
    print("== apps.sh: lock mkdir/PID stale ==")
    apps_text = APPS.read_text()
    try:
        body = extract_funcs(apps_text, ["pid_matches", "lock_acquire", "lock_release"])
    except SystemExit as e:
        check("extrai funcoes lock", False, e); return
    lockdir = td / "fake.lock"
    script = td / "lock.sh"
    script.write_text("#!/bin/sh\nset -u\nAPPS_LOCK=%s\nLOCK_DEPTH=0\n%s\n"
                      "lock_acquire 2 && echo AQUIRED1\n"
                      "[ -f \"$APPS_LOCK/pid\" ] && echo HASPID\n"
                      "lock_acquire 2 && echo NESTED\n"
                      "lock_release\n"
                      "[ -d \"$APPS_LOCK\" ] && echo STILLHELD\n"
                      "lock_release\n"
                      "[ -d \"$APPS_LOCK\" ] || echo RELEASED\n"
                      "mkdir -p \"$APPS_LOCK\"; echo 999999 > \"$APPS_LOCK/pid\"\n"
                      "lock_acquire 2 && echo STALE_CLEANED\n"
                      "lock_release\n" % (lockdir, body))
    r = run(["sh", str(script)])
    lines = r.stdout.split()
    check("lock nested/stale", r.returncode == 0 and lines ==
          ["AQUIRED1", "HASPID", "NESTED", "STILLHELD", "RELEASED", "STALE_CLEANED"],
          (r.returncode, r.stdout, r.stderr))

def test_auto_daemon(td):
    print("== apps.sh: auto_reapply daemon lifecycle ==")
    base = td / "auto_daemon"
    (base / "apps" / "packages").mkdir(parents=True)
    (base / "sess").mkdir()
    (base / "ipc").mkdir()
    (base / "log").mkdir()
    env = dict(os.environ,
               MIRAGEM_APPS_TV="1",
               MIRAGEM_APPS_ROOT=str(base / "apps"),
               MIRAGEM_APPS_SESS=str(base / "sess"),
               MIRAGEM_APPS_LOG=str(base / "log" / "apps.log"),
               MIRAGEM_IPC_PLUGINS_DIR=str(base / "ipc"),
               MIRAGEM_APPS_SELF=str(APPS))
    r = run(["sh", str(APPS), "__auto_daemon"], env=env, timeout=10)
    check("auto daemon sem apps encerra", r.returncode == 0
          and not (base / "sess" / "auto_reapply.pid").exists()
          and not (base / "sess" / "auto_reapply.d").exists(), (r.returncode, r.stdout, r.stderr))
    (base / "apps" / "dummy.meta").write_text("id=dummy\nkind=app\nslot=1\nruntime_id=1\nenabled=1\n")
    p = subprocess.Popen(["sh", str(APPS), "__auto_daemon"], env=env,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    pidfile = base / "sess" / "auto_reapply.pid"
    try:
        deadline = time.time() + 4
        while time.time() < deadline and not pidfile.exists():
            time.sleep(0.05)
        check("auto daemon cria pidfile", pidfile.exists(), list((base / "sess").glob("*")))
        first = pidfile.read_text().strip() if pidfile.exists() else ""
        r2 = run(["sh", str(APPS), "__auto_daemon"], env=env, timeout=5)
        second = pidfile.read_text().strip() if pidfile.exists() else ""
        check("auto daemon singleton", r2.returncode == 0 and first != "" and first == second,
              (r2.returncode, first, second, r2.stdout, r2.stderr))
        log = (base / "log" / "apps.log").read_text() if (base / "log" / "apps.log").exists() else ""
        check("auto daemon loga inicio", "auto-reapply: daemon ativo" in log, log[:300])
    finally:
        p.terminate()
        try:
            p.wait(timeout=6)
        except subprocess.TimeoutExpired:
            p.kill(); p.wait()
    deadline = time.time() + 2
    while time.time() < deadline and pidfile.exists():
        time.sleep(0.05)
    check("auto daemon remove pidfile ao sair", not pidfile.exists(),
          pidfile.read_text() if pidfile.exists() else "")

def test_static():
    print("== estatico/sintaxe ==")
    apps = APPS.read_text()
    check("apps.sh usa all.attr/pluglist attrs-split", "--attrs-split" in apps and "all.attr" in apps and "attr_sync_all" in apps)
    check("apps.sh sem loop antigo direto no install", "for _f in /tmp/ipc/plugins/*.attr" not in apps)
    check("apps.sh mantem attr_json/restore", "write_patched_attr_json" in apps and "original.attr.json" in apps)
    check("apps.sh tem branch 1534 + setndk + vtable", "is_1534" in apps and "setndk" in apps and "1534" in apps)
    check("apps.sh limpa autoExitTimeoutMinutes (-1)", apps.count('_set autoExitTimeoutMinutes "-1"') >= 2
          and 'autoExitTimeoutMinutes "-1"' in apps and "autoExitTimeoutMinutes" in apps.split("_keys=")[1][:200])
    check("apps.sh valida pkg md5/rehydrate/watcher pids", "app_pkg_ok" in apps
          and "rehydrate_view_zips" in apps and "pid_matches" in apps and "ndk_overlay_watch.sh" in apps)
    check("apps.sh tem auto-reapply em background", "auto_daemon_main" in apps
          and "auto_reapply_pass" in apps and "auto_reapply_start" in apps
          and "auto_reapply_stop" in apps and "__auto_daemon" in apps
          and "apps.lock" in apps and "lock_acquire" in apps
          and "auto_app_needs_repair" in apps and "plugin_field_fast" in apps
          and "sleep 3" in apps and "drift detectado" in apps)
    check("apps.sh inicia auto-reapply em install/reapply/remove", apps.count("auto_reapply_start") >= 3
          and apps.count("auto_reapply_restart") >= 3 and apps.count("auto_reapply_stop") >= 2
          and "MIRAGEM_APPS_INTERNAL_LOCKED=1" in apps)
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
    for name, path in [("pluglist.arm", ARM_BIN), ("patchtool.arm", ARM_PATCH)]:
        check("binario ARM presente " + name, path.exists() and path.stat().st_size > 1000 and path.read_bytes()[:4] == b"\x7fELF")
    src = SOURCE.read_text()
    check("pluglist tem validacao/timeout", "MAX_RESULTS" in src and "alarm(" in src and "timed_out" in src)
    check("pluglist tem layout 1534", "scan_attrs1534" in src and "validate_attr1534" in src and "0x38" in src)
    check("pluglist parseia FlexBuffers", "FlexBuffers" in src and "fb_root" in src and "fb_write_record" in src)
    psrc = PATCH_SOURCE.read_text()
    check("patchtool tem 1534 file+mem", "op_attrset_new" in psrc and "mem_set_1534" in psrc and "op_setndk_new" in psrc)

def main():
    td = Path(tempfile.mkdtemp(prefix="miragem-apps1534-", dir=str(ROOT)))
    try:
        env = dict(os.environ); env["TMPDIR"] = str(td)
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
        test_pkg_check(td)
        test_lock_helpers(td)
        test_auto_daemon(td)
        test_static()
        qemu = shutil.which("qemu-arm")
        if qemu and ARM_BIN.exists():
            p = td / "arm.attr"; p.write_bytes(fixture_bytes())
            r = run([qemu, str(ARM_BIN), "--attrs-list", str(p)], timeout=15)
            check("ARM binario parser via qemu-arm", r.returncode == 0 and r.stdout.split() == ["696778", "dev"],
                  (r.returncode, r.stdout, r.stderr))
            r = run([qemu, str(ARM_BIN), "--attrs-field", str(p), "696778", "m.title"], timeout=15)
            check("ARM binario --attrs-field via qemu-arm", r.returncode == 0 and r.stdout.strip() == "Theme Hidden",
                  (r.stdout, r.stderr))
    finally:
        shutil.rmtree(td, ignore_errors=True)
    print("\n%d checks, %d falhas" % (checks, fails))
    return 1 if fails else 0

if __name__ == "__main__":
    sys.exit(main())
