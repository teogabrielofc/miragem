import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import { unzipSync } from 'fflate';
import { md5, utf8Encode, utf8Decode, base64ToBytes, bytesToBase64 } from '../www/core/bytes.js';
import { parseDigestChallenge, getWwwAuthenticate } from '../www/core/digest.js';
import { validateDerivedTarget, targetEnvFromTarget } from '../www/core/payload.js';
import { setLocale, hasKey, t } from '../www/core/i18n.js';
import {
  DCL_MAX_SUFFIX, ROKU161_ROOT_METHOD, ROKU161_TARGET_ID, ROKU161_V3_TARGET_ID, ROKU161_HELPER_V3,
  buildDclCommandSuffix, buildPlaceholderDclZip, buildDclZip, parseDclPortalMessages,
  matchRoku161Device, matchPortalUnvalidatedCandidate, roku161RootArgs, roku161RootArgsV3, verifyRoku161Helper, validatePortalRootTarget,
  buildRoku161HandoffZip, runRoku161PortalRoot, runRoku161ManagerHandoff, runRoku161Persistence, extractZipEntry, cleanupRoku161Temp,
  evaluatePortalRouting, runPortalDclProbe, PORTAL_PROBE_COMMANDS,
  PortalDclSession, uploadDclArchive, runDclCommand, rootShellExec, portalHelperName,
} from '../www/core/portal_dcl.js';
import { evaluateSupport } from '../www/core/updates.js';
import { parsejsonTestZipRoute } from '../www/core/method_routing.js';
import {
  normalizeBuildNumber, firmwareUrlForBuild, resolveHostDoh, downloadOfficialFirmware,
  analyzeFirmwareBytes, derivePortalTargetFromAnalysis, portalTargetReadiness,
} from '../www/core/firmware.js';
import { STUDIO_DIR, KERNELS, nodeTransport, listen, closeServer } from './helpers.mjs';

const REPO = path.resolve(STUDIO_DIR, '..');
const read = (p) => fs.readFileSync(path.join(REPO, p));
const pass = 'fixture-pass-161';

function cloneTarget(extra = {}) {
  const t = KERNELS.targets.find((x) => x.id === ROKU161_TARGET_ID);
  return { ...JSON.parse(JSON.stringify(t)), ...extra };
}

function parseMultipart(body, contentType) {
  const m = /boundary=([^;]+)/i.exec(contentType || '');
  if (!m) return { fields: {}, files: {} };
  const boundary = Buffer.from(`--${m[1].replace(/^"|"$/g, '')}`);
  const parts = [];
  let start = body.indexOf(boundary);
  while (start >= 0) {
    start += boundary.length;
    if (body.subarray(start, start + 2).toString() === '--') break;
    if (body.subarray(start, start + 2).toString() === '\r\n') start += 2;
    const next = body.indexOf(boundary, start);
    if (next < 0) break;
    const raw = body.subarray(start, next - 2); // strip CRLF before boundary
    const hdrEnd = raw.indexOf('\r\n\r\n');
    if (hdrEnd >= 0) {
      const head = raw.subarray(0, hdrEnd).toString('utf8');
      const data = raw.subarray(hdrEnd + 4);
      const name = /name="([^"]+)"/.exec(head)?.[1] || '';
      const filename = /filename="([^"]*)"/.exec(head)?.[1];
      parts.push({ name, filename, data });
    }
    start = next;
  }
  const fields = {}; const files = {};
  for (const p of parts) {
    if (p.filename !== undefined) files[p.name] = { filename: p.filename, data: p.data };
    else fields[p.name] = p.data.toString('utf8');
  }
  return { fields, files };
}

async function createMockRoku161(opts = {}) {
  const variant = opts.variant || 'v2';
  const state = {
    variant,
    mockBuild: opts.build || (variant === 'v3' ? '04H.14E01227A' : 'AEH.14E01227A'),
    mockKernel: opts.kernel || (variant === 'v3' ? '3.0.82-grsec' : '4.9.185-grsec'),
    mockVersionLine: opts.versionLine || (variant === 'v3'
      ? 'Linux version 3.0.82-grsec (oe-user@oe-host) (gcc version 4.9.3 (GCC) ) #1 SMP PREEMPT Tue Apr 5 23:00:00 UTC 2011 armv7l'
      : 'Linux version 4.9.185-grsec (builder@host) #1 SMP PREEMPT Wed Dec 23 21:29:10 UTC 2026 armv7l'),
    nonce: 'nonce-161', authFailures: 0, installs: [], commands: [], files: new Map(), virtual: new Map(),
    rootReady: false, rootArgs: '', handoffRan: false, cleanupRan: false, rootPort: 0,
    out: '', managerProbeCalls: 0,
    rootCmds: [], srpatchSteps: [], srpatchWrites: [], srpatchRestores: 0, srpatchProbe: false, failStep: null,
    rpB64: '', rpInstalls: 0, rpDisables: 0,
  };
  // fake root shell TCP server on ephemeral port
  const rootServer = net.createServer((sock) => {
    let buf = '';
    sock.on('data', (d) => {
      buf += d.toString('utf8');
      if (!buf.includes('exit')) return;
      let reply = '';
      state.rootCmds.push(buf);
      const applyFlags = ['chroot_caps','chroot_deny_mount','chroot_deny_sysctl','chroot_deny_chmod','chroot_deny_chroot','chroot_deny_mknod','chroot_deny_unix','chroot_deny_shmat','chroot_enforce_chdir','chroot_restrict_nice','chroot_deny_bad_rename','chroot_findtask'];
      const stepM = /srpatch step ([a-z0-9_]+) --no-prim/.exec(buf);
      const chunkM = /printf '%s' '([A-Za-z0-9+/=]+)' \| busybox base64 -d >> \/tmp\/rp-bundle\.zip/.exec(buf);
      if (buf.includes('id 2>&1')) reply = 'uid=0(root) gid=0(root) groups=0(root)\n';
      else if (buf.includes('uname -r')) reply = `${state.mockBuild}_@20261223_21:29\n${state.mockVersionLine}\n`;
      else if (chunkM) { state.rpB64 += chunkM[1]; reply = 'ok\n'; }
      else if (buf.includes('md5sum /tmp/rp-bundle.zip')) reply = `${md5(Buffer.from(state.rpB64, 'base64'))}  /tmp/rp-bundle.zip\n`;
      else if (buf.includes('SRPATCH_STAGED')) reply = 'SRPATCH_STAGED\n';
      else if (stepM) {
        const flag = stepM[1];
        state.srpatchSteps.push(flag);
        if (state.failStep === flag) reply = `[step] FALHOU: ${flag} continua 1\nRC=1\nVAL=1\n`;
        else {
          const extra = flag === 'chroot_deny_unix' ? '[probe] unix bind        = 0 (ok)\n[probe] unix connect     = 0 (ok)\n'
            : flag === 'chroot_deny_shmat' ? '[probe] shmget           = 65538 (ok)\n[probe] shmat            = ok (-)\n'
            : flag === 'chroot_deny_chmod' ? '[probe] chmod(0777)      = 0 (ok)\n'
            : flag === 'chroot_deny_mknod' ? '[probe] mknod(c 1 3)     = 0 (ok)\n'
            : flag === 'chroot_caps' ? '[probe] klogctl(READ_ALL) = 100 (ok)\n' : '';
          reply = `[step] OK: ${flag} = 0\n${extra}RC=0\nVAL=0\n`;
        }
      }
      else if (buf.includes('srpatch probe')) {
        state.srpatchProbe = true;
        reply = '[probe:geral]\n[probe] klogctl(READ_ALL) = 100 (ok)\n[probe] mount(tmpfs)     = 0 (ok)\n[probe] umount           = 0 (ok)\n[probe] mount(proc)      = 0 (ok)\n[probe] /tmp/p2 pids     = 10\n[probe] umount(proc)     = 0 (ok)\n';
      }
      else if (buf.includes('srpatch restore')) {
        state.srpatchRestores++;
        reply = '[sysctl] restaurado\nRC=0\n';
      }
      else if (buf.includes('RB_DONE')) reply = applyFlags.map((f) => `${f}=1`).join('\n') + '\nRB_DONE\n';
      else if (/srpatch w [0-9a-fx]+ 1/.test(buf)) {
        state.srpatchWrites.push(buf);
        reply = '[w] 0x00000000 <- 0x00000009 rc=0\nRC=0\nVAL=1\n';
      }
      else if (buf.includes('PROBE_CHMOD_RC')) reply = 'PROBE_CHMOD_RC=0\nPROBE_MKNOD_RC=0\nPROBE_SYSCTL_RC=0\nPROBE_DMESG_RC=0\nPROBE_MOUNT_RC=0\nPROBE_PROC_RC=0\n';
      else if (buf.includes('grsec_lock=') && buf.includes('for f in')) reply = applyFlags.map((f) => `${f}=0`).join('\n') + '\ngrsec_lock=1\nRC=0\n';
      else if (buf.includes('HOOK_MECH_OK')) reply = 'HOOK_MECH_OK\n';
      else if (buf.includes('RP_PREP')) reply = 'RP_PREP had=0\n';
      else if (buf.includes('RP_INSTALLED')) reply = 'RP_INSTALLED\n';
      else if (buf.includes('RP_ENABLED')) { state.rpInstalls++; reply = 'RP_ENABLED\n'; }
      else if (buf.includes('RP_DISABLED')) { state.rpDisables++; reply = 'RP_DISABLED\n'; }
      else if (buf.includes('RP_PURGED')) { state.rpDisables++; reply = 'RP_PURGED\n'; }
      else if (buf.includes('handoff.sh')) { state.handoffRan = true; reply = 'DONE\n'; }
      else if (buf.includes('CLEANED')) { state.cleanupRan = true; reply = 'CLEANED\n'; }
      else reply = 'ok\n';
      sock.end(reply + '\n__MIRAGEM_161_DONE__\n');
    });
    sock.on('error', () => {});
  });
  state.rootPort = await new Promise((resolve) => rootServer.listen(0, '127.0.0.1', () => resolve(rootServer.address().port)));

  const portalServer = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = Buffer.concat(chunks);
    const url = new URL(req.url, 'http://x');
    if (url.pathname !== '/plugin_install' && url.pathname !== '/pkgs/out') { res.writeHead(404); res.end('not found'); return; }
    const auth = req.headers.authorization || '';
    if (!auth) {
      res.writeHead(401, { 'WWW-Authenticate': `Digest qop="auth", realm="rokudev", nonce="${state.nonce}"` });
      res.end(); return;
    }
    const m = {};
    for (const part of auth.replace(/^Digest\s+/i, '').split(',')) { const i = part.indexOf('='); if (i > 0) m[part.slice(0, i).trim()] = part.slice(i + 1).trim().replace(/^"|"$/g, ''); }
    const ha1 = md5(`rokudev:rokudev:${pass}`);
    const ha2 = md5(`${req.method}:${m.uri}`);
    const expected = md5(`${ha1}:${m.nonce}:${m.nc}:${m.cnonce}:${m.qop}:${ha2}`);
    if (m.response !== expected) {
      state.authFailures++;
      res.writeHead(401, { 'WWW-Authenticate': `Digest qop="auth", realm="rokudev", nonce="${state.nonce}"` });
      res.end(); return;
    }
    if (url.pathname === '/pkgs/out') { res.writeHead(200, { 'Content-Type': 'text/plain' }); res.end(state.out); return; }
    if (req.method === 'GET') { res.writeHead(200, { 'Content-Type': 'text/html' }); res.end('<html><body>Plugin Installation</body></html>'); return; }
    const mp = parseMultipart(body, req.headers['content-type']);
    const mysubmit = mp.fields.mysubmit || '';
    if (mysubmit.startsWith('InstallLib_')) {
      const suffix = mysubmit.slice('InstallLib_'.length);
      const archive = mp.files.archive?.data;
      if (!archive) { res.writeHead(200, { 'Content-Type': 'text/html' }); res.end('Invalid action'); return; }
      state.installs.push({ suffix, size: archive.length, md5: md5(archive), filename: mp.files.archive.filename });
      state.files.set(suffix, archive);
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end(`<html><body><font color="red">Component Library Received: ${archive.length} bytes stored.</font></body></html>`);
      return;
    }
    if (mysubmit === 'Convert to squash') {
      const last = state.installs[state.installs.length - 1];
      const suffix = last ? last.suffix : '';
      let cmd = '';
      const mm = /\$\(S=\$\{PWD%\$\{PWD#\?\}\};\((.*?)\)>pkgs\$\{S\}out 2>&1\)/.exec(suffix);
      if (mm) cmd = mm[1].replace(/\$\{S\}/g, '/');
      state.commands.push(cmd);
      if (cmd.startsWith('busybox unzip -o /incoming/devlib_')) {
        const tag = /devlib_([a-z0-9]+)\.zip/.exec(cmd)?.[1] || '';
        const dest = /-d \/incoming\/([a-z]+)/.exec(cmd)?.[1] || 'w';
        const zip = state.files.get(tag);
        if (!zip) state.out = 'unzip: no such file';
        else {
          const entries = unzipSync(new Uint8Array(zip));
          const lines = [`Archive:  /incoming/devlib_${tag}.zip`];
          for (const [name, data] of Object.entries(entries)) {
            const vpath = `/incoming/${dest}/${name}`;
            state.virtual.set(vpath, Buffer.from(data));
            lines.push(`  inflating: ${name}`);
            if (name === 'r') state.rootArgs = utf8Decode(data);
          }
          state.out = lines.join('\n') + '\n';
        }
      } else if (cmd.startsWith('busybox cp ')) {
        const mm2 = /busybox cp \/incoming\/w\/p \/cgi-bin\/pkgs\/p/.exec(cmd);
        if (mm2 && state.virtual.has('/incoming/w/p')) {
          state.virtual.set('/cgi-bin/pkgs/p', state.virtual.get('/incoming/w/p'));
          state.out = '';
        } else state.out = 'cp: No such file or directory';
      } else if (cmd.startsWith('busybox sh /incoming/w/r')) {
        state.rootReady = true;
        state.out = state.variant === 'v3'
          ? 'ORCH3 start pid=1 uid=33 plist_iov=7 addr_off=8 namelen=32 kernel=3.0.82-grsec build=04H.14E01227A\nORCH3 TARGET pid=2 comm=gagent\nORCH3 real_cred write rc=0 read=c05130f8\nROOT_ENTER uid=0 euid=0 sh=1 busybox=1 tmp=1\nROOTSHELL_READY port=' + state.rootPort + '\n'
          : 'ORCH2 start pid=1 uid=33\nTARGET pid=2 comm=gagent\nORCH real_cred write rc=0 read=c0771cd8\nROOT_ENTER uid=0 euid=0 sh=1 busybox=1 tmp=1\nROOTSHELL_READY port=' + state.rootPort + '\n';
      } else if (cmd.includes('busybox rm -rf /incoming/w')) {
        state.out = '';
      } else if (cmd === 'busybox mkdir -p /incoming/w' || cmd === 'busybox mkdir -p /incoming/m') {
        state.out = '';
      } else if (cmd === 'busybox id') {
        state.out = 'uid=33(www-data) gid=33(www-data) groups=33(www-data)\n';
      } else if (cmd === 'busybox pwd') {
        state.out = '/cgi-bin\n';
      } else if (cmd === 'busybox uname -a') {
        state.out = 'Linux Roku 4.9.185-grsec #1 SMP PREEMPT armv7l GNU/Linux\n';
      } else if (cmd === 'busybox ls -la /incoming') {
        state.out = 'drwxrwxrwx 1 www-data www-data 0 /incoming\n';
      } else if (cmd === 'busybox cat /etc/build-info') {
        state.out = 'AEH.14E01227A_@20261223_21:29\n';
      } else {
        state.out = '';
      }
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end(`<html><body><font color="red">Failure: Failed to convert file: devlib_${suffix}.zip to squash</font></body></html>`);
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end('<font color="red">Invalid action</font>');
  });
  const portalPort = await listen(portalServer);
  return {
    state, portalPort,
    async close() {
      await closeServer(portalServer);
      await new Promise((r) => rootServer.close(r));
    },
  };
}

test('16.1 target: hidden/experimental/unofficial, exact model/build/kernel gate, env metadata e support', () => {
  const t161 = cloneTarget();
  assert.equal(t161.hidden, true); assert.equal(t161.experimental, true); assert.equal(t161.unofficial, true);
  assert.equal(t161.root_method, ROKU161_ROOT_METHOD); assert.equal(t161.parsejson_uaf, 'patched');
  assert.equal(t161.ghostlock_version, 2); assert.equal(t161.stamp_mode, 'classic'); assert.equal(t161.stamp_shift, 0);
  assert.equal(t161.os, '16.1.4.1227'); assert.equal(t161.build, 'AEH.14E01227A'); assert.equal(t161.build_suffix, '14E01227A');
  assert.equal(t161.kernel, '4.9.185-grsec'); assert.equal(t161.offsets.rb_erase, '0xc0386774');
  assert.equal(t161.offsets._stext, '0xc02081c0'); assert.equal(t161.offsets.task_fs, '0x468');
  assert.equal(t161.root_chain.init_uts_ns, '0xc076b2e0'); assert.equal(t161.root_chain.v_rq, '0xdfb2e324');
  assert.equal(t161.root_chain.task_comm_offset, '0x3b8');
  assert.deepEqual(t161.verified, ['read', 'root', 'chroot-escape', 'superroot', 'handoff', 'persistence']);
  assert.deepEqual(t161.superroot.verified, ['mount', 'proc', 'dmesg', 'chmod', 'mknod', 'unix', 'shmat', 'sysctl']);
  assert.deepEqual(t161.root_chain.handoff_verified, ['manager-8090', 'ssh-22']);
  assert.deepEqual(t161.root_chain.persistence_verified, ['nvram-hook', 'root_orch3-boot', 'superroot-auto', 'handoff-auto']);
  assert.equal(validateDerivedTarget(t161).ok, true);
  const envText = targetEnvFromTarget(t161);
  assert.match(envText, /^root_method=dev-portal-dcl-ghostlock$/m);
  assert.match(envText, /^parsejson_uaf=patched$/m);
  assert.match(envText, /^stamp_mode=classic$/m);
  assert.match(envText, /^stamp_shift=0$/m);

  const good = { modelNumber: '3930BR', modelName: 'EXPRESS', osVersion: '16.1.4', softwareBuild: '1227', buildNumber: 'AEH.14E01227A_@20261223_21:29' };
  assert.equal(matchRoku161Device(good, KERNELS).ok, true);
  assert.equal(matchRoku161Device({ ...good, modelNumber: '3930X' }, KERNELS).ok, true);
  // 16.0.4 AEH (mesmo modelo, build antigo) e builds erradas nao casam 16.1
  for (const bad of [
    { ...good, buildNumber: 'AEH.04E00853A_@20261028_02:10', osVersion: '16.0.4', softwareBuild: '853' },
    { ...good, buildNumber: 'AEH.14E01227B' },
    { ...good, buildNumber: 'AEH.14E01227A2' },
    { ...good, modelName: 'Roku TV' },
    { ...good, modelNumber: '3940BR2' },
    { ...good, osVersion: '16.1.4', softwareBuild: '1228' },
    { ...good, kernel: '4.9.118' },
  ]) assert.equal(matchRoku161Device(bad, KERNELS).ok, false, JSON.stringify(bad));
  // alvo sem flags hidden/experimental/unofficial falha fechado
  const noFlags = { ...t161, experimental: false };
  assert.equal(matchRoku161Device(good, { targets: [noFlags] }).ok, false);
  // helper md5 e args
  const helper = read('studio/www/resources/roku161_root_orch3.arm');
  assert.equal(verifyRoku161Helper(t161, helper), t161.root_chain.helper_md5);
  assert.throws(() => verifyRoku161Helper(t161, Buffer.from('x')));
  assert.deepEqual(roku161RootArgs(t161), ['0xc0771c24', '0xc0771cd8', '0xc07780d4', '0xc076b2e0', '0xc079f76c', '0xdfb2e324', '0xc0757e80', '0xc07652ec', '0x4a8', '0xc076b4c0', '0x468', '0x4e8', '0x578', '0x3b8', '23230']);
  assert.equal(roku161RootArgs(t161).length, 15);
  // Studio support explica ParseJSON corrigido no 16.1
  return import('../www/core/updates.js').then(({ evaluateSupport }) => {
    const sup = evaluateSupport({ summary: { modelNumber: '3930BR', modelName: 'EXPRESS', osVersion: '16.1.4', softwareBuild: '1227', buildNumber: 'AEH.14E01227A' }, kernelsDoc: KERNELS, targetsDoc: { targets: [] } });
    assert.equal(sup.supported, true); assert.equal(sup.kind, 'portal'); assert.equal(sup.parsejsonPatched, true);
    assert.equal(sup.rootMethod, ROKU161_ROOT_METHOD); assert.equal(sup.portalTargetId, ROKU161_TARGET_ID);
    assert.equal(sup.uafKnown, false);
    for (const loc of ['pt-BR', 'en', 'es']) {
      setLocale(loc);
      assert.ok(hasKey('supportPortalTitle', loc)); assert.ok(hasKey('r161ErrSuffixLong', loc));
      assert.match(t('supportPortalTitle').toLowerCase(), /16\.1/);
    }
    setLocale('pt-BR');
  });
});

test('routing: 16.1+ auto portal, pre-16.1 both choices, unknown 16.1 generic portal allowed but root blocked', () => {
  const dev161 = { modelNumber: '3930BR', modelName: 'EXPRESS', osVersion: '16.1.4', softwareVersion: '16.1.4', softwareBuild: '1227', buildNumber: 'AEH.14E01227A' };
  const r161 = evaluatePortalRouting(dev161, KERNELS);
  assert.equal(r161.family, '16.1+'); assert.equal(r161.is161Plus, true);
  assert.equal(r161.parsejsonPatched, true); assert.equal(r161.parsejsonAvailable, false);
  assert.equal(r161.portalAvailable, true); assert.equal(r161.portalGenericAllowed, true);
  assert.equal(r161.portalRootValidated, true); assert.equal(r161.portalRootTargetId, ROKU161_TARGET_ID);
  assert.equal(r161.autoMethod, 'portal'); assert.deepEqual(r161.availableMethods, ['portal']);
  const s161 = evaluateSupport({ summary: dev161, kernelsDoc: KERNELS, targetsDoc: { targets: [] } });
  assert.equal(s161.kind, 'portal'); assert.equal(s161.parsejsonPatched, true); assert.equal(s161.is161Plus, true);
  assert.equal(s161.portalRootValidated, true); assert.deepEqual(s161.availableMethods, ['portal']);

  // pre-16.1: both methods available, user chooses; ParseJSON remains available
  const devPre = { modelNumber: 'H536X', modelName: 'PTV24G5YR2CP', osVersion: '15.3.4', softwareVersion: '15.3.4', softwareBuild: '2402', buildNumber: 'DDG.34E02402A' };
  const rPre = evaluatePortalRouting(devPre, KERNELS);
  assert.equal(rPre.family, 'pre-16.1'); assert.equal(rPre.is161Plus, false);
  assert.equal(rPre.parsejsonPatched, false); assert.equal(rPre.parsejsonAvailable, true);
  assert.equal(rPre.portalAvailable, true); assert.equal(rPre.portalGenericAllowed, true);
  assert.equal(rPre.portalRootValidated, false);
  assert.equal(rPre.autoMethod, 'choice'); assert.deepEqual(rPre.availableMethods, ['parsejson', 'portal']);
  const sPre = evaluateSupport({ summary: devPre, kernelsDoc: KERNELS, targetsDoc: { targets: [] } });
  assert.equal(sPre.supported, true); assert.equal(sPre.kind, 'supported');
  assert.equal(sPre.parsejsonPatched, false); assert.deepEqual(sPre.availableMethods, ['parsejson', 'portal']);

  // unknown 16.1 build/model: generic portal allowed, automated root blocked (fail closed)
  const devUnknown = { modelNumber: '3940X2', modelName: 'Roku Express 4K', osVersion: '16.1.4', softwareVersion: '16.1.4', softwareBuild: '9999', buildNumber: 'ZZZ.14E09999A', kernel: '4.9.185-grsec' };
  const rU = evaluatePortalRouting(devUnknown, KERNELS);
  assert.equal(rU.family, '16.1+'); assert.equal(rU.is161Plus, true);
  assert.equal(rU.parsejsonPatched, true); assert.equal(rU.parsejsonAvailable, false);
  assert.equal(rU.portalGenericAllowed, true); assert.equal(rU.portalRootValidated, false);
  assert.equal(rU.portalRootTargetId, null); assert.ok(rU.portalRootBlockedReason);
  assert.equal(rU.autoMethod, 'portal'); assert.deepEqual(rU.availableMethods, ['portal']);
  const sU = evaluateSupport({ summary: devUnknown, kernelsDoc: KERNELS, targetsDoc: { targets: [] } });
  assert.equal(sU.supported, false); assert.equal(sU.kind, 'portal-generic');
  assert.equal(sU.parsejsonPatched, true); assert.equal(sU.is161Plus, true);
  assert.equal(sU.portalRootValidated, false); assert.equal(sU.titleKey, 'supportPortalGenericTitle');
  assert.deepEqual(sU.availableMethods, ['portal']);

  // build/parsejson metadata fallback when OS version missing
  const byBuild = evaluatePortalRouting({ modelNumber: '3930BR', modelName: 'EXPRESS', buildNumber: 'AEH.14E01227A' }, KERNELS);
  assert.equal(byBuild.is161Plus, true); assert.equal(byBuild.portalRootValidated, true);
  const byBuildUnknown = evaluatePortalRouting({ modelNumber: '3940X2', modelName: 'Roku Express 4K', buildNumber: 'AEH.14E01227A' }, KERNELS);
  assert.equal(byBuildUnknown.is161Plus, true); assert.equal(byBuildUnknown.portalRootValidated, false);
  assert.equal(byBuildUnknown.portalGenericAllowed, true);
  const unknown = evaluatePortalRouting({ modelNumber: 'UNKNOWN', buildNumber: '' }, KERNELS);
  assert.equal(unknown.family, 'unknown'); assert.equal(unknown.autoMethod, 'choice');
  assert.deepEqual(unknown.availableMethods, ['parsejson', 'portal']); assert.equal(unknown.portalGenericAllowed, true);
  // probe commands stay bounded and do not include helper/root payloads
  assert.ok(PORTAL_PROBE_COMMANDS.length >= 3 && PORTAL_PROBE_COMMANDS.every((x) => x.command.startsWith('busybox ')));
  for (const c of PORTAL_PROBE_COMMANDS) assert.ok(buildDclCommandSuffix(c.command).length <= DCL_MAX_SUFFIX);
});

test('portal DCL: sufixo validado <=117, paths ${S}, DCL ZIP proprio e rejeicoes', () => {
  const cmd = 'busybox unzip -o /incoming/devlib_gabcde.zip -d /incoming/w';
  const suf = buildDclCommandSuffix(cmd);
  assert.equal(suf.length <= DCL_MAX_SUFFIX, true);
  assert.match(suf, /^dcl_X\$\(S=\$\{PWD%\$\{PWD#\?\}\};\(/);
  assert.ok(suf.includes('${S}incoming${S}devlib_gabcde.zip'));
  assert.ok(suf.endsWith(')>pkgs${S}out 2>&1)'));
  assert.throws(() => buildDclCommandSuffix('echo ' + 'x'.repeat(200)), /longo|too long/i);
  assert.throws(() => buildDclCommandSuffix('echo $(id); rm /tmp/x'), /recusado|rejected/i);
  assert.throws(() => buildDclCommandSuffix('echo `id`'), /recusado|rejected/i);
  // placeholder DCL valido gerado localmente (sem asset do Telinux)
  const z = buildPlaceholderDclZip();
  assert.ok(z.length < 64 * 1024);
  const entries = unzipSync(z);
  assert.ok(entries['manifest'] && entries['source/main.brs'] && entries['data.bin']);
  assert.equal(entries['data.bin'].length, 4 * 1024 * 1024);
  assert.match(utf8Decode(entries['manifest']), /title=MiragemDevLib/);
  const extra = buildDclZip({ p: { data: read('studio/www/resources/roku161_root_orch3.arm'), mode: 0o755 }, r: { data: utf8Encode('#!/bin/sh\n'), mode: 0o755 } });
  const ez = unzipSync(extra);
  assert.ok(ez.p && ez.r && ez.p.length > 1000);
  // mensagens do portal
  assert.equal(parseDclPortalMessages('<font color="red">Component Library Received: 1 bytes stored.</font>').messages.length, 1);
});

test('portal 16.1 mock: Digest -> DCL uid33 -> root_orch3 -> uid0/kernel -> handoff manager -> cleanup', async () => {
  const mock = await createMockRoku161();
  const target = cloneTarget({ root_chain: { ...cloneTarget().root_chain, root_port: mock.state.rootPort } });
  const kernelsDoc = { targets: [target] };
  const device = { modelNumber: '3930BR', modelName: 'EXPRESS', osVersion: '16.1.4', softwareBuild: '1227', buildNumber: 'AEH.14E01227A' };
  const transport = nodeTransport();
  const helperBytes = read('studio/www/resources/roku161_root_orch3.arm');
  const logs = [];
  try {
    // helper/target mismatch fail-closed antes de qualquer POST
    const badHelper = await runRoku161PortalRoot(transport, {
      host: '127.0.0.1', portalPort: mock.portalPort, password: pass, device, kernelsDoc, helperBytes: Buffer.from('notelf'),
      onLog: (m, lv) => logs.push([lv, m]),
    });
    assert.equal(badHelper.ok, false);
    assert.equal(mock.state.installs.length, 0);
    // aparelho errado fail-closed
    const badDev = await runRoku161PortalRoot(transport, {
      host: '127.0.0.1', portalPort: mock.portalPort, password: pass, device: { ...device, buildNumber: 'AEH.04E00853A' }, kernelsDoc, helperBytes,
    });
    assert.equal(badDev.ok, false);
    assert.equal(mock.state.installs.length, 0);

    const res = await runRoku161PortalRoot(transport, {
      host: '127.0.0.1', portalPort: mock.portalPort, password: pass, device, kernelsDoc, helperBytes,
      onLog: (m, lv) => logs.push([lv, m]),
    });
    assert.equal(res.ok, true, res.error);
    assert.equal(res.root, true); assert.equal(res.rootVerified, true); assert.equal(res.targetVerified, true);
    assert.equal(mock.state.authFailures, 0);
    assert.equal(mock.state.rootReady, true);
    assert.ok(mock.state.rootArgs.includes('/cgi-bin/pkgs/p 0xc0771c24 0xc0771cd8 0xc07780d4 0xc076b2e0 0xc079f76c 0xdfb2e324'));
    assert.ok(mock.state.virtual.has('/cgi-bin/pkgs/p'));
    assert.match(res.output, /ROOTSHELL_READY/);
    // os uploads de comando usam sufixo <=117
    for (const inst of mock.state.installs) assert.ok(inst.suffix.length <= DCL_MAX_SUFFIX);
    // todos os uploads DCL sao nosso ZIP valido (manifest/data.bin)
    for (const inst of mock.state.installs) {
      const z = mock.state.files.get(inst.suffix);
      const u = unzipSync(new Uint8Array(z));
      assert.ok(u['manifest'] && u['data.bin'] && u['data.bin'].length === 4 * 1024 * 1024);
    }

    // handoff: bundle montado do ZIP embutido, extraido em /incoming/m, handoff.sh via shell root
    const handoffScript = read('studio/www/resources/roku161_handoff.sh');
    const appZipPath = fs.existsSync(path.join(REPO, 'apps/miragem-roku/dist/miragem-roku.zip')) ? 'apps/miragem-roku/dist/miragem-roku.zip' : 'studio/www/resources/miragem-roku.zip';
    const appZip = read(appZipPath);
    const bundle = buildRoku161HandoffZip({ appZipBytes: appZip, target, handoffScript });
    const bz = unzipSync(bundle);
    assert.ok(bz['miragemd'] && bz['handoff.sh'] && bz['handoff.marker'] && bz['target.env'] && bz['target.json']);
    assert.match(utf8Decode(bz['target.env']), /^root_method=dev-portal-dcl-ghostlock$/m);
    const hr = await runRoku161ManagerHandoff(transport, {
      host: '127.0.0.1', portalPort: mock.portalPort, password: pass, target,
      appZipBytes: appZip, handoffScript, rootPort: mock.state.rootPort, tempTags: res.tempTags,
      managerProbe: async () => { mock.state.managerProbeCalls++; return { ok: true, data: { root: true, version: 'mock' } }; },
      onLog: (m, lv) => logs.push([lv, m]),
    });
    assert.equal(hr.ok, true, hr.error);
    assert.equal(mock.state.handoffRan, true);
    assert.ok(mock.state.virtual.has('/incoming/m/handoff.sh'));
    assert.ok(mock.state.virtual.has('/incoming/m/target.env'));

    // cleanup best effort via root shell (remove staging, tags)
    const tags = [...res.tempTags, ...hr.tags];
    const cl = await cleanupRoku161Temp(transport, '127.0.0.1', { port: mock.state.rootPort, tags });
    assert.equal(cl.ok, true);
    assert.equal(mock.state.cleanupRan, true);
    // nenhum log/senha vaza
    const logText = logs.map((x) => x.join(' ')).join('\n');
    assert.equal(logText.includes(pass), false);
  } finally { await mock.close(); }
});

test('generic portal probe: uid33 works on unknown 16.1/pre-16.1 without GhostLock/root; root stays blocked', async () => {
  const mock = await createMockRoku161();
  const transport = nodeTransport();
  const helperBytes = read('studio/www/resources/roku161_root_orch3.arm');
  try {
    const unknown161 = { modelNumber: '3940X2', modelName: 'Roku Express 4K', osVersion: '16.1.4', softwareVersion: '16.1.4', softwareBuild: '9999', buildNumber: 'ZZZ.14E09999A', kernel: '4.9.185-grsec' };
    const pre161 = { modelNumber: 'H536X', modelName: 'PTV24G5YR2CP', osVersion: '15.3.4', softwareVersion: '15.3.4', softwareBuild: '2402', buildNumber: 'DDG.34E02402A' };

    const routingU = evaluatePortalRouting(unknown161, KERNELS);
    assert.equal(routingU.is161Plus, true); assert.equal(routingU.portalRootValidated, false);
    const logs = [];
    const pr = await runPortalDclProbe(transport, {
      host: '127.0.0.1', portalPort: mock.portalPort, password: pass,
      onLog: (m, lv) => logs.push([lv, m]),
    });
    assert.equal(pr.ok, true, pr.error); assert.equal(pr.uid33, true); assert.equal(pr.uid, '33');
    assert.ok(pr.commands.find((c) => c.id === 'id')?.output.includes('uid=33'));
    assert.ok(pr.commands.find((c) => c.id === 'uname')?.output.includes('4.9.185-grsec'));
    // no root helper / GhostLock was executed or uploaded
    assert.equal(mock.state.rootReady, false); assert.equal(mock.state.rootArgs, '');
    assert.equal(mock.state.handoffRan, false);
    for (const inst of mock.state.installs) {
      const z = unzipSync(new Uint8Array(mock.state.files.get(inst.suffix)));
      assert.equal(z.p, undefined); assert.equal(z.r, undefined);
      assert.ok(z.manifest && z['data.bin']);
    }
    // automated root on unknown 16.1 fails closed before any upload
    const before = mock.state.installs.length;
    const blocked = await runRoku161PortalRoot(transport, {
      host: '127.0.0.1', portalPort: mock.portalPort, password: pass, device: unknown161, kernelsDoc: KERNELS, helperBytes,
    });
    assert.equal(blocked.ok, false); assert.equal(mock.state.installs.length, before);
    assert.equal(mock.state.rootReady, false);

    // pre-16.1 choosing portal: generic probe works; root blocked (never runs 16.1 helper)
    const prPre = await runPortalDclProbe(transport, { host: '127.0.0.1', portalPort: mock.portalPort, password: pass });
    assert.equal(prPre.ok, true); assert.equal(prPre.uid33, true);
    const blockedPre = await runRoku161PortalRoot(transport, {
      host: '127.0.0.1', portalPort: mock.portalPort, password: pass, device: pre161, kernelsDoc: KERNELS, helperBytes,
    });
    assert.equal(blockedPre.ok, false); assert.equal(mock.state.rootReady, false);
    assert.equal(logs.map((x) => x.join(' ')).join('\n').includes(pass), false);
  } finally { await mock.close(); }
});


test('firmware: build-number URL, DoH/HTTP download, SHA/format checks e alvo derivado igual ao 16.1.4 validado', async (t) => {
  assert.equal(normalizeBuildNumber('AEH.14E01227A'), 'AEH.14E01227A');
  assert.equal(normalizeBuildNumber('aeh.14e01227a_@20261223_21:29'), 'AEH.14E01227A');
  assert.equal(normalizeBuildNumber('G1G.04E05537A'), 'G1G.04E05537A');
  assert.equal(normalizeBuildNumber('invalido'), '');
  assert.equal(firmwareUrlForBuild('AEH.14E01227A'), 'http://firmware.roku.com/AEH.14E01227A');
  assert.equal(firmwareUrlForBuild('AEH.14E01227A_@20261223_21:29'), 'http://firmware.roku.com/AEH.14E01227A');
  assert.throws(() => firmwareUrlForBuild('https://evil.example/AEH.14E01227A'), /inválido|invalid/i);

  // DoH mock: resolve A e usa IP + Host header no download (sem serial/MAC/device-id)
  const kernelCandidates = [
    process.env.MIRAGEM_KERNEL_161,
    path.resolve(REPO, '..', '.roku161-express', 'kernel_16.1.raw'),
    '/home/teogabriel/roku-2/.roku161-express/kernel_16.1.raw',
  ].filter(Boolean);
  const kernelPath = kernelCandidates.find((p) => fs.existsSync(p));
  if (!kernelPath) { t.skip('kernel_16.1.raw local ausente para teste de download/derivacao'); return; }
  const rawKernel = fs.readFileSync(kernelPath);
  const calls = [];
  const tr = {
    async http(req) {
      calls.push(req);
      if (String(req.url).startsWith('https://dns.google/resolve')) {
        return { status: 200, headers: {}, bodyBase64: bytesToBase64(utf8Encode(JSON.stringify({ Answer: [{ type: 1, data: '127.0.0.1' }] }))) };
      }
      if (req.url === 'http://127.0.0.1/AEH.14E01227A') {
        assert.equal(String(req.headers.Host || req.headers.host || ''), 'firmware.roku.com');
        return { status: 200, headers: { 'content-length': String(rawKernel.length), 'content-type': 'application/octet-stream' }, bodyBase64: bytesToBase64(rawKernel) };
      }
      return { status: 404, headers: {}, bodyBase64: '' };
    },
  };
  assert.deepEqual(await resolveHostDoh(tr, 'firmware.roku.com'), ['127.0.0.1']);
  const analysis = await downloadOfficialFirmware(tr, { buildNumber: 'AEH.14E01227A', minBytes: 0, expectedSha256: 'c9695c36848c47a35ea42b6150d14c8d5b82f553edd7deffc8201f0d9820b28b', log: () => {} });
  assert.equal(analysis.viaDoh, true); assert.equal(analysis.resolvedIp, '127.0.0.1');
  assert.equal(analysis.build, 'AEH.14E01227A'); assert.equal(analysis.formatOk, true);
  assert.equal(analysis.sha256, 'c9695c36848c47a35ea42b6150d14c8d5b82f553edd7deffc8201f0d9820b28b');
  assert.ok(calls.some((c) => c.url === 'http://127.0.0.1/AEH.14E01227A'));
  // SHA divergente falha fechado
  await assert.rejects(() => analyzeFirmwareBytes(rawKernel, { name: 'x', expectedSha256: '0'.repeat(64), log: () => {} }), /SHA-256|divergente|mismatch/i);
  // HTML/erro HTTP falha fechado no download
  const htmlTr = { async http() { return { status: 200, headers: { 'content-type': 'text/html' }, bodyBase64: bytesToBase64(utf8Encode('<html>not firmware</html>')) }; } };
  await assert.rejects(() => downloadOfficialFirmware(htmlTr, { buildNumber: 'AEH.14E01227A', preferDoh: false, minBytes: 0 }), /HTML|pequeno|small|download/i);

  const helper = read('studio/www/resources/roku161_root_orch3.arm');
  const helperMd5 = md5(helper);
  const device = { modelNumber: '3930BR', modelName: 'EXPRESS', osVersion: '16.1.4', softwareBuild: '1227', buildNumber: 'AEH.14E01227A', model: '3930BR' };
  const dr = derivePortalTargetFromAnalysis(analysis, { device, helperMd5, knownDoc: KERNELS });
  const known = KERNELS.targets.find((x) => x.id === ROKU161_TARGET_ID);
  for (const [k, v] of Object.entries(known.offsets)) assert.equal(dr.target.offsets[k], v, k);
  assert.equal(dr.target.root_chain.init_uts_ns, known.root_chain.init_uts_ns);
  assert.equal(dr.target.root_chain.task_comm_offset, known.root_chain.task_comm_offset);
  assert.equal(dr.target.root_chain.helper_md5, helperMd5);
  assert.equal(dr.target.unvalidated, true); assert.equal(dr.target.verified.length, 0);
  assert.equal(dr.readiness.ok, true); assert.equal(dr.readiness.validated, false);
  assert.ok(dr.readiness.warnings.includes('unvalidated_derived_target'));
  const c161 = dr.compare.find((x) => x.known_target === ROKU161_TARGET_ID);
  assert.equal(c161.exact_match, true, JSON.stringify(c161));
  // gate estrito NAO aceita alvo derivado; opt-in aceita e args completos saem do alvo
  assert.equal(matchRoku161Device(device, { targets: [dr.target] }).ok, false);
  assert.equal(matchRoku161Device(device, { targets: [dr.target] }).reason, 'unvalidated_target');
  assert.equal(matchRoku161Device(device, { targets: [dr.target] }, { acceptUnvalidated: true }).ok, true);
  const args = roku161RootArgs(dr.target);
  assert.equal(args.length, 15);
  assert.equal(args[5], '0x0'); // v_rq dinamico (nao usado no modo 15 args)
  assert.equal(args[9], known.offsets.init_task);
  assert.equal(args[10], known.offsets.task_fs);
  assert.equal(args[11], known.offsets.task_real_cred);
  assert.equal(args[12], known.offsets.task_cred);
  assert.equal(args[13], known.root_chain.task_comm_offset);
  assert.equal(args[14], '23230');
});

test('alvo derivado/nao validado: root fail-closed sem opt-in e com campos TODO; sonda/probe genérico continua', async () => {
  const base = cloneTarget();
  const derived = {
    ...base,
    id: '3930br-16.1.4.1227',
    unvalidated: true, _draft: true, _unverified: true, verified: [],
    root_chain: { ...base.root_chain, unvalidated: true, derived: true, v_rq: 'TODO' },
  };
  const device = { modelNumber: '3930BR', modelName: 'EXPRESS', osVersion: '16.1.4', softwareBuild: '1227', buildNumber: 'AEH.14E01227A' };
  const strict = matchRoku161Device(device, { targets: [derived] });
  assert.equal(strict.ok, false); assert.equal(strict.reason, 'unvalidated_target');
  assert.equal(validatePortalRootTarget(derived).ok, true);
  assert.equal(validatePortalRootTarget(derived).validated, false);
  const missing = JSON.parse(JSON.stringify(derived));
  missing.root_chain.task_comm_offset = 'TODO';
  assert.equal(validatePortalRootTarget(missing).ok, false);
  assert.ok(validatePortalRootTarget(missing).missing.includes('root_chain.task_comm_offset'));
  // runRoku161PortalRoot: sem opt-in, sem confirmacao ou com campo TODO -> falha antes de qualquer POST
  const transport = nodeTransport();
  const helperBytes = read('studio/www/resources/roku161_root_orch3.arm');
  for (const opts of [
    { derivedTarget: derived },
    { derivedTarget: derived, allowUnvalidated: true },
    { derivedTarget: missing, allowUnvalidated: true, confirmUnvalidated: true },
    { derivedTarget: { ...derived, build: 'AEH.04E00853A' }, allowUnvalidated: true, confirmUnvalidated: true },
  ]) {
    const res = await runRoku161PortalRoot(transport, {
      host: '127.0.0.1', portalPort: 1, password: pass, device, kernelsDoc: KERNELS, helperBytes,
      ...opts,
    });
    assert.equal(res.ok, false);
    assert.equal(res.root, false);
  }
  // derivacao sem init_uts_ns/task_comm fica com TODO explicito (nunca inventa valor)
  const fakeAnalysis = {
    format: 'synthetic', sha256: 'a'.repeat(64),
    main: {
      origin: 'synthetic', container: 'raw', base: '0xc0208000', raw_kernel_sha256: 'b'.repeat(64), raw_kernel_md5: 'c'.repeat(32),
      kernel_info: { version: '4.9.185-grsec' },
      analysis: {
        offsets: { ...base.offsets },
        superroot: { ...base.superroot, grsec_block: 0xc0765514, grsec_lock: 0xc0765564, flags: Object.fromEntries(Object.entries(base.superroot.flags).map(([k, v]) => [k, parseInt(v, 16)])) },
        portal: { init_uts_ns: 'TODO', task_comm_offset: 'TODO', todos: [{ field: 'init_uts_ns', why: 'x' }, { field: 'task_comm_offset', why: 'y' }] },
        todos: [],
      },
    },
  };
  const partial = derivePortalTargetFromAnalysis(fakeAnalysis, { device, helperMd5: md5(helperBytes) });
  assert.equal(partial.target.root_chain.init_uts_ns, 'TODO');
  assert.equal(partial.target.root_chain.task_comm_offset, 'TODO');
  assert.equal(partial.readiness.ok, false);
  assert.ok(partial.readiness.missing.includes('root_chain.init_uts_ns'));
  assert.ok(partial.readiness.missing.includes('root_chain.task_comm_offset'));
});


test('16.1 automatico: root -> superroot (12 flags via srpatch step --no-prim + probes) no mock + rollback em falha', async () => {
  const mock = await createMockRoku161();
  const target = cloneTarget({ root_chain: { ...cloneTarget().root_chain, root_port: mock.state.rootPort } });
  const device = { modelNumber: '3930BR', modelName: 'EXPRESS', osVersion: '16.1.4', softwareBuild: '1227', buildNumber: 'AEH.14E01227A' };
  const transport = nodeTransport();
  const helperBytes = read('studio/www/resources/roku161_root_orch3.arm');
  const srpatchBytes = read('apps/miragem-roku/bin/srpatch');
  try {
    const res = await runRoku161PortalRoot(transport, {
      host: '127.0.0.1', portalPort: mock.portalPort, password: pass, device, kernelsDoc: { targets: [target] },
      helperBytes, srpatchBytes,
    });
    assert.equal(res.ok, true, res.error);
    assert.equal(res.rootVerified, true); assert.equal(res.targetVerified, true);
    assert.ok(res.superroot, 'superroot result');
    assert.equal(res.superroot.ok, true, res.superroot.error);
    assert.equal(res.superroot.verified, true); assert.equal(res.superrootVerified, true);
    const pref = ['chroot_findtask','chroot_deny_unix','chroot_deny_mount','chroot_deny_shmat','chroot_deny_chroot','chroot_enforce_chdir','chroot_deny_chmod','chroot_deny_mknod','chroot_restrict_nice','chroot_deny_bad_rename','chroot_caps','chroot_deny_sysctl'];
    assert.deepEqual(res.superroot.applied, pref);
    assert.equal(res.superroot.lock, '1');
    assert.equal(res.superroot.probeResults.length, 10);
    assert.ok(res.superroot.probeResults.every((x) => x.ok), JSON.stringify(res.superroot.probeResults));
    assert.deepEqual(mock.state.srpatchSteps, pref);
    assert.equal(mock.state.srpatchProbe, true);
    const cmds = mock.state.rootCmds.join('\n');
    assert.ok(!/--dry\b/.test(cmds), 'nunca usar --dry');
    assert.ok(!/kread2|\/srpatch r\b/.test(cmds), 'nunca usar kread2');
    assert.ok(!/sroot_tool/.test(cmds), 'nunca usar sroot_tool sysctl');
    assert.ok(!/killall .*srpatch/.test(cmds), 'nao matar roles do srpatch');
    for (const flag of target.superroot.apply) assert.ok(cmds.includes(`srpatch step ${flag} --no-prim`), flag);
    // ZIP do root inclui s/e (srpatch + target.env) para o superroot automatico
    const first = mock.state.installs[0];
    const z = unzipSync(new Uint8Array(mock.state.files.get(first.suffix)));
    assert.ok(z.s && z.e && z.p && z.r);
    assert.match(utf8Decode(z.e), /^root_method=dev-portal-dcl-ghostlock$/m);
    assert.match(utf8Decode(z.e), /^init_uts_ns=/m);
  } finally { await mock.close(); }

  // Falha em um flag: rollback via srpatch w ... 1 e nao se declara verificado
  const mock2 = await createMockRoku161();
  mock2.state.failStep = 'chroot_deny_chmod';
  const target2 = cloneTarget({ root_chain: { ...cloneTarget().root_chain, root_port: mock2.state.rootPort } });
  try {
    const res2 = await runRoku161PortalRoot(transport, {
      host: '127.0.0.1', portalPort: mock2.portalPort, password: pass, device, kernelsDoc: { targets: [target2] },
      helperBytes, srpatchBytes,
    });
    assert.equal(res2.root, true); assert.equal(res2.ok, true);
    assert.ok(res2.superroot);
    assert.equal(res2.superroot.ok, false); assert.equal(res2.superroot.verified, false);
    assert.equal(res2.superrootVerified, false);
    assert.ok(res2.superroot.rollback && res2.superroot.rollback.restored.length > 0, JSON.stringify(res2.superroot.rollback));
    assert.equal(mock2.state.srpatchRestores, 1);
    assert.equal(mock2.state.srpatchWrites.length, 0, 'rollback nunca usa srpatch w 1 (side-effect GhostLock)');
    assert.match(res2.superroot.error, /chroot_deny_chmod|Superroot/i);
  } finally { await mock2.close(); }
});

test('persistencia automatica 16.1: bundle portal161 + hook NVRAM enable/disable no mock', async () => {
  const mock = await createMockRoku161();
  const target = cloneTarget({ root_chain: { ...cloneTarget().root_chain, root_port: mock.state.rootPort } });
  const transport = nodeTransport();
  const helperBytes = read('studio/www/resources/roku161_root_orch3.arm');
  const srpatchBytes = read('apps/miragem-roku/bin/srpatch');
  const appZip = read('apps/miragem-roku/dist/miragem-roku.zip');
  const handoffScript = read('studio/www/resources/roku161_handoff.sh');
  try {
    const res = await runRoku161Persistence(transport, {
      host: '127.0.0.1', rootPort: mock.state.rootPort, target, helperBytes, srpatchBytes,
      appZipBytes: appZip, handoffScript, action: 'enable',
    });
    assert.equal(res.ok, true, res.error);
    assert.equal(res.enabled, true);
    assert.equal(res.files > 30, true);
    assert.equal(mock.state.rpInstalls, 1);
    const cmds = mock.state.rootCmds.filter((c) => !c.includes('base64 -d >> /tmp/rp-bundle.zip')).join('\n');
    assert.ok(cmds.includes('/etc/init.d/S20nvram_sharedobject'));
    assert.ok(cmds.includes('/nvram/SharedObjectNumPages'));
    assert.ok(cmds.includes('RP_ENABLED'));
    assert.ok(!/update\.roku|mtd|bootloader/.test(cmds));
    const dis = await runRoku161Persistence(transport, { host: '127.0.0.1', rootPort: mock.state.rootPort, action: 'disable' });
    assert.equal(dis.ok, true, dis.error);
    assert.equal(dis.enabled, false);
    assert.equal(mock.state.rpDisables, 1);
  } finally { await mock.close(); }
});


test('4200X 16.1.4 v3 target: contrato, plist/offsets, helper v3, args 19 e gate fail-closed opt-in', () => {
  const t3 = KERNELS.targets.find((x) => x.id === ROKU161_V3_TARGET_ID);
  assert.ok(t3, 'target 4200x-16.1.4.1227');
  assert.equal(t3.ghostlock_version, 3);
  assert.equal(t3.experimental, true); assert.equal(t3.hidden, true); assert.equal(t3.unofficial, true);
  assert.equal(t3.root_method, ROKU161_ROOT_METHOD); assert.equal(t3.parsejson_uaf, 'patched');
  assert.equal(t3.os, '16.1.4.1227'); assert.equal(t3.build, '04H.14E01227A'); assert.equal(t3.build_suffix, '14E01227A');
  assert.equal(t3.kernel, '3.0.82-grsec'); assert.equal(t3.arch, 'armv7');
  assert.deepEqual(t3.model_ids, ['4200X']);
  assert.deepEqual(t3.verified, []);
  assert.deepEqual(t3.superroot.verified, []);
  assert.equal(t3.superroot.lock_optional, false);
  assert.equal(t3.plist_iov, 7); assert.equal(t3.plist_addr_off, 8); assert.equal(t3.plist_namelen, 32);
  const expectedOffsets = {
    _stext: '0xc0008000', init_cred: '0xc05130f8', tcp_wmem_data: '0xc052cd08', tcp_wmem_orig: '0xc04fdfd8',
    __per_cpu_offset: '0xc04fcb18', runqueues: '0xc002cc40', rq_curr: '0x464', rq_idle: '0x468',
    task_fs: '0x298', task_nsproxy: '0x2a4', task_real_cred: '0x31c', task_cred: '0x29c',
    init_task: '0xc04ff058', init_fs: '0xc0515ba0', init_nsproxy: '0xc0512f58',
    page_offset: '0xc0000000', task_size: '0xbf000000', thread_size: '0x2000',
  };
  assert.deepEqual(t3.offsets, expectedOffsets);
  assert.equal(t3.superroot.grsec_block, '0xc05c20c8'); assert.equal(t3.superroot.grsec_lock, '0xc05c2148');
  assert.equal(t3.superroot.flags.grsec_lock, '0x80'); assert.equal(t3.superroot.flags.romount_protect, '0xb0');
  assert.equal(t3.superroot.flags.chroot_deny_bad_rename, undefined);
  assert.equal(t3.superroot.apply.length, 11);
  assert.equal(t3.root_chain.impl, 'root_orch3_v3');
  assert.equal(t3.root_chain.helper, ROKU161_HELPER_V3);
  assert.equal(t3.root_chain.helper_md5, md5(read('studio/www/resources/' + ROKU161_HELPER_V3)));
  assert.equal(t3.root_chain.init_uts_ns, '0xc04ffcac');
  assert.equal(t3.root_chain.task_comm_offset, '0x1f0');
  assert.equal(t3.root_chain.v_rq, '0x0');
  assert.equal(t3.root_chain.root_port, 23230);
  assert.equal(t3.root_chain.unvalidated, true);
  assert.equal(validateDerivedTarget(t3).ok, true);
  const env = targetEnvFromTarget(t3);
  assert.match(env, /^ghostlock_version=3$/m);
  assert.match(env, /^plist_iov=7$/m);
  assert.match(env, /^plist_addr_off=8$/m);
  assert.match(env, /^plist_namelen=32$/m);
  assert.match(env, /^tcp_wmem_orig=0xc04fdfd8$/m);
  assert.match(env, /^root_method=dev-portal-dcl-ghostlock$/m);
  assert.match(env, /^parsejson_uaf=patched$/m);
  assert.match(env, /^helper=roku161_root_orch3_v3\.arm$/m);
  assert.match(env, /^init_uts_ns=0xc04ffcac$/m);
  assert.match(env, /^task_comm_offset=0x1f0$/m);
  assert.match(env, /^v_rq=0x0$/m);
  assert.equal(/^stamp_mode=/m.test(env), false);
  assert.equal(/^ghost_buf=/m.test(env), false);
  // helper ELF v3 + fonte estatico sem callback PC
  const helperV3 = read('studio/www/resources/' + ROKU161_HELPER_V3);
  assert.equal(helperV3.subarray(0, 4).toString('hex'), '7f454c46');
  assert.equal(helperV3.readUInt16LE(18), 40);
  assert.equal(verifyRoku161Helper(t3, helperV3), t3.root_chain.helper_md5);
  assert.throws(() => verifyRoku161Helper(t3, read('studio/www/resources/roku161_root_orch3.arm')));
  for (const needle of ['ROOTSHELL_READY', 'ORCH3 ghost3', '3.0.82-grsec', '04H.14E01227A']) {
    assert.ok(helperV3.includes(Buffer.from(needle)), needle);
  }
  assert.equal(helperV3.includes(Buffer.from('192.168.')), false);
  const src = read('exploit/roku161/root_orch3_v3.c').toString();
  for (const needle of ['/proc/version', '/etc/build-info', 'verify_kernel_build', 'ghost_dance_plist3', 'wmem_orig', 'v3_state', 'ROOTSHELL_READY', 'G_PLIST_IOV']) {
    assert.ok(src.includes(needle), needle);
  }
  assert.equal(/HOST_IP|connect\(/.test(src), false, 'sem callback PC');
  assert.equal(portalHelperName(t3), ROKU161_HELPER_V3);
  assert.equal(portalHelperName(cloneTarget()), 'roku161_root_orch3.arm');
  // args v3: 19 posicionais
  const args = roku161RootArgs(t3);
  assert.deepEqual(args, [
    '7', '8', '32', '0xc0512f58', '0xc05130f8', '0xc0515ba0', '0xc04ffcac', '0x0', '0xc002cc40',
    '0xc04fcb14', '0x464', '0xc04ff058', '0x298', '0x31c', '0x29c', '0x1f0', '23230',
    '3.0.82-grsec', '04H.14E01227A',
  ]);
  assert.deepEqual(roku161RootArgsV3(t3), args);
  // validacao fail-closed
  assert.equal(validatePortalRootTarget(t3).ok, true);
  assert.equal(validatePortalRootTarget(t3).validated, false);
  assert.ok(validatePortalRootTarget(t3).warnings.includes('unvalidated_derived_target'));
  const badHelper = JSON.parse(JSON.stringify(t3));
  badHelper.root_chain.helper = 'roku161_root_orch3.arm';
  assert.equal(validatePortalRootTarget(badHelper).ok, false);
  const badPlist = JSON.parse(JSON.stringify(t3)); badPlist.plist_namelen = 8;
  assert.equal(validateDerivedTarget(badPlist).ok, false);
  assert.equal(validatePortalRootTarget(badPlist).ok, false);
  const badMissing = JSON.parse(JSON.stringify(t3)); delete badMissing.root_chain.helper_md5;
  assert.equal(validatePortalRootTarget(badMissing).ok, false);
  // gate estrito bloqueia; opt-in aceita; routing expõe candidate
  const dev4200 = { modelNumber: '4200X', modelName: 'Roku 3', osVersion: '16.1.4', softwareVersion: '16.1.4', softwareBuild: '1227', buildNumber: '04H.14E01227A_@20261230', kernel: '3.0.82-grsec' };
  const strict = matchRoku161Device(dev4200, KERNELS);
  assert.equal(strict.ok, false); assert.ok(strict.reason.includes('unvalidated_target'), strict.reason);
  assert.equal(matchRoku161Device(dev4200, KERNELS, { acceptUnvalidated: true }).ok, true);
  const cand = matchPortalUnvalidatedCandidate(dev4200, KERNELS);
  assert.equal(cand.ok, true); assert.equal(cand.target.id, ROKU161_V3_TARGET_ID);
  const routing = evaluatePortalRouting(dev4200, KERNELS);
  assert.equal(routing.is161Plus, true); assert.equal(routing.parsejsonPatched, true);
  assert.equal(routing.portalRootValidated, false); assert.ok(routing.candidate);
  assert.equal(routing.candidate.id, ROKU161_V3_TARGET_ID);
  // Support do 4200X 16.1 não valida root sozinho (fail-closed)
  const sup = evaluateSupport({ summary: dev4200, kernelsDoc: KERNELS, targetsDoc: { targets: [] } });
  assert.equal(sup.parsejsonPatched, true); assert.equal(sup.portalRootValidated, false);
  assert.equal(sup.kind, 'portal-generic');
  assert.ok(sup.targetIds.includes(ROKU161_V3_TARGET_ID));
});

test('derivacao v3 sintetica: escolhe helper/plist v3, v_rq=0x0, readiness ok e args 19', () => {
  const t3 = KERNELS.targets.find((x) => x.id === ROKU161_V3_TARGET_ID);
  const offsNum = Object.fromEntries(Object.entries(t3.offsets).map(([k, v]) => [k, parseInt(v, 16)]));
  const flagsNum = Object.fromEntries(Object.entries(t3.superroot.flags).map(([k, v]) => [k, parseInt(v, 16)]));
  const fake = {
    format: 'synthetic', sha256: 'a'.repeat(64),
    main: {
      origin: 'synthetic', container: 'raw', base: '0xc0008000', raw_kernel_sha256: 'b'.repeat(64), raw_kernel_md5: 'c'.repeat(32),
      kernel_info: { version: '3.0.82-grsec', build_line: '#1 SMP PREEMPT Tue Apr 5 23:00:00 UTC 2011' },
      analysis: {
        offsets: { ...offsNum, plist_iov: 7, plist_addr_off: 8, plist_namelen: 32 },
        superroot: {
          method: t3.superroot.method, grsec_block: parseInt(t3.superroot.grsec_block, 16), grsec_lock: parseInt(t3.superroot.grsec_lock, 16),
          apply: t3.superroot.apply, left_enabled: t3.superroot.left_enabled, flags: flagsNum,
        },
        portal: { init_uts_ns: parseInt(t3.root_chain.init_uts_ns, 16), task_comm_offset: parseInt(t3.root_chain.task_comm_offset, 16), todos: [] },
        todos: [],
      },
    },
  };
  const device = { modelNumber: '4200X', modelName: 'Roku 3', osVersion: '16.1.4', softwareBuild: '1227', buildNumber: '04H.14E01227A', model: '4200X' };
  const md5v2 = '1'.repeat(32), md5v3 = '2'.repeat(32);
  const dr = derivePortalTargetFromAnalysis(fake, {
    device, helperMd5: md5v2, helperMd5ByVersion: { 2: md5v2, 3: md5v3 }, knownDoc: null,
    firmwareBuild: '04H.14E01227A', firmwareSha256: 'd'.repeat(64),
  });
  assert.equal(dr.target.ghostlock_version, 3);
  assert.equal(dr.target.root_chain.helper, ROKU161_HELPER_V3);
  assert.equal(dr.target.root_chain.impl, 'root_orch3_v3');
  assert.equal(dr.target.root_chain.helper_md5, md5v3);
  assert.equal(dr.target.root_chain.v_rq, '0x0');
  assert.equal(dr.target.plist_iov, 7); assert.equal(dr.target.plist_namelen, 32);
  assert.equal(dr.readiness.ok, true, JSON.stringify(dr.readiness));
  assert.equal(dr.readiness.validated, false);
  const args = roku161RootArgs(dr.target);
  assert.equal(args.length, 19);
  assert.equal(args[0], '7'); assert.equal(args[4], '0xc05130f8'); assert.equal(args[5], '0xc0515ba0'); assert.equal(args[17], '3.0.82-grsec'); assert.equal(args[18], '04H.14E01227A');
  // alvo portal derivado sem v_rq TODO: continua fail-closed na ausência de plist
  const bad = JSON.parse(JSON.stringify(fake)); delete bad.main.analysis.offsets.plist_namelen;
  const drBad = derivePortalTargetFromAnalysis(bad, { device, helperMd5ByVersion: { 2: md5v2, 3: md5v3 } });
  assert.equal(drBad.readiness.ok, false);
});

test('portal 16.1 v3 mock 4200X: opt-in fail-closed -> root_orch3_v3 -> superroot v3 -> handoff/persistencia', async () => {
  const mock = await createMockRoku161({ variant: 'v3' });
  const base = KERNELS.targets.find((x) => x.id === ROKU161_V3_TARGET_ID);
  const target = JSON.parse(JSON.stringify(base));
  target.root_chain.root_port = mock.state.rootPort;
  const kernelsDoc = { targets: [target] };
  const device = { modelNumber: '4200X', modelName: 'Roku 3', osVersion: '16.1.4', softwareVersion: '16.1.4', softwareBuild: '1227', buildNumber: '04H.14E01227A_@20261230', kernel: '3.0.82-grsec' };
  const helperBytes = read('studio/www/resources/' + ROKU161_HELPER_V3);
  const helperV2 = read('studio/www/resources/roku161_root_orch3.arm');
  const srpatchBytes = read('apps/miragem-roku/bin/srpatch');
  const appZip = read('studio/www/resources/miragem-roku.zip');
  const handoffScript = read('studio/www/resources/roku161_handoff.sh');
  const transport = nodeTransport();
  const logs = [];
  try {
    // sem opt-in ou com helper v2: falha fechado antes de qualquer POST
    const noOpt = await runRoku161PortalRoot(transport, { host: '127.0.0.1', portalPort: mock.portalPort, password: pass, device, kernelsDoc, helperBytes, srpatchBytes });
    assert.equal(noOpt.ok, false); assert.equal(mock.state.installs.length, 0);
    const wrongHelper = await runRoku161PortalRoot(transport, {
      host: '127.0.0.1', portalPort: mock.portalPort, password: pass, device, kernelsDoc, helperBytes: helperV2,
      srpatchBytes, allowUnvalidated: true, confirmUnvalidated: true,
    });
    assert.equal(wrongHelper.ok, false); assert.equal(mock.state.installs.length, 0);
    // opt-in explicito com alvo oculto 4200X 16.1 v3
    const res = await runRoku161PortalRoot(transport, {
      host: '127.0.0.1', portalPort: mock.portalPort, password: pass, device, kernelsDoc, helperBytes,
      srpatchBytes, applySuperroot: true, allowUnvalidated: true, confirmUnvalidated: true,
      onLog: (m, lv) => logs.push([lv, m]),
    });
    assert.equal(res.ok, true, res.error);
    assert.equal(res.root, true); assert.equal(res.rootVerified, true); assert.equal(res.targetVerified, true);
    assert.equal(res.unvalidated, true);
    assert.equal(mock.state.rootReady, true);
    assert.ok(mock.state.rootArgs.includes('/cgi-bin/pkgs/p ' + roku161RootArgs(target).join(' ')), mock.state.rootArgs);
    assert.equal(roku161RootArgs(target).length, 19);
    const first = mock.state.installs[0];
    const z = unzipSync(new Uint8Array(mock.state.files.get(first.suffix)));
    assert.ok(z.p && z.r && z.s && z.e);
    assert.equal(md5(Buffer.from(z.p)), target.root_chain.helper_md5);
    assert.match(utf8Decode(z.e), /^ghostlock_version=3$/m);
    assert.match(utf8Decode(z.e), /^plist_namelen=32$/m);
    // superroot v3: 11 flags via srpatch (sem chroot_deny_bad_rename), probes ok
    assert.ok(res.superroot, 'superroot result');
    assert.equal(res.superroot.ok, true, res.superroot.error);
    assert.equal(res.superroot.verified, true);
    assert.equal(res.superroot.applied.length, 11);
    assert.equal(res.superroot.applied.includes('chroot_deny_bad_rename'), false);
    assert.ok(res.superroot.probeResults.every((x) => x.ok), JSON.stringify(res.superroot.probeResults));
    assert.equal(res.superroot.lock, '1');
    const cmds = mock.state.rootCmds.join('\n');
    assert.equal(/--dry\b|kread2|\/srpatch r\b|sroot_tool/.test(cmds), false);
    // handoff bundle e execucao para alvo v3
    const bundle = buildRoku161HandoffZip({ appZipBytes: appZip, target, handoffScript });
    const bz = unzipSync(bundle);
    assert.match(utf8Decode(bz['target.env']), /^ghostlock_version=3$/m);
    assert.match(utf8Decode(bz['target.env']), /^plist_iov=7$/m);
    const hr = await runRoku161ManagerHandoff(transport, {
      host: '127.0.0.1', portalPort: mock.portalPort, password: pass, target,
      appZipBytes: appZip, handoffScript, rootPort: mock.state.rootPort, tempTags: res.tempTags,
      managerProbe: async () => ({ ok: true, data: { root: true, version: 'mock-v3' } }),
      onLog: (m, lv) => logs.push([lv, m]),
    });
    assert.equal(hr.ok, true, hr.error);
    assert.equal(mock.state.handoffRan, true);
    // persistencia v3: bundle inclui helper v3 + args 19 + target.env v3
    const pr = await runRoku161Persistence(transport, {
      host: '127.0.0.1', rootPort: mock.state.rootPort, target, helperBytes, srpatchBytes,
      appZipBytes: appZip, handoffScript, action: 'enable',
    });
    assert.equal(pr.ok, true, pr.error);
    assert.equal(pr.enabled, true);
    const rpz = unzipSync(new Uint8Array(Buffer.from(mock.state.rpB64, 'base64')));
    assert.equal(md5(Buffer.from(rpz['appx/root_orch3'])), target.root_chain.helper_md5);
    assert.equal(utf8Decode(rpz['MODE']).trim(), 'portal161');
    assert.equal(utf8Decode(rpz['appx/root_orch3.args']).trim().split(/\s+/).length, 19);
    assert.match(utf8Decode(rpz['appx/target.env']), /^ghostlock_version=3$/m);
    assert.match(utf8Decode(rpz['appx/target.env']), /^tcp_wmem_orig=0xc04fdfd8$/m);
    const dis = await runRoku161Persistence(transport, { host: '127.0.0.1', rootPort: mock.state.rootPort, action: 'disable' });
    assert.equal(dis.ok, true, dis.error);
    const logText = logs.map((x) => x.join(' ')).join('\n');
    assert.equal(logText.includes(pass), false);
  } finally { await mock.close(); }
});

test('16.1 ParseJSON patched: rota test-ZIP bloqueada e direcionada ao Studio Portal dev DCL', () => {
  const dev161 = { modelNumber: '4200X', modelName: 'Roku 3', osVersion: '16.1.4', softwareVersion: '16.1.4', softwareBuild: '1227', buildNumber: '04H.14E01227A' };
  const t3 = KERNELS.targets.find((x) => x.id === ROKU161_V3_TARGET_ID);
  const r161 = parsejsonTestZipRoute(dev161, t3);
  assert.equal(r161.allowed, false); assert.equal(r161.method, 'portal');
  assert.equal(r161.messageKey, 'autoportPayloadBlocked161');
  const devPre = { modelNumber: 'H536X', modelName: 'PTV24G5YR2CP', osVersion: '15.3.4', softwareBuild: '2402', buildNumber: 'DDG.34E02402A' };
  assert.equal(parsejsonTestZipRoute(devPre, null).allowed, true);
  const brs = read('apps/miragem-roku/components/MiragemScene.brs').toString();
  assert.ok(brs.includes('if isPatchedParseJsonTarget(kt) then return false'));
  const si = brs.indexOf('sub startParseJsonInstall');
  const start = brs.slice(si, brs.indexOf('dynPrepareParseJson()', si));
  assert.ok(start.includes('if p161 <> invalid then'), 'alvo patched desvia antes do ParseJSON');
  assert.ok(start.includes('if isOs161Plus(info) then'), 'OS 16.1+ desvia antes do ParseJSON');
  assert.ok(start.includes('Use o Miragem Studio -> Instalar -> Portal dev DCL'));
  assert.ok(brs.includes('m.installer.stage = "portal"'));
  const appSrc = read('studio/www/app.js').toString();
  assert.ok(appSrc.includes('parsejsonTestZipRoute'));
  assert.ok(appSrc.includes('autoportPayloadBlocked161'));
  assert.ok(appSrc.includes('parsejsonTestZipRoute(state.device?.summary || {}, target)'));
  for (const loc of ['pt-BR', 'en', 'es']) {
    setLocale(loc);
    assert.ok(hasKey('autoportPayloadBlocked161', loc));
    assert.ok(hasKey('r161UnvalidatedTag', loc));
  }
  setLocale('pt-BR');
});

test('firmware oficial 04H.14E01227A (Roku 3 16.1.4): analise real AImage/uImage/lzma 3.x e paridade alvo 4200x-16.1.4', { timeout: 120000 }, async (t) => {
  const p = process.env.MIRAGEM_FW_4200_161 || '/var/tmp/fw161/04H.14E01227A';
  if (!fs.existsSync(p)) { t.skip('firmware 04H.14E01227A local ausente'); return; }
  const bytes = new Uint8Array(fs.readFileSync(p));
  assert.equal(bytes.length, 49201664);
  const a = await analyzeFirmwareBytes(bytes, { name: '04H.14E01227A', expectedSha256: 'b8fd1bc8f9f95f7606c9637f4ab145cf457494943cd82646597fbf676879114e', log: () => {} });
  assert.equal(a.format, 'Roku AImage (imgARMcCprod)');
  assert.equal(a.main.kernel_info.version, '3.0.82-grsec');
  assert.equal(a.main.raw_kernel_sha256, '7658c7bca798b51cfe62e3398ff9fa767adba311ce190fc92fe65e213ae3fba4');
  assert.equal(a.main.kallsyms.format, 'linux-3.0-absolute');
  assert.equal(a.main.base, '0xc0008000');
  const t3 = KERNELS.targets.find((x) => x.id === ROKU161_V3_TARGET_ID);
  const offs = a.main.analysis.offsets;
  for (const [k, v] of Object.entries(t3.offsets)) assert.equal('0x' + (offs[k] >>> 0).toString(16), v, k);
  assert.equal(offs.plist_iov, 7); assert.equal(offs.plist_addr_off, 8); assert.equal(offs.plist_namelen, 32);
  assert.equal('0x' + (a.main.analysis.superroot.grsec_block >>> 0).toString(16), t3.superroot.grsec_block);
  assert.equal('0x' + (a.main.analysis.superroot.grsec_lock >>> 0).toString(16), t3.superroot.grsec_lock);
  assert.equal(a.main.analysis.portal.init_uts_ns, parseInt(t3.root_chain.init_uts_ns, 16));
  assert.equal(a.main.analysis.portal.task_comm_offset, parseInt(t3.root_chain.task_comm_offset, 16));
  assert.deepEqual(a.main.analysis.portal.todos, []);
  const helperV2 = read('studio/www/resources/roku161_root_orch3.arm');
  const helperV3 = read('studio/www/resources/' + ROKU161_HELPER_V3);
  const device = { modelNumber: '4200X', modelName: 'Roku 3', osVersion: '16.1.4', softwareBuild: '1227', buildNumber: '04H.14E01227A_@20261230', model: '4200X' };
  const dr = derivePortalTargetFromAnalysis(a, {
    device, helperMd5ByVersion: { 2: md5(helperV2), 3: md5(helperV3) }, knownDoc: KERNELS,
    firmwareBuild: '04H.14E01227A', firmwareSha256: a.sha256,
  });
  assert.equal(dr.target.id, ROKU161_V3_TARGET_ID);
  assert.equal(dr.target.ghostlock_version, 3);
  assert.equal(dr.target.root_chain.helper, ROKU161_HELPER_V3);
  assert.equal(dr.target.root_chain.helper_md5, t3.root_chain.helper_md5);
  assert.equal(dr.readiness.ok, true, JSON.stringify(dr.readiness));
  const cmp = dr.compare.find((x) => x.known_target === ROKU161_V3_TARGET_ID);
  assert.ok(cmp); assert.equal(cmp.exact_match, true, JSON.stringify(cmp));
  assert.equal(dr.compare.find((x) => x.known_target === '4200x-16.0.4.853').exact_match, false);
  assert.deepEqual(roku161RootArgs(dr.target), roku161RootArgs(t3));
});
