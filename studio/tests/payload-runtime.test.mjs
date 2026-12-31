import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { unzipSync } from 'fflate';
import {
  validateDerivedTarget, targetEnvFromTarget, parseTargetEnv, kernelsDocWithTarget,
  buildPatchedAppZip, sanitizeTestResult, testResultJson, buildTestResultMarkdown, buildTestResultIssueUrl,
} from '../www/core/payload.js';
import { KERNELS, STUDIO_DIR } from './helpers.mjs';

const BASE_ZIP = new Uint8Array(fs.readFileSync(path.join(STUDIO_DIR, 'www', 'resources', 'miragem-roku.zip')));
const dec = new TextDecoder();
const enc = new TextEncoder();

function newTarget() {
  const base = KERNELS.targets.find((x) => x.ghostlock_version === 2);
  const t = JSON.parse(JSON.stringify(base));
  t.id = 'teste-tv-15.3.4.9999';
  t.model = 'Test TV / Modelo X';
  t.os = '15.3.4.9999';
  t.build = 'DDG.34E09999A';
  t.build_suffix = '34E09999A';
  t.kernel = '4.9.118';
  t.arch = 'armv7';
  t.verified = [];
  t.superroot.flags.harden_ptrace = '0x60';
  return t;
}
function legacyTarget() {
  return JSON.parse(JSON.stringify(KERNELS.targets.find((x) => x.id === 'h536x-15.0.4.5537')));
}

test('payload: validacao bloqueia TODO/ausente/faixa/arch/grsec incoerente', () => {
  const ok = newTarget();
  assert.equal(validateDerivedTarget(ok).ok, true);
  assert.equal(validateDerivedTarget(ok).missing.length, 0);
  const cases = [];
  const a = newTarget(); a.offsets._stext = 'TODO'; cases.push(a);
  const b = newTarget(); delete b.offsets.task_cred; cases.push(b);
  const c = newTarget(); c.superroot.grsec_lock = '0x8091e575'; cases.push(c);
  const d = newTarget(); d.arch = 'x86_64'; cases.push(d);
  const e = newTarget(); e.offsets.thread_size = '0x3000'; cases.push(e);
  const f = newTarget(); f.os = 'TODO: confirmar na TV'; cases.push(f);
  const g = newTarget(); g._todos = [{ field: 'x', why: 'falhou' }]; cases.push(g);
  const h = newTarget(); h.superroot.flags = {}; cases.push(h);
  const v2missing = newTarget(); delete v2missing.offsets.ghost_buf; cases.push(v2missing);
  const v2ver1 = newTarget(); v2ver1.ghostlock_version = 1; cases.push(v2ver1);
  const legacyVer2 = legacyTarget(); legacyVer2.ghostlock_version = 2; cases.push(legacyVer2);
  const legacyV2Field = legacyTarget(); legacyV2Field.offsets.ghost_buf = '0x8088aa2c'; cases.push(legacyV2Field);
  const legacyNoVer = legacyTarget(); delete legacyNoVer.ghostlock_version; cases.push(legacyNoVer);
  const noModelIds = newTarget(); delete noModelIds.model_ids; cases.push(noModelIds);
  const genericModelIds = newTarget(); genericModelIds.model_ids = ['GENERIC']; cases.push(genericModelIds);
  const unaligned = newTarget(); unaligned.offsets.ghost_buf = '0x8088aa2d'; cases.push(unaligned);
  const badIov = newTarget(); badIov.stamp_iov = true; cases.push(badIov); // v2 exige classic
  const badShift = newTarget(); badShift.stamp_shift = 8; cases.push(badShift);
  const badShiftType = newTarget(); badShiftType.stamp_shift = '0'; cases.push(badShiftType);
  const badShiftV2 = newTarget(); badShiftV2.stamp_mode = 'v2'; badShiftV2.stamp_shift = 0; cases.push(badShiftV2);
  const badShiftLegacy = legacyTarget(); badShiftLegacy.stamp_shift = 0; cases.push(badShiftLegacy);
  const badShiftIov = newTarget(); badShiftIov.stamp_mode = 'classic'; badShiftIov.stamp_iov = true; badShiftIov.stamp_shift = 0; cases.push(badShiftIov);
  const badIovType = newTarget(); badIovType.stamp_iov = '1'; cases.push(badIovType);
  const legacyIov = legacyTarget(); legacyIov.stamp_iov = true; cases.push(legacyIov);
  for (const x of cases) { const v = validateDerivedTarget(x); assert.equal(v.ok, false, JSON.stringify(x).slice(0, 140)); assert.ok(v.missing.length > 0 || v.errors.length > 0); }
  assert.throws(() => targetEnvFromTarget(a), /incompleto|invalido/);
  assert.throws(() => buildPatchedAppZip({ baseZipBytes: BASE_ZIP, target: a, kernelsDoc: KERNELS }), /incompleto|invalido/);
  const tIov = JSON.parse(JSON.stringify(KERNELS.targets.find((x) => x.id === '3940x2-16.0.4.853')));
  tIov.stamp_iov = true;
  assert.equal(validateDerivedTarget(tIov).ok, true);
  assert.match(targetEnvFromTarget(tIov), /^stamp_iov=1$/m);
  const t3930Aeh = JSON.parse(JSON.stringify(KERNELS.targets.find((x) => x.id === '3930br-16.0.4.853')));
  assert.equal(validateDerivedTarget(t3930Aeh).ok, true);
  assert.match(targetEnvFromTarget(t3930Aeh), /^stamp_mode=classic$/m);
  assert.match(targetEnvFromTarget(t3930Aeh), /^stamp_shift=0$/m);
  assert.equal(/^stamp_iov=/m.test(targetEnvFromTarget(t3930Aeh)), false);
  const leg = legacyTarget();
  const lv = validateDerivedTarget(leg);
  assert.equal(lv.ok, true, lv.reason);
  assert.equal(validateDerivedTarget(leg).missing.length, 0);
});

test('payload v3 (GhostLock 3.0/plist): valida/gere target.env fail-closed e preserva v1/v2', () => {
  const v3base = () => JSON.parse(JSON.stringify(KERNELS.targets.find((x) => x.id === '4200x-16.0.4.853')));
  const ok = v3base();
  const ov = validateDerivedTarget(ok);
  assert.equal(ov.ok, true, ov.reason);
  assert.equal(ok.ghostlock_version, 3);
  assert.ok(ok.plist_iov === 7 && ok.plist_addr_off === 8 && ok.plist_namelen === 32);
  const env = targetEnvFromTarget(ok);
  assert.match(env, /^ghostlock_version=3$/m);
  assert.match(env, /^plist_iov=7$/m);
  assert.match(env, /^plist_addr_off=8$/m);
  assert.match(env, /^plist_namelen=32$/m);
  assert.match(env, /^tcp_wmem_orig=0xc04f3f30$/m);
  assert.match(env, /^init_task=0xc04f4fb8$/m);
  assert.equal(/^(stamp_mode|dance_mode|stamp_iov|stamp_shift|ghost_buf|panic_on_oops)=/m.test(env), false);
  const parsed = parseTargetEnv(env);
  assert.equal(parsed.ghostlock_version, '3');
  assert.equal(parsed.plist_iov, '7'); assert.equal(parsed.plist_addr_off, '8'); assert.equal(parsed.plist_namelen, '32');
  assert.equal(parsed.offsets.tcp_wmem_orig, '0xc04f3f30');
  assert.equal(parsed.offsets.ghost_buf, undefined);
  const cases = [];
  for (const k of ['plist_iov', 'plist_addr_off', 'plist_namelen']) { const x = v3base(); delete x[k]; cases.push(x); }
  for (const [k, v] of [['plist_iov', 9], ['plist_addr_off', 4], ['plist_addr_off', 17], ['plist_namelen', 8], ['plist_namelen', 64]]) {
    const x = v3base(); x[k] = v; cases.push(x);
  }
  { const x = v3base(); x.stamp_mode = 'classic'; cases.push(x); }
  { const x = v3base(); x.dance_mode = 'helper'; cases.push(x); }
  { const x = v3base(); x.stamp_shift = 0; cases.push(x); }
  { const x = v3base(); x.offsets.ghost_buf = '0xc0509030'; cases.push(x); }
  { const x = v3base(); x.offsets.panic_on_oops = '0xc0008000'; cases.push(x); }
  { const x = v3base(); delete x.offsets.tcp_wmem_orig; cases.push(x); }
  { const x = v3base(); x.offsets.tcp_wmem_orig = '0xc04f3f31'; cases.push(x); }
  { const x = v3base(); x.offsets._stext = 'TODO'; cases.push(x); }
  for (const x of cases) {
    const v = validateDerivedTarget(x);
    assert.equal(v.ok, false, JSON.stringify(x).slice(0, 160));
    assert.ok(v.missing.length > 0 || v.errors.length > 0);
    assert.throws(() => targetEnvFromTarget(x), /incompleto|invalido/);
  }
  const legV3 = legacyTarget(); legV3.ghostlock_version = 3;
  assert.equal(validateDerivedTarget(legV3).ok, false);
  // preserva v1 e v2
  for (const id of ['h536x-15.0.4.5537', 'h536x-15.3.4.2402', '3941x-16.0.4.853']) {
    const t = KERNELS.targets.find((x) => x.id === id);
    assert.equal(validateDerivedTarget(t).ok, true, id);
  }
  // ZIP derivado com v3
  const out = buildPatchedAppZip({ baseZipBytes: BASE_ZIP, target: v3base(), kernelsDoc: KERNELS, date: '2026-12-21' });
  const files = unzipSync(out.zipBytes);
  const zenv = parseTargetEnv(dec.decode(files['bin/target.env']));
  assert.equal(zenv.id, '4200x-16.0.4.853'); assert.equal(zenv.ghostlock_version, '3');
  assert.equal(zenv.plist_iov, '7'); assert.equal(zenv.offsets.tcp_wmem_orig, '0xc04f3f30');
  assert.equal(/^stamp_mode=/m.test(dec.decode(files['bin/target.env'])), false);
});

test('payload: target.env runtime completo e parser JS; kernelsDoc prepend/substitui sem mutar base', () => {
  const t = newTarget();
  const env = targetEnvFromTarget(t);
  const p = parseTargetEnv(env);
  assert.equal(p.format, '1');
  assert.equal(p.id, t.id); assert.equal(p.model, t.model); assert.equal(p.os, t.os); assert.equal(p.build, t.build);
  assert.equal(p.build_suffix, t.build_suffix); assert.equal(p.kernel, t.kernel); assert.equal(p.arch, t.arch);
  assert.equal(p.model_ids, 'H536X,PTV24G5YR2CP');
  assert.equal(p.model_numbers, 'H536X'); assert.equal(p.model_names, 'PTV24G5YR2CP'); assert.equal(p.hw_models, 'H000X');
  assert.equal(p.ghostlock_version, '2');
  assert.equal(p.supported, '1'); assert.equal(p.lock, t.superroot.grsec_lock);
  assert.equal(p.grsec_block, t.superroot.grsec_block); assert.equal(p.grsec_lock, t.superroot.grsec_lock);
  for (const k of Object.keys(t.offsets)) assert.equal(p.offsets[k], t.offsets[k], k);
  assert.equal(p.offsets.ghost_buf, t.offsets.ghost_buf);
  assert.equal(p.offsets.panic_on_oops, t.offsets.panic_on_oops);
  // legacy 15.0.4: target.env v1 explicito, sem os 5 campos v2
  const leg = legacyTarget();
  const lenv = targetEnvFromTarget(leg);
  const lp = parseTargetEnv(lenv);
  assert.equal(lp.id, 'h536x-15.0.4.5537');
  assert.equal(lp.model_ids, 'H536X,PTV24G5YR2CP');
  assert.equal(lp.model_numbers, 'H536X'); assert.equal(lp.model_names, 'PTV24G5YR2CP');
  assert.equal(lp.ghostlock_version, '1');
  assert.equal(lp.offsets.init_cred, '0x8092f2bc');
  for (const k of ['ghost_buf', 'init_task', 'init_fs', 'init_nsproxy', 'panic_on_oops']) {
    assert.equal(lp.offsets[k], undefined, 'legacy sem ' + k);
  }
  // default/latest do kernels.json = 15.3.4 e os seis alvos presentes
  assert.equal(KERNELS.default_target, 'h536x-15.3.4.2402');
  assert.deepEqual(KERNELS.targets.map((x) => x.id), ['h536x-15.0.4.5537', 'h536x-15.3.4.2402', '3940x2-16.0.4.853', '3930br-16.0.4.853', '4850x-16.0.4.853', '3941x-16.0.4.853', '3930br-16.1.4.1227', '4200x-16.0.4.853', '4200x-16.1.4.1227']);
  assert.equal(KERNELS.targets[0].ghostlock_version, 1);
  assert.equal(KERNELS.targets[1].ghostlock_version, 2);
  assert.equal(KERNELS.targets[2].ghostlock_version, 2);
  assert.equal(KERNELS.targets[3].ghostlock_version, 2);
  assert.equal(KERNELS.targets[3].stamp_shift, 0);
  assert.equal(KERNELS.targets[4].ghostlock_version, 2);
  assert.equal(KERNELS.targets[5].ghostlock_version, 2);
  assert.equal(KERNELS.targets[5].experimental, undefined);
  assert.equal(KERNELS.targets[6].experimental, true);
  assert.equal(KERNELS.targets[6].root_method, 'dev-portal-dcl-ghostlock');
  assert.equal(KERNELS.targets[6].parsejson_uaf, 'patched');
  assert.equal(KERNELS.targets[7].ghostlock_version, 3);
  assert.equal(KERNELS.targets[7].experimental, true);
  assert.equal(KERNELS.targets[8].ghostlock_version, 3);
  assert.equal(KERNELS.targets[8].root_method, 'dev-portal-dcl-ghostlock');
  assert.equal(KERNELS.targets[8].parsejson_uaf, 'patched');
  assert.equal(KERNELS.targets[8].experimental, true);
  assert.equal(p.flags.harden_ptrace, '0x60');
  assert.equal(p.flags.grsec_lock, t.superroot.flags.grsec_lock);
  assert.deepEqual(p.apply, t.superroot.apply);
  assert.deepEqual(p.left_enabled, t.superroot.left_enabled);
  const base = JSON.stringify(KERNELS);
  const doc = kernelsDocWithTarget(KERNELS, t, { date: '2026-12-21' });
  assert.equal(JSON.stringify(KERNELS), base, 'base kernelsDoc nao pode ser mutado');
  assert.equal(doc.schema, 1); assert.equal(doc.updated, '2026-12-21');
  assert.equal(doc.targets[0].id, t.id);
  assert.equal(doc.targets[0]._draft, undefined);
  assert.equal(doc.targets.some((x) => x.id === 'h536x-15.0.4.5537'), true);
  const again = kernelsDocWithTarget(doc, { ...t, model: 'Test TV v2' }, { date: '2026-12-22' });
  assert.equal(again.targets.filter((x) => x.id === t.id).length, 1);
  assert.equal(again.targets[0].model, 'Test TV v2');
});

test('payload: dance_mode helper serializado/parseado e validado; inline/ausente omite a linha', () => {
  // helper: emitido apos stamp_mode e preservado pelo parseTargetEnv (chave generica)
  const helper = { ...newTarget(), dance_mode: 'helper' };
  const envTxt = targetEnvFromTarget(helper);
  assert.match(envTxt, /^dance_mode=helper$/m);
  const smIdx = envTxt.indexOf('\nstamp_mode=');
  const dmIdx = envTxt.indexOf('\ndance_mode=');
  assert.ok(smIdx >= 0 && dmIdx > smIdx, 'dance_mode deve vir depois de stamp_mode');
  const parsed = parseTargetEnv(envTxt);
  assert.equal(parsed.dance_mode, 'helper');
  // absent/inline: nenhuma linha dance_mode no target.env
  assert.equal(/^dance_mode=/m.test(targetEnvFromTarget(newTarget())), false, 'default nao emite dance_mode');
  assert.equal(/^dance_mode=/m.test(targetEnvFromTarget({ ...newTarget(), dance_mode: 'inline' })), false, 'inline nao emite dance_mode');
  assert.equal(parseTargetEnv('format=1\ndance_mode=helper\n').dance_mode, 'helper');
  // validacao: valor invalido e helper no legacy v1 sao rejeitados
  assert.equal(validateDerivedTarget({ ...newTarget(), dance_mode: 'foo' }).ok, false);
  assert.equal(validateDerivedTarget({ ...legacyTarget(), dance_mode: 'helper' }).ok, false);
  assert.equal(validateDerivedTarget({ ...legacyTarget(), dance_mode: 'inline' }).ok, true, 'legacy+inline continua valido');
  const v1Helper = { ...newTarget(), ghostlock_version: 1, dance_mode: 'helper' };
  assert.equal(validateDerivedTarget(v1Helper).ok, false, 'helper em v1 nao-legacy rejeitado');
  // ZIP gerado de um alvo helper inclui dance_mode=helper em bin/target.env;
  // bin/target.env do ZIP base (alvo default) nao tem linha dance_mode
  const out = buildPatchedAppZip({ baseZipBytes: BASE_ZIP, target: helper, kernelsDoc: KERNELS, autoApplyRoot: true, date: '2026-12-21' });
  assert.match(dec.decode(unzipSync(out.zipBytes)['bin/target.env']), /^dance_mode=helper$/m);
  assert.equal(/^dance_mode=/m.test(dec.decode(unzipSync(BASE_ZIP)['bin/target.env'])), false);
});

test('payload: gera miragem-roku.zip em memoria com kernels.json/target.env/target.json/config autoApplyRoot e preserva o resto', () => {
  const t = newTarget();
  const out = buildPatchedAppZip({ baseZipBytes: BASE_ZIP, target: t, kernelsDoc: KERNELS, autoApplyRoot: true, date: '2026-12-21' });
  assert.ok(out.zipBytes.length > 1000000);
  assert.equal(out.size, out.zipBytes.length);
  assert.match(out.md5, /^[0-9a-f]{32}$/);
  assert.notEqual(out.md5, '08197f4163ed649a8458cc357fa841d1');
  const files = unzipSync(out.zipBytes);
  const baseFiles = unzipSync(BASE_ZIP);
  for (const must of ['manifest', 'components/MiragemScene.brs', 'source/main.brs', 'bin/gx_bind_soft', 'bin/srpatch', 'bin/sroot_tool', 'bin/sudo_absent_placeholder']) {
    if (must.endsWith('placeholder')) continue;
    assert.ok(files[must], 'zip contem ' + must);
  }
  assert.deepEqual(Array.from(files['manifest']), Array.from(baseFiles['manifest']), 'manifest do app base preservado');
  const doc = JSON.parse(dec.decode(files['bin/kernels.json']));
  assert.equal(doc.targets[0].id, t.id);
  assert.equal(doc.targets[0].superroot.flags.harden_ptrace, '0x60');
  const env = parseTargetEnv(dec.decode(files['bin/target.env']));
  assert.equal(env.id, t.id); assert.equal(env.ghostlock_version, '2'); assert.equal(env.offsets.init_cred, t.offsets.init_cred); assert.equal(env.offsets.ghost_buf, t.offsets.ghost_buf); assert.equal(env.flags.chroot_caps, t.superroot.flags.chroot_caps);
  const tj = JSON.parse(dec.decode(files['bin/target.json']));
  assert.equal(tj.id, t.id); assert.equal(tj.offsets._stext, t.offsets._stext);
  const cfg = JSON.parse(dec.decode(files['config.json']));
  assert.equal(cfg.autoApplyRoot, true); assert.equal(cfg.targetId, t.id);
  assert.ok(cfg.manager, 'config manager preservado'); assert.ok(cfg.store, 'config store preservado');
  // app base resource contem o app 1.2.10 com runtime-config e default H536X
  const baseManifest = dec.decode(baseFiles['manifest']);
  assert.match(baseManifest, /major_version=1/); assert.match(baseManifest, /minor_version=2/); assert.match(baseManifest, /build_version=12/);
  const baseEnv = parseTargetEnv(dec.decode(baseFiles['bin/target.env']));
  assert.equal(baseEnv.id, 'h536x-15.3.4.2402', 'default/latest do ZIP = 15.3.4');
  assert.equal(baseEnv.ghostlock_version, '2');
  assert.equal(baseEnv.offsets.init_cred, '0x8082a9fc');
  assert.equal(baseEnv.offsets.ghost_buf, '0x8088aa2c');
  assert.ok(Object.keys(baseEnv.flags).length >= 19);
  // por alvo: legacy v1 15.0.4 fica explicito em data/targets e nao herda campos v2
  const legEnvRaw = dec.decode(baseFiles['data/targets/h536x-15.0.4.5537.env']);
  const legEnv = parseTargetEnv(legEnvRaw);
  assert.equal(legEnv.model_ids, 'H536X,PTV24G5YR2CP');
  assert.equal(legEnv.model_numbers, 'H536X'); assert.equal(legEnv.model_names, 'PTV24G5YR2CP'); assert.equal(legEnv.hw_models, 'H000X');
  assert.equal(parseTargetEnv(dec.decode(baseFiles['bin/target.env'])).model_ids, 'H536X,PTV24G5YR2CP');
  assert.equal(legEnv.id, 'h536x-15.0.4.5537');
  assert.equal(legEnv.ghostlock_version, '1');
  assert.equal(legEnv.offsets.init_cred, '0x8092f2bc');
  assert.equal(legEnv.offsets.ghost_buf, undefined);
  assert.equal(/^(ghost_buf|init_task|init_fs|init_nsproxy|panic_on_oops)=/m.test(legEnvRaw), false);
  const v2EnvRaw = dec.decode(baseFiles['data/targets/h536x-15.3.4.2402.env']);
  assert.match(v2EnvRaw, /^ghostlock_version=2$/m);
  assert.match(v2EnvRaw, /^ghost_buf=0x8088aa2c$/m);
  assert.equal(parseTargetEnv(v2EnvRaw).id, 'h536x-15.3.4.2402');
  assert.equal(JSON.parse(dec.decode(baseFiles['data/targets/h536x-15.0.4.5537.json'])).ghostlock_version, 1);
  assert.equal(JSON.parse(dec.decode(baseFiles['data/targets/h536x-15.3.4.2402.json'])).ghostlock_version, 2);
  const baseCfg = JSON.parse(dec.decode(baseFiles['config.json']));
  assert.equal(baseCfg.autoApplyRoot, undefined, 'zip base nao auto-aplica root sem Studio');
});

test('test-result: sanitiza token/IP/MAC/serial, json/markdown/issue sem vazamentos', () => {
  const t = newTarget();
  const result = {
    schema: 1, kind: 'miragem-studio-test-result', result: 'success', studioVersion: '1.1.1', appVersion: '1.2.10',
    target: { ...t, offsets: t.offsets, superroot: t.superroot },
    device: { model: 'Test TV', modelNumber: 'X1', os: '15.0.4.9999', build: 'G1G.04E09999A' },
    payload: { name: `miragem-roku-payload-${t.id}.zip`, size: 2530000, md5: '0123456789abcdef0123456789abcdef', appVersion: '1.2.10' },
    checks: { root: true, manager: true, superroot: true, ssh: true },
    phases: [{ name: 'install_app', ok: true, at: '2026-12-21T12:00:00Z' }],
    log: [
      'ghp_SECRETTOKEN1234567890abcdefghijklmnop',
      'portal http://192.168.18.76:80/plugin_install',
      'mac aa:bb:cc:dd:ee:ff serial TESTSERIAL0001',
      'build G1G.04E09999A offsets OK',
    ],
    token: 'ghp_SECRETTOKEN1234567890abcdefghijklmnop', password: 'fixture-pass-123', serial: 'TESTSERIAL0001', host: '192.168.18.76',
  };
  const clean = sanitizeTestResult(result);
  assert.equal(clean.token, undefined); assert.equal(clean.password, undefined); assert.equal(clean.serial, undefined); assert.equal(clean.host, undefined);
  const json = testResultJson(result);
  for (const bad of ['ghp_SECRET', 'fixture-pass-123', 'TESTSERIAL0001', 'aa:bb:cc:dd:ee:ff', '192.168.18.76']) assert.equal(json.includes(bad), false, bad);
  assert.ok(json.includes('G1G.04E09999A'));
  assert.equal(JSON.parse(json).target.offsets._stext, '0x80100000');
  const md = buildTestResultMarkdown(result, { repo: 'teogabrielofc/miragem' });
  assert.match(md, /Teste de TV/); assert.match(md, /Test TV/); assert.match(md, /4\.9\.118/);
  assert.match(md, /0x80100000/); assert.match(md, /grsec_block/); assert.match(md, /Resultado:\*\* success/);
  for (const bad of ['ghp_SECRET', 'fixture-pass-123', 'TESTSERIAL0001', 'aa:bb:cc:dd:ee:ff', '192.168.18.76']) assert.equal(md.includes(bad), false, bad);
  const issue = buildTestResultIssueUrl(result, { repo: 'teogabrielofc/miragem' });
  assert.match(issue.title, /^\[Teste de TV\] Test TV \/ Modelo X · 4\.9\.118/);
  assert.match(issue.prefilledUrl, /^https:\/\/github\.com\/teogabrielofc\/miragem\/issues\/new\?title=/);
  assert.ok(issue.prefilledUrl.includes('labels=teste-de-tv%2Ckernel-port') || issue.prefilledUrl.includes('labels=teste-de-tv,kernel-port'));
  const big = buildTestResultIssueUrl({ ...result, log: Array(200).fill('x'.repeat(100)) }, { bodyLimit: 1000 });
  assert.equal(big.truncated, true);
  assert.ok(big.prefilledUrl.length < 5000);
});

test('runtime-config C/app: target_config parser, binarios usam CFG, after_root valida primitiva, app 1.2.10 autoApplyRoot', async () => {
  const hdr = fs.readFileSync(path.join(STUDIO_DIR, '..', 'exploit', 'parsejson', 'target_config.h'), 'utf8');
  assert.match(hdr, /tcfg_load\(/); assert.match(hdr, /tcfg_validate\(/); assert.match(hdr, /tcfg_matches_defaults\(/);
  assert.match(hdr, /0x8092f2bcu/); assert.match(hdr, /0x8091e574u/); assert.match(hdr, /grsec_block/); assert.match(hdr, /flag\./);
  const gxb = fs.readFileSync(path.join(STUDIO_DIR, '..', 'exploit', 'parsejson', 'gx_bind_local.c'), 'utf8');
  for (const k of ['CFG.per_cpu_offset', 'CFG.runqueues', 'CFG.rq_curr', 'CFG.rq_idle', 'CFG.task_fs', 'CFG.task_real_cred', 'CFG.task_cred', 'CFG.init_cred', 'CFG.tcp_wmem_data']) assert.ok(gxb.includes(k), k);
  assert.equal(gxb.includes('K_INIT_CRED'), false); assert.equal(gxb.includes('K_TCPWMEM_DATA'), false);
  const srp = fs.readFileSync(path.join(STUDIO_DIR, '..', 'exploit', 'parsejson', 'srpatch_soft.c'), 'utf8');
  assert.ok(srp.includes('CFG.tcp_wmem_data')); assert.ok(srp.includes('CFG.grsec_block')); assert.ok(srp.includes('CFG.grsec_lock')); assert.ok(srp.includes('init_feats'));
  const srt = fs.readFileSync(path.join(STUDIO_DIR, '..', 'exploit', 'parsejson', 'sroot_tool.c'), 'utf8');
  assert.ok(srt.includes('tcfg_load')); assert.ok(srt.includes('cfg.apply'));
  const after = fs.readFileSync(path.join(STUDIO_DIR, '..', 'tools', 'roku_after_root.sh'), 'utf8');
  assert.ok(after.includes('step grsec_lock --no-prim --allow-lock'));
  assert.equal(/step grsec_lock --allow-lock/.test(after), false, 'sem --no-prim nao pode (dobra GhostLock)');
  assert.ok(hdr.includes('has_lock')); assert.ok(hdr.includes('c->nflags > d.nflags')); assert.ok(hdr.includes('grsec_lock != grsec_block+flag.grsec_lock'));
  assert.ok(hdr.includes('ghostlock_version')); assert.ok(hdr.includes('GhostLock v2 nunca no alvo legacy 15.0.4'));
  // helper mode + fallback cpuinfo (PR 2b)
  assert.ok(gxb.includes('cpuinfo_count'));
  assert.ok(gxb.includes('CFG.dance_mode'));
  assert.ok(gxb.includes('helper-read'));
  assert.ok(gxb.includes('helper-write'));
  assert.ok(gxb.includes('readlink("/proc/self/exe"'));
  assert.equal(gxb.includes('/nvram/gx.log'), false);
  assert.equal(gxb.includes('0x2e46f000'), false);
  assert.ok(gxb.includes('CFG.use_v2 && CFG.ghostlock_version == 2'));
  assert.ok(srp.includes('CFG.use_v2 && CFG.ghostlock_version == 2'));
  assert.ok(gxb.includes('CFG.rq_idle == CFG.rq_curr + 4'), 'H536X le curr+idle em 1 corrida');
  assert.ok(gxb.includes('if (use_v2() && !classic_stamp())'), 'stamp v2 respeita stamp_mode (nao quebra CMA)');
  assert.ok(srp.includes('if (use_v2() && !classic_stamp())'), 'srpatch stamp v2 respeita stamp_mode');
  assert.equal(gxb.includes('access("/proc/CMA_threshold"'), false, 'nao decide stamp por access ao proc');
  const selfmd5 = fs.readFileSync(path.join(STUDIO_DIR, '..', 'exploit', 'parsejson', 'self_md5.h'), 'utf8');
  assert.ok(selfmd5.includes('self_md5_exe') && selfmd5.includes('smd5_final'));
  const compat = fs.readFileSync(path.join(STUDIO_DIR, '..', 'exploit', 'parsejson', 'sched_attr_compat.h'), 'utf8');
  assert.ok(compat.includes('struct sched_attr') && compat.includes('SYS_sched_setattr'), 'compat musl para sched_attr/syscalls');
  assert.ok(srp.includes('#ifndef __GLIBC__') && srp.includes('#include "sched_attr_compat.h"'), 'srpatch usa sched_attr_compat fora da glibc');
  const buildPy = fs.readFileSync(path.join(STUDIO_DIR, '..', 'tools', 'build_parsejson_app.py'), 'utf8');
  assert.ok(buildPy.includes('compile_srpatch_musl') && buildPy.includes('arm-linux-musleabi'), 'build compila srpatch musl via zig/MUSL_CC');
  assert.equal(buildPy.includes('("srpatch", "srpatch_soft.c")'), false, 'build nao recompila srpatch com glibc');
  for (const src of [gxb, srp]) {
    assert.ok(src.includes('while (!S->g_stamped) { }'), 'classic espera o stamp em spin puro (timeout ~3s do futex)');
    assert.ok(src.includes('while (!S->g_stamped && spins++ < 200000) usleep(50);'), 'caminho CMA/v2 preserva espera original');
    for (const bad of ['SIGKILL', 'stop_roles', '50000000UL', 'polls++']) assert.equal(src.includes(bad), false, 'classic sem polling/kill perigoso: ' + bad);
    assert.ok(src.includes('#include "self_md5.h"'), 'binario loga md5 proprio');
    assert.ok(src.includes('MIRAGEM_BUILD_REV'), 'rev de build no log');
    assert.ok(src.includes('bin_md5=%s'), 'log de startup com md5 do executavel');
    assert.ok(src.includes('"version"') && src.includes('"--version"'));
    assert.ok(src.includes('syscall(__NR_clock_gettime, CLOCK_MONOTONIC, &kts)'), 'classic usa timespec 32-bit compativel com futex do kernel 4.9');
    assert.ok(src.includes('clock_gettime(CLOCK_MONOTONIC,&ts); ts.tv_sec += 3;'), 'caminho CMA/v2 preserva timeout original');
    assert.ok(src.includes('pin_role_best') && src.includes('pin_checked'), 'pin com fallback/log de erro');
  }
  assert.ok(srp.includes('pin_checked(0, "main")') && gxb.includes('pin_checked(0, "main")'));
  assert.ok(srp.includes('logline("start rev=%s bin_md5=%s'), 'srpatch grava rev/md5 no sr_log');
  assert.ok(gxb.includes('[ghost] no stamp'), 'diagnostico de timeout do stamp');
  assert.ok(srt.includes('!tcfg_matches_defaults(&cfg)'), 'H536X usa ordem antiga default_flags');
  const brs = fs.readFileSync(path.join(STUDIO_DIR, '..', 'apps', 'miragem-roku', 'components', 'MiragemScene.brs'), 'utf8');
  assert.ok(brs.includes('m.appVersion = "1.2.12"')); assert.ok(brs.includes('autoApplyRoot')); assert.ok(brs.includes('startParseJsonInstall()'));
  assert.ok(brs.includes('targetGhostlockOk')); assert.ok(brs.includes('isV2GhostlockTarget')); assert.ok(brs.includes('hasAnyV2Offset'));
  assert.ok(brs.includes('lines.Push("stamp_mode=" + sm)'), 'targetEnvText grava stamp_mode explicito');
  assert.ok(brs.includes('lines.Push("stamp_iov=1")'), 'targetEnvText grava stamp_iov para classic iovstack');
  assert.ok(brs.includes('lines.Push("stamp_shift="'), 'targetEnvText grava stamp_shift');
  assert.ok(brs.includes('quietTicks'), 'instalador tem janela quieta para AEH stamp_shift=0');
  assert.ok(brs.includes('m.installer.quietTicks = 100'), 'quietTicks=100 no GhostLock AEH');
  assert.ok(hdr.includes('stamp_iov')); assert.ok(gxb.includes('CFG.stamp_iov') && srp.includes('CFG.stamp_iov'));
  assert.ok(brs.includes('ghostlock_version='));
  assert.ok(brs.includes('function targetEnvText(kt as Object) as String'));
  assert.ok(brs.includes('if ver = 2 then keys.Push("ghost_buf")'), 'targetEnvText so inclui os 5 campos v2 no alvo v2');
  assert.ok(brs.includes('if hasAnyV2Offset(kt) then return false'), 'legacy 15.0.4 recusa campos v2');
  assert.ok(brs.includes('if not v2OffsetsPresent(kt) then return false'), 'v2 15.3.4 exige os 5 campos v2');
  assert.ok(brs.includes('if isLegacyH536xIdentity(kt) then return false'), 'identidade legacy nao pode virar v2');
  assert.ok(brs.includes('LEGACY_ENV_BAD')); assert.ok(brs.includes('TARGET_ENV_OK'));
  // zip base tem binarios recompilados e config runtime; default/latest = 15.3.4 v2
  const z = unzipSync(BASE_ZIP);
  assert.ok(z['bin/gx_bind_soft'] && z['bin/srpatch'] && z['bin/sroot_tool'] && z['bin/target.env'] && z['bin/target.json']);
  {
    const { md5: md5fn } = await import('../www/core/bytes.js');
    const REVS = { gx_bind_soft: '2026-12-26-helper-dances+3930br', srpatch: '2026-12-24-classic-spin+diag1' };
    for (const name of ['gx_bind_soft', 'srpatch']) {
      const onDisk = fs.readFileSync(path.join(STUDIO_DIR, '..', 'apps', 'miragem-roku', 'bin', name));
      assert.equal(md5fn(z['bin/' + name]), md5fn(onDisk), 'ZIP embutido sincronizado com bin/' + name);
      assert.ok(Buffer.from(z['bin/' + name]).includes(Buffer.from(REVS[name])), 'binario novo com rev no ZIP: ' + name);
    }
    assert.ok(Buffer.from(z['bin/srpatch']).includes(Buffer.from('musl')), 'srpatch musl no ZIP');
  }
  assert.ok(z['bin/kernels.json'] && z['data/targets/h536x-15.0.4.5537.env'] && z['data/targets/h536x-15.3.4.2402.env'] && z['data/targets/3940x2-16.0.4.853.env'] && z['data/targets/3940x2-16.0.4.853.json'] && z['data/targets/3930br-16.0.4.853.env'] && z['data/targets/3930br-16.0.4.853.json'] && z['data/targets/4850x-16.0.4.853.env'] && z['data/targets/4850x-16.0.4.853.json'] && z['data/targets/3941x-16.0.4.853.env'] && z['data/targets/3941x-16.0.4.853.json'] && z['data/targets/4200x-16.0.4.853.env'] && z['data/targets/4200x-16.0.4.853.json'] && z['data/targets/4200x-16.1.4.1227.env'] && z['data/targets/4200x-16.1.4.1227.json']);
  assert.equal(z['data/targets/3930br-15.3.4.2402.env'], undefined);
  assert.equal(z['data/targets/3930br-15.3.4.2402.json'], undefined);
  assert.ok(dec.decode(z['bin/kernels.json']).includes('"model_ids"'));
  assert.ok(dec.decode(z['targets.json']).includes('"model_ids"'));
  const envTxt = dec.decode(z['bin/target.env']);
  assert.ok(envTxt.includes('id=h536x-15.3.4.2402')); assert.ok(envTxt.includes('ghostlock_version=2')); assert.ok(envTxt.includes('stamp_mode=v2'));
  assert.ok(envTxt.includes('grsec_block=0x8081d50c')); assert.ok(envTxt.includes('task_cred=0x500')); assert.ok(envTxt.includes('flag.grsec_lock=0x5c'));
  assert.ok(envTxt.includes('ghost_buf=0x8088aa2c'));
  const legTxt = dec.decode(z['data/targets/h536x-15.0.4.5537.env']);
  assert.ok(legTxt.includes('id=h536x-15.0.4.5537')); assert.ok(legTxt.includes('ghostlock_version=1'));
  assert.ok(legTxt.includes('grsec_block=0x8091e518')); assert.ok(legTxt.includes('task_cred=0x510'));
  assert.equal(/^ghost_buf=/m.test(legTxt), false);
  assert.equal(/^stamp_mode=/m.test(legTxt), false);
  const t3940Txt = dec.decode(z['data/targets/3940x2-16.0.4.853.env']);
  assert.ok(t3940Txt.includes('id=3940x2-16.0.4.853') && t3940Txt.includes('stamp_mode=classic'));
  assert.equal(/^stamp_iov=/m.test(t3940Txt), false);
  const t3930AehTxt = dec.decode(z['data/targets/3930br-16.0.4.853.env']);
  assert.ok(t3930AehTxt.includes('id=3930br-16.0.4.853') && t3930AehTxt.includes('stamp_mode=classic') && t3930AehTxt.includes('stamp_shift=0'));
  assert.equal(/^stamp_iov=/m.test(t3930AehTxt), false);
  const t4850Txt = dec.decode(z['data/targets/4850x-16.0.4.853.env']);
  assert.ok(t4850Txt.includes('id=4850x-16.0.4.853') && t4850Txt.includes('stamp_mode=classic') && t4850Txt.includes('dance_mode=helper') && t4850Txt.includes('lock_optional=0'));
  const t3941Txt = dec.decode(z['data/targets/3941x-16.0.4.853.env']);
  assert.ok(t3941Txt.includes('id=3941x-16.0.4.853') && t3941Txt.includes('stamp_mode=classic') && t3941Txt.includes('dance_mode=helper') && t3941Txt.includes('lock_optional=0'));
  assert.ok(t3941Txt.includes('model=Roku Express 4K+ 3941X (Marlin)') && t3941Txt.includes('model_ids=3941X') && t3941Txt.includes('model_numbers=3941X') && t3941Txt.includes('model_names=ROKU EXPRESS 4K+'));
  assert.ok(t3941Txt.includes('build=CRH.04E00853A') && t3941Txt.includes('_stext=0xc02081c0') && t3941Txt.includes('ghost_buf=0xc07c3b90'));
  const t3941Json = JSON.parse(dec.decode(z['data/targets/3941x-16.0.4.853.json']));
  assert.equal(t3941Json.experimental, undefined);
  assert.deepEqual(t3941Json.verified, ['read', 'root', 'chroot-escape', 'superroot']);
  assert.deepEqual(t3941Json.superroot.verified, ['mount', 'proc', 'dmesg', 'chmod', 'mknod', 'unix', 'shmat', 'sysctl']);
  const t4200Txt = dec.decode(z['data/targets/4200x-16.0.4.853.env']);
  assert.ok(t4200Txt.includes('id=4200x-16.0.4.853') && t4200Txt.includes('ghostlock_version=3'));
  assert.ok(t4200Txt.includes('plist_iov=7') && t4200Txt.includes('tcp_wmem_orig=0xc04f3f30'));
  assert.equal(/^stamp_mode=/m.test(t4200Txt), false);
  const t4200Json = JSON.parse(dec.decode(z['data/targets/4200x-16.0.4.853.json']));
  assert.equal(t4200Json.ghostlock_version, 3);
  assert.deepEqual(t4200Json.verified, []);
  assert.deepEqual(t4200Json.superroot.verified, []);
  const binAfter = dec.decode(z['bin/after_root.sh']);
  assert.ok(binAfter.includes('step grsec_lock --no-prim --allow-lock'));
  assert.equal(/step grsec_lock --allow-lock/.test(binAfter), false);
  assert.ok(binAfter.includes('SUPERROOT FAIL') && binAfter.includes('superroot=$srword'), 'after_root exige superroot ok para DONE/install.done');
  // H536X legacy validado (1.2.0): arquivos embutidos e selecao no app
  for (const [name, md5] of [['gx_bind_soft','99f5bbc5174afe917fd04425ad389003'],['srpatch','68fb42c4f8d10097e0bae69b3c221862'],['sroot_tool','8fe1ddc5b90b1c0375a2f1976ade05f4']]) {
    assert.ok(z['bin/legacy_h536x/' + name], 'legacy ' + name);
    const { md5: md5fn } = await import('../www/core/bytes.js');
    assert.equal(md5fn(z['bin/legacy_h536x/' + name]), md5, 'legacy md5 ' + name);
  }
  const legAfter = dec.decode(z['bin/legacy_h536x/after_root.sh']);
  assert.ok(legAfter.includes('step grsec_lock --no-prim --allow-lock'));
  assert.ok(brs.includes('isLegacyH536xTarget')); assert.ok(brs.includes('legacyPayloadCmd')); assert.ok(brs.includes('pkg:/bin/legacy_h536x'));
  assert.ok(brs.includes('if writeSelectedTargetFiles(kt) then'));
  assert.equal(brs.includes('if not isLegacyH536xTarget(kt) then\n        if writeSelectedTargetFiles(kt)'), false, 'legacy tambem precisa gravar target.env v1');
});
