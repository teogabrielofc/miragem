import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { unzipSync } from 'fflate';
import { STUDIO_DIR } from './helpers.mjs';
import {
  AOC_EXPLOIT_METHOD, validateAocRegistry, validateAocTarget,
  matchAocTarget, matchAocTargets, aocGhostlockForbidden,
} from '../www/core/aoc.js';

const REPO = path.resolve(STUDIO_DIR, '..');
const read = (p) => fs.readFileSync(path.join(REPO, p), 'utf8');
const readJson = (p) => JSON.parse(read(p));

const DOC = readJson('aoc_targets.json');
const KERNELS = readJson('kernels.json');

test('AOC 8300X: registro experimental/hidden separado do catalogo GhostLock', () => {
  const v = validateAocRegistry(DOC, KERNELS);
  assert.equal(v.ok, true, v.errors.join('; '));
  assert.equal(DOC.status, 'experimental-unofficial');
  assert.equal(DOC.hardware_validated_by_miragem, false);
  assert.equal(DOC.exploit_method, AOC_EXPLOIT_METHOD);
  assert.equal(DOC.targets.length, 2);
  const byId = Object.fromEntries(DOC.targets.map((t) => [t.id, t]));
  const t8308 = byId['aoc8308x-16.0.4.853'];
  const t8309 = byId['aoc8309x-15.3.4.2402'];
  assert.ok(t8308 && t8309);
  assert.deepEqual(t8308.model_numbers, ['8308X']);
  assert.deepEqual(t8308.model_names, ['32S5195']);
  assert.deepEqual(t8308.model_ids, ['8308X', '32S5195']);
  assert.equal(t8308.os, '16.0.4.853');
  assert.equal(t8308.build, 'AGH.04E00853A');
  assert.equal(t8308.kernel, '3.10.108-grsec-rt122');
  assert.equal(t8308.kernel_build, 'Sun Oct 25 05:12:40 UTC 2026');
  assert.deepEqual(t8309.model_numbers, ['8309X']);
  assert.deepEqual(t8309.model_names, ['43S5195']);
  assert.deepEqual(t8309.model_ids, ['8309X', '43S5195']);
  assert.equal(t8309.os, '15.3.4.2402');
  assert.equal(t8309.build, 'AGG.34E02402A');
  assert.equal(t8309.kernel, '3.10.108-grsec-rt122');
  assert.equal(t8309.kernel_build, 'Thu Jun 25 21:06:41 UTC 2026');
  for (const t of DOC.targets) {
    assert.equal(t.exploit_method, 'dev-system-spi');
    assert.equal(t.experimental, true);
    assert.equal(t.hidden, true);
    assert.equal(t.unofficial, true);
    assert.equal(t.hardware_validated_by_miragem, false);
    assert.deepEqual(t.verified, []);
    assert.equal(t.ghostlock_version, undefined);
    assert.equal(t.superroot, undefined);
    assert.equal(t.offsets.modprobe_path, '0xc03f7f3c');
    assert.equal(t.offsets.grsec_lock, '0xc043d240');
    assert.equal(aocGhostlockForbidden(t), true);
    assert.equal(validateAocTarget(t).ok, true);
  }
  // GhostLock v1/v2/v3 e o catalogo normal continuam intocados (9 alvos, 6 normais).
  assert.deepEqual(KERNELS.targets.map((t) => t.id), [
    'h536x-15.0.4.5537', 'h536x-15.3.4.2402', '3940x2-16.0.4.853',
    '3930br-16.0.4.853', '4850x-16.0.4.853', '3941x-16.0.4.853', '3930br-16.1.4.1227',
    '4200x-16.0.4.853', '4200x-16.1.4.1227',
  ]);
  assert.equal(KERNELS.targets.some((t) => /aoc|830[89]x/i.test(String(t.id) + ' ' + String(t.build))), false);
  assert.equal(KERNELS.targets.some((t) => /3\.10\.108/.test(String(t.kernel || ''))), false);
  // metadados do patch (env/json) tambem marcados como nao validados pelo Miragem
  for (const f of ['exploit/aoc8300x/targets/aoc8308x-16.0.4.853.json', 'exploit/aoc8300x/targets/aoc8309x-15.3.4.2402.json']) {
    const j = readJson(f);
    assert.equal(j.exploit, 'dev-system-spi');
    assert.equal(j.experimental, true);
    assert.equal(j.hidden, true);
    assert.equal(j.hardware_validated_by_miragem, false);
    assert.deepEqual(j.verified, []);
    assert.ok(j.sender_reported_verified.length > 0);
    assert.equal(j.ghostlock_version, undefined);
    assert.equal(validateAocTarget({ ...j, exploit_method: j.exploit_method, model_numbers: j.model_numbers, model_names: j.model_names, offsets: j.offsets, build_suffix: j.build_suffix, kernel_build: j.kernel_build, gate: j.gate }).ok, true);
  }
  // Studio/web resources sincronizados
  assert.deepEqual(readJson('studio/www/resources/aoc_targets.json'), DOC);
  // docs e README do exploit deixam o status experimental explicito
  const doc = read('docs/AOC-8300X-3.10.108.md');
  assert.match(doc, /EXPERIMENTAL/);
  assert.match(doc, /NÃO VALIDADO EM HARDWARE PELA EQUIPE MIRAGEM/);
  assert.match(doc, /SYS_IOCTL_MAGIC/);
  assert.match(doc, /dev-system-spi/);
  assert.match(doc, /Nunca usar GhostLock/);
  const er = read('exploit/aoc8300x/README.md');
  assert.match(er, /EXPERIMENTAL/);
  assert.match(er, /NÃO OFICIAL/);
  assert.match(er, /aoc_targets\.json/);
});

test('AOC 8300X: matching fail-closed por modelo+build completa+kernel build (colisao de sufixo)', () => {
  const t8308 = DOC.targets.find((t) => t.id === 'aoc8308x-16.0.4.853');
  const t8309 = DOC.targets.find((t) => t.id === 'aoc8309x-15.3.4.2402');
  const k8308 = 'Linux version 3.10.108-grsec-rt122 (builder@host) #1 SMP PREEMPT Sun Oct 25 05:12:40 UTC 2026 armv7l';
  const k8309 = 'Linux version 3.10.108-grsec-rt122 (builder@host) #1 SMP PREEMPT Thu Jun 25 21:06:41 UTC 2026 armv7l';
  const d8308 = { modelNumber: '8308X', modelName: '32S5195', buildInfo: 'AGH.04E00853A_@20261028_01:54', kernelVersion: k8308, arch: 'armv7' };
  const d8309 = { modelNumber: '8309X', modelName: '43S5195', buildInfo: 'AGG.34E02402A_@20260822_19:00', kernelVersion: k8309, arch: 'armv7' };
  assert.deepEqual(matchAocTargets(d8308, DOC).map((t) => t.id), ['aoc8308x-16.0.4.853']);
  assert.deepEqual(matchAocTargets(d8309, DOC).map((t) => t.id), ['aoc8309x-15.3.4.2402']);
  assert.equal(matchAocTarget(d8308, t8308), true);
  assert.equal(matchAocTarget(d8309, t8309), true);
  // colisao de sufixo 04E00853A: builds GhostLock E4H/AEH/G6H/CRH nunca casam AOC
  for (const pre of ['E4H', 'AEH', 'G6H', 'CRH']) {
    assert.equal(matchAocTarget({ ...d8308, buildInfo: `${pre}.04E00853A_@20261028_02:10` }, t8308), false, pre);
  }
  // somente sufixo/OS/buildNumber nao basta
  assert.equal(matchAocTarget({ ...d8308, buildInfo: '04E00853A' }, t8308), false);
  assert.equal(matchAocTarget({ ...d8308, buildInfo: 'AGH.04E00853A2' }, t8308), false);
  // modelo errado ou apenas 8000X generico nao casa
  assert.equal(matchAocTarget({ ...d8308, modelName: '43S5195' }, t8308), false);
  assert.equal(matchAocTarget({ ...d8308, modelNumber: '8000X', modelName: '32S5195' }, t8308), false);
  assert.equal(matchAocTarget({ ...d8308, modelNumber: '', modelName: '' }, t8308), false);
  // kernel/data de build errados nao casam
  assert.equal(matchAocTarget({ ...d8308, kernelVersion: k8309 }, t8308), false);
  assert.equal(matchAocTarget({ ...d8308, kernelVersion: 'Linux version 3.10.108-grsec-rt122 ... Sun Oct 25 05:12:40 UTC 2027' }, t8308), false);
  assert.equal(matchAocTarget({ ...d8308, arch: 'aarch64' }, t8308), false);
  // AOC com ghostlock_version ou superroot e rejeitado pelo validador
  assert.equal(validateAocTarget({ ...t8308, ghostlock_version: 2 }).ok, false);
  assert.equal(validateAocTarget({ ...t8308, superroot: { grsec_block: '0xc043d1d0', grsec_lock: '0xc043d240', flags: {}, apply: [] } }).ok, false);
  assert.equal(validateAocTarget({ ...t8308, exploit_method: 'ghostlock-u32-write' }).ok, false);
  assert.equal(validateAocTarget({ ...t8308, experimental: false }).ok, false);
  assert.equal(validateAocTarget({ ...t8308, hardware_validated_by_miragem: true }).ok, false);
  // registro rejeita id AOC dentro de kernels.json
  const badKernels = { targets: [...KERNELS.targets, { id: t8308.id, ghostlock_version: 2 }] };
  assert.equal(validateAocRegistry(DOC, badKernels).ok, false);
});

test('AOC 8300X: app ZIP local (quando presente) empacota assets/binarios em data/aoc8300x sem tocar bin/*', (t) => {
  const zipPath = path.join(REPO, 'apps/miragem-roku/dist/miragem-roku.zip');
  if (!fs.existsSync(zipPath)) {
    t.skip('apps/miragem-roku/dist/miragem-roku.zip ausente (rode build_parsejson_app.py --no-compile)');
    return;
  }
  const files = unzipSync(new Uint8Array(fs.readFileSync(zipPath)));
  const dec = new TextDecoder();
  for (const f of [
    'data/aoc8300x/aoc_targets.json', 'data/aoc8300x/AOC-8300X-3.10.108.md',
    'data/aoc8300x/README.md', 'data/aoc8300x/aocroot.c', 'data/aoc8300x/aoc_target.h',
    'data/aoc8300x/aoc_poc.h', 'data/aoc8300x/boot.sh', 'data/aoc8300x/x.sh',
    'data/aoc8300x/u501_put.py', 'data/aoc8300x/u501_exec.py',
    'data/aoc8300x/aocroot', 'data/aoc8300x/trig', 'data/aoc8300x/sysr',
    'data/aoc8300x/sysw', 'data/aoc8300x/zero_grsec',
    'data/aoc8300x/targets/aoc8308x-16.0.4.853.json',
    'data/aoc8300x/targets/aoc8309x-15.3.4.2402.env',
  ]) {
    assert.ok(files[f] && files[f].length > 0, 'zip contem ' + f);
  }
  assert.deepEqual(JSON.parse(dec.decode(files['data/aoc8300x/aoc_targets.json'])), DOC);
  for (const b of ['aocroot', 'sysr', 'sysw', 'zero_grsec']) {
    const bytes = files['data/aoc8300x/' + b];
    assert.deepEqual(Array.from(bytes.slice(0, 4)), [0x7f, 0x45, 0x4c, 0x46], b + ' ELF');
    const machine = bytes[18] | (bytes[19] << 8);
    assert.equal(machine, 40, b + ' ARM ELF');
  }
  assert.deepEqual(Array.from(files['data/aoc8300x/trig']), [0xff, 0xff, 0xff, 0xff]);
  // nao cria alvo/target.env AOC em bin/ ou data/targets/ (GhostLock/persistencia V2 intactos)
  assert.equal(files['bin/aocroot'], undefined);
  assert.equal(files['data/targets/aoc8308x-16.0.4.853.env'], undefined);
  assert.equal(files['data/targets/aoc8309x-15.3.4.2402.env'], undefined);
  const kernelZip = JSON.parse(dec.decode(files['bin/kernels.json']));
  assert.equal(kernelZip.targets.some((x) => /aoc/i.test(String(x.id))), false);
  // app BRS atual no ZIP com aviso manual AOC + janela 15 MB
  const brs = dec.decode(files['components/MiragemScene.brs']);
  assert.equal(brs, read('apps/miragem-roku/components/MiragemScene.brs'));
  assert.ok(brs.includes('&hF00004'));
  assert.ok(brs.includes('AOC 8300X'));
});

test('AOC 8300X: after_root/manager/API nao usam GhostLock e sao truthful no AOC', () => {
  const after = read('tools/roku_after_root.sh');
  assert.equal(read('apps/miragem-roku/bin/after_root.sh'), after, 'bin/after_root.sh sincronizado com tools');
  for (const s of [
    'aoc_targets.json', '/etc/build-info', '/etc/BUILD_PLID', 'pcedit -q rokumodel odmmodel',
    'exploit_method=dev-system-spi', 'SROOT_AOC', 'GhostLock/srpatch NAO aplicavel',
    'APPS reapply skip helpers ausentes',
  ]) assert.ok(after.includes(s), 'after_root contem ' + s);
  // ramo AOC nao executa srpatch/sroot_tool H536X
  const aocBranch = after.slice(after.indexOf('if [ "$TARGET_KIND" = "aoc" ]'), after.indexOf('elif [ "$TARGET_KIND" = "aoc_fail" ]'));
  assert.ok(aocBranch.length > 100);
  assert.equal(aocBranch.includes('"$APPX/srpatch"'), false, 'ramo AOC nao chama srpatch');
  assert.equal(aocBranch.includes('"$APPX/sroot_tool"'), false, 'ramo AOC nao chama sroot_tool H536X');
  // sroot_tool trata tunable ausente (chroot_deny_bad_rename em 3.10) como SKIP nao fatal
  const sroot = read('exploit/parsejson/sroot_tool.c');
  assert.match(sroot, /errno == ENOENT/);
  assert.match(sroot, /SKIP %-24s/);
  // manager API: deteccao ao vivo AOC, campos truthy e bloqueio GhostLock
  const mg = read('tools/miragemd.c');
  for (const s of ['aoc_live_probe', 'AOC_TARGETS', 'dev-system-spi', 'ghostlock', 'AOC 8300X usa dev-system-spi', '\\"exploit_method\\":\\"%s\\"', '\\"lock_addr\\":\\"%s\\"']) {
    assert.ok(mg.includes(s), 'miragemd.c contem ' + s);
  }
  assert.ok(mg.includes('AOC 8300X usa dev-system-spi (/dev/system; superroot via sysctl no after_root); GhostLock/srpatch nao se aplica'));
  const mh = read('app/manager.html');
  assert.ok(mh.includes('sr_aoc_note') && mh.includes('isAoc') && mh.includes('ghostOk'));
  // BRS: carrega aoc_targets.json, instala target.env AOC no fallback e nunca GhostLock
  const brs = read('apps/miragem-roku/components/MiragemScene.brs');
  for (const s of ['pkg:/data/aoc8300x/aoc_targets.json', 'findAocParseJsonTarget', 'aocTargetEnvText', 'writeAocTargetFiles', 'PCEDIT=']) {
    assert.ok(brs.includes(s), 'BRS contem ' + s);
  }
  // docs registram evidencia de hardware do proprietario e helpers privados
  const doc = read('docs/AOC-8300X-3.10.108.md');
  assert.match(doc, /Evidência de hardware do proprietário \(2026-12-30\)/);
  assert.match(doc, /APPS reapply skip helpers ausentes/);
});
