import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { unzipSync } from 'fflate';
import {
  modelTokens, deviceModelIds, deviceModelNumberIds, deviceModelNameIds, targetModelIds,
  targetModelNumbers, targetModelNames, targetHwModels, modelMatchesTarget, matchTargets, targetGhostlockVersion,
} from '../www/core/kernels.js';
import { targetEnvFromTarget, validateDerivedTarget } from '../www/core/payload.js';
import { validateTargetEnvForDevice, evaluatePersistenceCapability } from '../www/core/persistence.js';
import { evaluateSupport } from '../www/core/updates.js';
import { KERNELS, TARGETS, STUDIO_DIR } from './helpers.mjs';

const REPO = path.resolve(STUDIO_DIR, '..');
const read = (p) => fs.readFileSync(path.join(REPO, p), 'utf8');
const dec = new TextDecoder();
const BASE_ZIP = new Uint8Array(fs.readFileSync(path.join(STUDIO_DIR, 'www', 'resources', 'miragem-roku.zip')));

function dev(overrides = {}) {
  return { kernel: '4.9.118', arch: 'armv7', uname: 'Linux X 4.9.118 armv7l', ...overrides };
}
const hwH = { model: 'H000X', modelNumber: 'H536X', modelName: 'PTV24G5YR2CP' };
const hwG = { model: 'G000X', modelNumber: 'G000X', modelName: 'E450AC58R' };
const hwTcl = { model: 'H000X', modelNumber: 'TCL43S41', modelName: 'TCL 43S41' };

test('modelo especifico: H536X + PTV24G5YR2CP casa; H000X sozinho, TCL e G000X/Element NAO', () => {
  // H536X real (roDeviceInfo H000X + ECP model-number H536X + model-name PTV24G5YR2CP)
  const h53 = dev({ os: '15.0.4', softwareBuild: '5537', buildInfo: 'G1G.04E05537A_@20251007', ...hwH });
  const m53 = matchTargets(h53, KERNELS);
  assert.equal(m53.matched.length, 1);
  assert.equal(m53.best.target.id, 'h536x-15.0.4.5537');
  assert.equal(targetGhostlockVersion(m53.best.target), 1);
  assert.equal(m53.best.checks.find((c) => c.name === 'model').expected, 'H536X+PTV24G5YR2CP');
  const h534 = dev({ os: '15.3.4', softwareBuild: '2402', buildInfo: 'DDG.34E02402A_@20260822', ...hwH });
  const m534 = matchTargets(h534, KERNELS);
  assert.equal(m534.matched.length, 1);
  assert.equal(m534.best.target.id, 'h536x-15.3.4.2402');
  assert.equal(targetGhostlockVersion(m534.best.target), 2);

  // H000X sozinho (varios modelos Roku TV retornam H000X) NAO pode aprovar H536X
  const h000 = dev({ os: '15.0.4', softwareBuild: '5537', buildInfo: 'G1G.04E05537A_@20251007', model: 'H000X' });
  const mH000 = matchTargets(h000, KERNELS);
  assert.equal(mH000.matched.length, 0);
  assert.equal(mH000.results.every((r) => r.checks.find((c) => c.name === 'model').ok === false), true);
  // TCL com H000X + modelNumber/modelName diferentes NAO casa
  const mTcl = matchTargets(dev({ os: '15.0.4', softwareBuild: '5537', buildInfo: 'G1G.04E05537A_@20251007', ...hwTcl }), KERNELS);
  assert.equal(mTcl.matched.length, 0);
  // H536X sem modelName (ECP offline/ambiguo) NAO confirma
  const mNoName = matchTargets(dev({ os: '15.0.4', softwareBuild: '5537', buildInfo: 'G1G.04E05537A_@20251007', model: 'H000X', modelNumber: 'H536X' }), KERNELS);
  assert.equal(mNoName.matched.length, 0);
  // modelNumber/modelName vazios/ECP 403 NAO confirmam
  assert.equal(matchTargets(dev({ os: '15.0.4', softwareBuild: '5537', buildInfo: 'G1G.04E05537A_@20251007', model: 'H000X', modelNumber: '', modelName: '' }), KERNELS).matched.length, 0);
  // G000X/Element com MESMO OS/build tambem NAO casa
  const g53 = dev({ os: '15.0.4', softwareBuild: '5537', buildInfo: 'G1G.04E05537A_@20251007', ...hwG });
  const mg53 = matchTargets(g53, KERNELS);
  assert.equal(mg53.matched.length, 0);
  assert.equal(mg53.results.every((r) => r.checks.find((c) => c.name === 'model').ok === false), true);
  // modelo vazio/generico conservador
  assert.equal(matchTargets({ ...h53, model: '', modelNumber: '', modelName: '', hw: '' }, KERNELS).matched.length, 0);
  assert.equal(matchTargets({ ...h53, model: 'Roku TV', modelNumber: 'UNKNOWN', modelName: 'generic' }, KERNELS).matched.length, 0);
  // sem metadata especifica no alvo: fail closed
  assert.equal(modelMatchesTarget({ model: 'H536X', modelNumber: 'H536X', modelName: 'PTV24G5YR2CP' }, { id: 'x', model: 'H536X / PTV24G5YR2CP' }), false);
  assert.equal(modelMatchesTarget(hwH, { id: 'x', model_ids: ['H536X'], model_numbers: ['H536X'] }), false);
  assert.deepEqual(modelTokens('H536X / PTV24G5YR2CP'), ['H536X', 'PTV24G5YR2CP']);
  assert.deepEqual(deviceModelNumberIds(hwH), ['H536X']);
  assert.deepEqual(deviceModelNameIds(hwH), ['PTV24G5YR2CP']);
  assert.deepEqual(deviceModelIds(hwH).sort(), ['H000X', 'H536X', 'PTV24G5YR2CP']);
  assert.deepEqual(targetModelIds(KERNELS.targets[0]), ['H536X', 'PTV24G5YR2CP']);
  assert.deepEqual(targetModelNumbers(KERNELS.targets[0]), ['H536X']);
  assert.deepEqual(targetModelNames(KERNELS.targets[0]), ['PTV24G5YR2CP']);
  assert.deepEqual(targetHwModels(KERNELS.targets[0]), ['H000X']);
  // schema/recurso exige model_ids/model_numbers/model_names no alvo H536X
  const bad = JSON.parse(JSON.stringify(KERNELS.targets[0]));
  delete bad.model_ids;
  assert.equal(validateDerivedTarget(bad).ok, false);
  assert.ok(validateDerivedTarget(bad).missing.includes('model_ids'));
  const badNoPair = JSON.parse(JSON.stringify(KERNELS.targets[0]));
  delete badNoPair.model_numbers;
  assert.equal(validateDerivedTarget(badNoPair).ok, false);
  const badG = JSON.parse(JSON.stringify(KERNELS.targets[0]));
  badG.model_numbers = ['G000X'];
  assert.equal(validateDerivedTarget(badG).ok, false);
  const badStamp = JSON.parse(JSON.stringify(KERNELS.targets[1]));
  badStamp.stamp_mode = 'foo';
  assert.equal(validateDerivedTarget(badStamp).ok, false);
  const legacyStampV2 = JSON.parse(JSON.stringify(KERNELS.targets[0]));
  legacyStampV2.stamp_mode = 'v2';
  assert.equal(validateDerivedTarget(legacyStampV2).ok, false);
  // 3940X2 / 3940BR2 (Roku Express 4K, OS 16.0.4.853): tambem exige par/ids especificos
  const hwN = { model: '3940X2', modelNumber: '3940BR2', modelName: 'Roku Express 4K' };
  const nMeta = dev({ kernel: '4.9.185-grsec', os: '16.0.4', softwareBuild: '853', buildInfo: 'E4H.04E00853A_@20261028_02:10', ...hwN });
  const mN = matchTargets(nMeta, KERNELS);
  assert.equal(mN.matched.length, 1);
  assert.equal(mN.best.target.id, '3940x2-16.0.4.853');
  assert.equal(targetGhostlockVersion(mN.best.target), 2);
  assert.deepEqual(targetModelIds(mN.best.target), ['3940X2', '3940BR2', '3940RW2']);
  assert.deepEqual(targetModelNumbers(mN.best.target), ['3940BR2', '3940RW2']);
  assert.deepEqual(targetModelNames(mN.best.target), ['EXPRESS', '4K']);
  assert.deepEqual(targetHwModels(mN.best.target), []);
  assert.equal(validateDerivedTarget(mN.best.target).ok, true);
  const nEnv = targetEnvFromTarget(mN.best.target);
  assert.match(nEnv, /^id=3940x2-16\.0\.4\.853$/m);
  assert.match(nEnv, /^ghostlock_version=2$/m);
  assert.match(nEnv, /^stamp_mode=classic$/m);
  assert.match(nEnv, /^model_ids=3940X2,3940BR2,3940RW2$/m);
  assert.match(nEnv, /^model_numbers=3940BR2,3940RW2$/m);
  assert.match(nEnv, /^model_names=ROKU EXPRESS 4K$/m);
  assert.match(nEnv, /^ghost_buf=0xc0a1b84c$/m);
  assert.match(nEnv, /^panic_on_oops=0xc0a4e76c$/m);
  // issue #16: 3940RW2 / Roku Express 4K na MESMA build E4H casa explicitamente o alvo 3940x2
  const hwNrw = { model: '3940X2', modelNumber: '3940RW2', modelName: 'Roku Express 4K' };
  const nRwMeta = { ...nMeta, ...hwNrw };
  const mNrw = matchTargets(nRwMeta, KERNELS);
  assert.equal(mNrw.matched.length, 1);
  assert.equal(mNrw.best.target.id, '3940x2-16.0.4.853');
  assert.ok(mNrw.best.checks.every((c) => c.ok));
  assert.equal(validateTargetEnvForDevice(nEnv, { kernel: '4.9.185-grsec', buildInfo: 'E4H.04E00853A_@20261028_02:10', ...hwNrw }).ok, true);
  // alias 3940RW2 continua fail-closed: nome/build/kernel divergentes NAO casam
  assert.equal(matchTargets({ ...nRwMeta, modelName: 'Roku TV' }, KERNELS).matched.length, 0);
  assert.equal(matchTargets({ ...nRwMeta, modelName: 'Roku Ultra' }, KERNELS).matched.length, 0);
  assert.equal(matchTargets({ ...nRwMeta, buildInfo: 'AEH.04E00853A_@20261028_02:10' }, KERNELS).matched.length, 0);
  assert.equal(matchTargets({ ...nRwMeta, kernel: '4.9.118' }, KERNELS).matched.length, 0);
  assert.equal(validateTargetEnvForDevice(nEnv, { kernel: '4.9.185-grsec', buildInfo: 'E4H.04E00853A_@20261028_02:10', ...hwNrw, modelName: 'Roku TV' }).ok, false);
  // 4850X / ULTRA (Roku Ultra, OS 16.0.4.853 G6H): ids ULTRA + 4850X, sem numbers/names
  const hwUltra = { model: '4850X', modelNumber: '', modelName: '', modelDisplay: 'Ultra' };
  const uMeta = dev({ kernel: '4.9.185-grsec', arch: 'armv7', os: '16.0.4', softwareBuild: '853', buildInfo: 'G6H.04E00853A_@20261028_02:10', uname: 'Linux X 4.9.185-grsec armv7l', ...hwUltra });
  const mU = matchTargets(uMeta, KERNELS);
  assert.equal(mU.matched.length, 1);
  assert.equal(mU.best.target.id, '4850x-16.0.4.853');
  assert.equal(targetGhostlockVersion(mU.best.target), 2);
  assert.deepEqual(targetModelIds(mU.best.target), ['4850X', 'ULTRA']);
  assert.deepEqual(targetModelNumbers(mU.best.target), []);
  assert.deepEqual(targetModelNames(mU.best.target), []);
  assert.deepEqual(targetHwModels(mU.best.target), []);
  assert.equal(validateDerivedTarget(mU.best.target).ok, true);
  const uEnv = targetEnvFromTarget(mU.best.target);
  assert.match(uEnv, /^id=4850x-16\.0\.4\.853$/m);
  assert.match(uEnv, /^ghostlock_version=2$/m);
  assert.match(uEnv, /^stamp_mode=classic$/m);
  assert.match(uEnv, /^dance_mode=helper$/m);
  assert.match(uEnv, /^lock_optional=0$/m);
  assert.match(uEnv, /^model_ids=4850X,ULTRA$/m);
  assert.match(uEnv, /^init_nsproxy=0xc0a17f1c$/m);
  assert.match(uEnv, /^init_cred=0xc0a17fbc$/m);
  // H536X / vazio com o mesmo OS/build NAO casam o alvo 4850x (modelDisplay 'Ultra' limpo)
  assert.equal(matchTargets({ ...uMeta, model: 'H536X', modelNumber: 'H536X', modelName: 'PTV24G5YR2CP', modelDisplay: '' }, KERNELS).matched.length, 0);
  assert.equal(matchTargets({ ...uMeta, model: '', modelNumber: '', modelName: '', modelDisplay: '' }, KERNELS).matched.length, 0);
  // 3940X2 com o MESMO OS/build suffix (04E00853A) casa legitimamente o alvo 3940x2,
  // mas NUNCA o alvo 4850x (modelDisplay 'Express 4K' limpo)
  const mCross = matchTargets({ ...uMeta, buildInfo: 'E4H.04E00853A_@20261028_02:10', model: '3940X2', modelNumber: '3940BR2', modelName: 'Roku Express 4K', modelDisplay: 'Express 4K' }, KERNELS);
  assert.equal(mCross.best.target.id, '3940x2-16.0.4.853');
  assert.equal(mCross.matched.every((x) => x.target.id !== '4850x-16.0.4.853'), true);
  // Outro Roku Ultra em build 16.0.4.853 diferente NAO casa o alvo 4850x
  assert.equal(matchTargets({ ...uMeta, buildInfo: 'G6H.04E00899A_@20261101_00:00' }, KERNELS).matched.length, 0);
  // Nome de exibicao 'Ultra' sozinho (hardware 4851X) em build diferente tambem NAO casa
  assert.equal(matchTargets({ ...uMeta, model: '4851X', modelDisplay: 'Ultra', buildInfo: 'G6H.04E00899A_@20261101_00:00' }, KERNELS).matched.length, 0);
  // Colisao de sufixo (04E00853A): sem build completa (so softwareBuild=853) bloqueia
  assert.equal(matchTargets({ kernel: '4.9.185-grsec', arch: 'armv7', os: '16.0.4', softwareBuild: '853', uname: 'Linux X 4.9.185-grsec armv7l', ...hwUltra }, KERNELS).matched.length, 0);
  // evaluateSupport tambem exige build completa em colisao de sufixo
  const supOtherUltra = evaluateSupport({ summary: { ...hwUltra, osVersion: '16.0.4', softwareBuild: '853', buildNumber: 'G6H.04E00899A' }, kernelsDoc: KERNELS, targetsDoc: TARGETS });
  assert.equal(supOtherUltra.supported, false);
  assert.equal(supOtherUltra.targetIds.includes('4850x-16.0.4.853'), false);
  // H536X/PTV, vazio ou model-name errado NAO casam o alvo 16.0.4.853
  assert.equal(matchTargets({ ...nMeta, model: 'H000X', modelNumber: 'H536X', modelName: 'PTV24G5YR2CP' }, KERNELS).matched.length, 0);
  assert.equal(matchTargets({ ...nMeta, modelNumber: '', modelName: '' }, KERNELS).matched.length, 0);
  assert.equal(matchTargets({ ...nMeta, modelNumber: '3940BR2', modelName: '' }, KERNELS).matched.length, 0);
  assert.equal(matchTargets({ ...nMeta, modelNumber: '3940BR2', modelName: 'Roku TV' }, KERNELS).matched.length, 0);
  // 3930BR com build 16.0.4.853 AEH casa o alvo 3930br-16.0.4.853 (nao 3940X2)
  const hw3930 = { model: '3930X', modelNumber: '3930BR', modelName: 'EXPRESS' };
  // build 15.3.4.2402 (AEG.34E02402A) nao tem alvo valido/empacotado
  assert.equal(matchTargets(dev({ kernel: '4.9.185-grsec', os: '15.3.4', softwareBuild: '2402', buildInfo: 'AEG.34E02402A_@20260822_18:23', ...hw3930 }), KERNELS).matched.length, 0);
  assert.equal(matchTargets(dev({ kernel: '4.9.185-grsec', os: '16.0.4', softwareBuild: '853', buildInfo: 'AEH.04E00853A_@20261028_02:10', model: 'H000X', modelNumber: 'H536X', modelName: 'PTV24G5YR2CP' }), KERNELS).matched.length, 0);
  const m3930Aeh = matchTargets(dev({ kernel: '4.9.185-grsec', os: '16.0.4', softwareBuild: '853', buildInfo: 'AEH.04E00853A_@20261028_02:10', ...hw3930 }), KERNELS);
  assert.equal(m3930Aeh.matched.length, 1);
  assert.equal(m3930Aeh.best.target.id, '3930br-16.0.4.853');
  assert.equal(m3930Aeh.best.target.stamp_shift, 0);
  const env3930Aeh = targetEnvFromTarget(m3930Aeh.best.target);
  assert.match(env3930Aeh, /^id=3930br-16\.0\.4\.853$/m);
  assert.match(env3930Aeh, /^stamp_mode=classic$/m);
  assert.match(env3930Aeh, /^stamp_shift=0$/m);
  assert.equal(/^stamp_iov=/m.test(env3930Aeh), false);
  assert.equal(validateTargetEnvForDevice(env3930Aeh, { kernel: '4.9.185-grsec', buildInfo: 'AEH.04E00853A_@20261028_02:10', ...hw3930 }).ok, true);
  assert.equal(validateTargetEnvForDevice(env3930Aeh.replace(/^stamp_shift=.*$/m, 'stamp_shift=8'), { kernel: '4.9.185-grsec', buildInfo: 'AEH.04E00853A_@20261028_02:10', ...hw3930 }).ok, false);
});

test('3941X (Marlin) CRH.04E00853A: casa so o alvo 3941x-16.0.4.853; AEH/E4H/G6H do mesmo sufixo NAO casam 3941x e 3941X nao casa os outros', () => {
  const hw3941 = { model: '3941X', modelNumber: '3941X', modelName: 'Roku Express 4K+', modelDisplay: 'Express 4K+' };
  const crhMeta = dev({ kernel: '4.9.185-grsec', arch: 'armv7', os: '16.0.4', softwareBuild: '853', buildInfo: 'CRH.04E00853A_@20261028_02:10', uname: 'Linux X 4.9.185-grsec armv7l', ...hw3941 });
  const m3941 = matchTargets(crhMeta, KERNELS);
  assert.equal(m3941.matched.length, 1);
  assert.equal(m3941.best.target.id, '3941x-16.0.4.853');
  assert.equal(targetGhostlockVersion(m3941.best.target), 2);
  assert.deepEqual(targetModelIds(m3941.best.target), ['3941X']);
  assert.deepEqual(targetModelNumbers(m3941.best.target), ['3941X']);
  assert.deepEqual(targetModelNames(m3941.best.target), ['EXPRESS', '4K']);
  assert.deepEqual(targetHwModels(m3941.best.target), []);
  assert.equal(validateDerivedTarget(m3941.best.target).ok, true);
  const env3941 = targetEnvFromTarget(m3941.best.target);
  assert.match(env3941, /^id=3941x-16\.0\.4\.853$/m);
  assert.match(env3941, /^ghostlock_version=2$/m);
  assert.match(env3941, /^stamp_mode=classic$/m);
  assert.match(env3941, /^dance_mode=helper$/m);
  assert.match(env3941, /^lock_optional=0$/m);
  assert.match(env3941, /^model_ids=3941X$/m);
  assert.match(env3941, /^init_cred=0xc07c3b98$/m);
  assert.match(env3941, /^ghost_buf=0xc07c3b90$/m);
  assert.match(env3941, /^init_nsproxy=0xc07c3af8$/m);
  // mesmo sufixo 04E00853A com build AEH/E4H/G6H NAO casa o alvo 3941x
  for (const bi of ['AEH.04E00853A_@20261028_02:10', 'E4H.04E00853A_@20261028_02:10', 'G6H.04E00853A_@20261028_02:10']) {
    const m = matchTargets({ ...crhMeta, buildInfo: bi }, KERNELS);
    assert.equal(m.matched.every((x) => x.target.id !== '3941x-16.0.4.853'), true, bi);
  }
  // e 3941X em build diferente (mesmo modelo) NAO casa nada
  assert.equal(matchTargets({ ...crhMeta, buildInfo: 'CRH.04E00899A_@20261101_00:00' }, KERNELS).matched.length, 0);
  // 3941X com builds dos outros alvos (mesmo sufixo) NAO casa nenhum alvo
  for (const bi of ['AEH.04E00853A_@20261028_02:10', 'E4H.04E00853A_@20261028_02:10', 'G6H.04E00853A_@20261028_02:10']) {
    assert.equal(matchTargets({ ...crhMeta, buildInfo: bi }, KERNELS).matched.length, 0, bi);
  }
  // colisao de sufixo sem build completa: so softwareBuild=853 bloqueia 3941x tambem
  assert.equal(matchTargets({ kernel: '4.9.185-grsec', arch: 'armv7', os: '16.0.4', softwareBuild: '853', uname: 'Linux X 4.9.185-grsec armv7l', ...hw3941 }, KERNELS).matched.length, 0);
  // device 3941X sem ECP (modelNumber/modelName vazios): conservador, nao casa
  assert.equal(matchTargets({ ...crhMeta, modelNumber: '', modelName: '' }, KERNELS).matched.length, 0);
});

test('4200X v3 experimental: casa por modelo 4200X/kernel 3.0.82-grsec/build 04H.04E00853A e target.env v3 valida fail-closed', () => {
  const hw4200 = { model: '4200X', modelNumber: '4200X', modelName: '', modelDisplay: '' };
  const meta4200 = dev({ kernel: '3.0.82-grsec', arch: 'armv7', os: '16.0.4', softwareBuild: '853', buildInfo: '04H.04E00853A_@20261028_02:10', uname: 'Linux Roku 3.0.82-grsec armv7l', ...hw4200 });
  const m = matchTargets(meta4200, KERNELS);
  assert.equal(m.matched.length, 1);
  assert.equal(m.best.target.id, '4200x-16.0.4.853');
  assert.equal(targetGhostlockVersion(m.best.target), 3);
  assert.equal(m.best.target.experimental, true);
  assert.equal(validateDerivedTarget(m.best.target).ok, true);
  const env = targetEnvFromTarget(m.best.target);
  assert.match(env, /^id=4200x-16\.0\.4\.853$/m);
  assert.match(env, /^ghostlock_version=3$/m);
  assert.match(env, /^plist_iov=7$/m);
  assert.match(env, /^plist_namelen=32$/m);
  assert.match(env, /^tcp_wmem_orig=0xc04f3f30$/m);
  assert.equal(/^stamp_mode=/m.test(env), false);
  const vd = validateTargetEnvForDevice(env, { kernel: '3.0.82-grsec', buildInfo: '04H.04E00853A_@20261028_02:10', ...hw4200 });
  assert.equal(vd.ok, true, vd.reason);
  // kernel/build/modelo errados bloqueiam
  assert.equal(validateTargetEnvForDevice(env, { kernel: '4.9.185-grsec', buildInfo: '04H.04E00853A_@20261028_02:10', ...hw4200 }).ok, false);
  assert.equal(validateTargetEnvForDevice(env, { kernel: '3.0.82-grsec', buildInfo: '04H.04E00853A_@20261028_02:10', model: 'H536X', modelNumber: 'H536X', modelName: 'PTV24G5YR2CP' }).ok, false);
  // campo/plist invalido no target.env v3 rejeitado
  assert.equal(validateTargetEnvForDevice(env.replace(/^plist_namelen=.*$/m, 'plist_namelen=8'), { kernel: '3.0.82-grsec', buildInfo: '04H.04E00853A_@20261028_02:10', ...hw4200 }).ok, false);
  assert.equal(validateTargetEnvForDevice(env + 'stamp_mode=classic\n', { kernel: '3.0.82-grsec', buildInfo: '04H.04E00853A_@20261028_02:10', ...hw4200 }).ok, false);
  assert.equal(validateTargetEnvForDevice(env + 'ghost_buf=0xc0509030\n', { kernel: '3.0.82-grsec', buildInfo: '04H.04E00853A_@20261028_02:10', ...hw4200 }).ok, false);
  assert.equal(validateTargetEnvForDevice(env.replace(/^tcp_wmem_orig=.*$/m, 'tcp_wmem_orig=0xc04f3f31'), { kernel: '3.0.82-grsec', buildInfo: '04H.04E00853A_@20261028_02:10', ...hw4200 }).ok, false);
  // 4200X nao casa 3941X/3940X2 (mesmo OS/build)
  assert.equal(matchTargets({ ...meta4200, kernel: '4.9.185-grsec', buildInfo: 'CRH.04E00853A_@20261028_02:10' }, KERNELS).matched.some((x) => x.target.id === '4200x-16.0.4.853'), false);
});

test('Studio/discovery/persistencia: G000X/TCL/H000X nao recebem GhostLock; H536X v1/v2 seguem e target.env leva modelo especifico', () => {
  const leg = KERNELS.targets.find((x) => x.id === 'h536x-15.0.4.5537');
  const v2 = KERNELS.targets.find((x) => x.id === 'h536x-15.3.4.2402');
  const legEnv = targetEnvFromTarget(leg);
  const v2Env = targetEnvFromTarget(v2);
  for (const env of [legEnv, v2Env]) {
    assert.match(env, /^model_ids=H536X,PTV24G5YR2CP$/m);
    assert.match(env, /^model_numbers=H536X$/m);
    assert.match(env, /^model_names=PTV24G5YR2CP$/m);
    assert.match(env, /^hw_models=H000X$/m);
    assert.equal(/^model_ids=.*H000X/m.test(env), false);
    assert.equal(legEnv.includes('\nghost_buf='), false);
    assert.equal(legEnv.includes('\nstamp_mode='), false);
    assert.match(v2Env, /^ghostlock_version=2$/m);
    assert.match(v2Env, /^stamp_mode=v2$/m);
  }
  assert.equal(validateTargetEnvForDevice(legEnv, { kernel: '4.9.118', buildInfo: 'G1G.04E05537A_@20251007', ...hwH }).ok, true);
  for (const badDev of [hwG, hwTcl, { model: 'H000X' }, { model: 'H000X', modelNumber: 'H536X' }, { model: 'H000X', modelName: 'PTV24G5YR2CP' }]) {
    const v = validateTargetEnvForDevice(legEnv, { kernel: '4.9.118', buildInfo: 'G1G.04E05537A_@20251007', ...badDev });
    assert.equal(v.ok, false, JSON.stringify(badDev));
  }
  assert.equal(validateTargetEnvForDevice(legEnv.replace(/^model_numbers=.*$/m, ''), { kernel: '4.9.118', buildInfo: 'G1G.04E05537A_@20251007', ...hwH }).ok, false);
  assert.equal(validateTargetEnvForDevice(legEnv.replace(/^model_names=.*$/m, ''), { kernel: '4.9.118', buildInfo: 'G1G.04E05537A_@20251007', ...hwH }).ok, false);
  assert.equal(validateTargetEnvForDevice(legEnv.replace(/^hw_models=.*$/m, ''), { kernel: '4.9.118', buildInfo: 'G1G.04E05537A_@20251007', ...hwH }).ok, true);
  assert.equal(validateTargetEnvForDevice(v2Env.replace(/^stamp_mode=.*$/m, 'stamp_mode=foo'), { kernel: '4.9.118', buildInfo: 'DDG.34E02402A_@20260822', ...hwH }).ok, false);
  assert.equal(validateTargetEnvForDevice(legEnv + 'stamp_mode=v2\n', { kernel: '4.9.118', buildInfo: 'G1G.04E05537A_@20251007', ...hwH }).ok, false);

  const base = { checks: { s20: true, s20_hook: true, s20_alloc: true, nvram_rw: true, nvram_yaffs: true, busybox: true, busybox_setsid: true, su_app: true }, root: true };
  // raw validated (legacy) com modelo divergente nao pode continuar validated
  const rawBad = evaluatePersistenceCapability({ ...base, kernel: '4.9.118', build_info: 'G1G.04E05537A_@20251007', target_validated: true, ...hwG });
  assert.equal(rawBad.state, 'needs_port');
  const rawH000Only = evaluatePersistenceCapability({ ...base, kernel: '4.9.118', build_info: 'G1G.04E05537A_@20251007', target_validated: true, model: 'H000X' });
  assert.equal(rawH000Only.state, 'needs_port');
  const rawOk = evaluatePersistenceCapability({ ...base, kernel: '4.9.118', build_info: 'G1G.04E05537A_@20251007', target_validated: true, ...hwH });
  assert.equal(rawOk.state, 'validated');

  const expOk = evaluatePersistenceCapability({ ...base, kernel: '4.9.118', build_info: 'DDG.34E02402A_@20260822', target_env: v2Env, ...hwH });
  assert.equal(expOk.state, 'experimental');
  assert.equal(expOk.targetId, 'h536x-15.3.4.2402');
  for (const badDev of [hwG, hwTcl, { model: 'H000X' }]) {
    const expBad = evaluatePersistenceCapability({ ...base, kernel: '4.9.118', build_info: 'DDG.34E02402A_@20260822', target_env: v2Env, ...badDev });
    assert.equal(expBad.state, 'needs_port', JSON.stringify(badDev));
    assert.match(expBad.reason, /modelo/);
  }

  const supH = evaluateSupport({ summary: { ...hwH, osVersion: '15.0.4', softwareBuild: '5537', buildNumber: 'G1G.04E05537A' }, kernelsDoc: KERNELS, targetsDoc: TARGETS });
  assert.equal(supH.supported, true);
  assert.deepEqual(supH.targetIds, ['h536x-15.0.4.5537']);
  for (const badDev of [hwG, hwTcl, { model: 'H000X' }]) {
    const supBad = evaluateSupport({ summary: { ...badDev, osVersion: '15.0.4', softwareBuild: '5537', buildNumber: 'G1G.04E05537A' }, kernelsDoc: KERNELS, targetsDoc: TARGETS });
    assert.equal(supBad.supported, false, JSON.stringify(badDev));
    assert.deepEqual(supBad.targetIds, []);
    assert.equal(supBad.uafTargetId, null);
    assert.equal(supBad.uafKnown, false);
  }
});

test('app BRS: le modelo especifico (roDeviceInfo+ECP pelo IP), H000X sozinho nao valida e cai em coleta segura sem GhostLock', () => {
  const brs = read('apps/miragem-roku/components/MiragemScene.brs');
  // leitura do modelo real via roDeviceInfo/ECP e diagnostico
  assert.ok(brs.includes('di.GetModel()'));
  assert.ok(brs.includes('di.GetModelDetails()'));
  assert.ok(brs.includes('di.GetModelDisplayName()'));
  // GetModelDetails() devolve roString no OS 15.3.4 (3930BR): fieldStr precisa aceitar
  assert.ok(brs.includes('if type(v) = "String" or type(v) = "roString" then return v'));
  assert.ok(brs.includes('dn = fieldStrCi(det, "modelnumber")'));
  // cache-bust ?_= quebra ECP /query/device-info (404): nao aplicar em :8060
  assert.ok(brs.includes('if UCase(method) = "GET" and Instr(1, url, ":8060/") = 0 then url = addCacheBust(url)'));
  assert.ok(brs.includes('res.hw = res.model'));
  assert.ok(brs.includes('devinfo raw model='));
  assert.ok(brs.includes('hw='));
  assert.ok(brs.includes('modelNumber='));
  assert.ok(brs.includes('modelName='));
  assert.ok(brs.includes('friendlyModelName='));
  assert.ok(brs.includes('modelDisplay='));
  // ECP pelo IP da TV (nao loopback 127.0.0.1:8060) lendo model-number/model-name/friendly/vendor/hardware
  assert.ok(brs.includes('ecpUrl = "http://" + m.tvIp + ":8060/query/device-info"'));
  assert.equal(brs.includes('http://127.0.0.1:8060/query/device-info'), false);
  assert.ok(brs.includes('xmlValue(body, "model-number")'));
  assert.ok(brs.includes('xmlValue(body, "model-name")'));
  assert.ok(brs.includes('xmlValue(body, "friendly-model-name")'));
  assert.ok(brs.includes('xmlValue(body, "vendor-name")'));
  // matching estrito: par model_numbers+model_names; H000X sozinho/ECP offline nao basta
  assert.ok(brs.includes('function targetModelCompatible'));
  assert.ok(brs.includes('function deviceModelNumberTokens'));
  assert.ok(brs.includes('function deviceModelNameTokens'));
  assert.ok(brs.includes('function targetModelNumbers'));
  assert.ok(brs.includes('function targetModelNames'));
  assert.ok(brs.includes('function targetHasH536xModel'));
  assert.ok(brs.includes('if nums.Count() = 0 or names.Count() = 0 then return false'));
  assert.ok(brs.includes('return tokenListsIntersect(dnums, nums) and tokenListsIntersect(dnames, names)'));
  assert.ok(brs.includes('if not tokenListsIntersect(nums, ["H536X"]) then return false'));
  assert.ok(brs.includes('if not tokenListsIntersect(names, ["PTV24G5YR2CP"]) then return false'));
  assert.ok(brs.includes('if id = "G000X" or id = "E450AC58R" then return false'));
  // alvos estaticos/legacy/GhostLock so casam com modelo compativel
  const fpj = brs.slice(brs.indexOf('function findParseJsonTarget'), brs.indexOf('function findKernelTarget'));
  assert.ok(fpj.includes('modelOk = targetModelCompatible(t, info, fullBuildOk)'));
  assert.ok(fpj.includes('if osOk and buildOk and modelOk then'));
  assert.ok(fpj.includes('OS/build iguais NAO bastam'));
  const fkt = brs.slice(brs.indexOf('function findKernelTarget'), brs.indexOf('sub resetInstallerLog'));
  assert.ok(fkt.includes('modelOk = targetModelCompatible(kt, info, fullBuildOk)'));
  assert.ok(fkt.includes('if kernelOk and archOk and buildOk and osOk and modelOk then'));
  assert.ok(fkt.includes('OS/build/kernel iguais NAO bastam'));
  assert.ok(brs.includes('function isLegacyH536xIdentity'));
  // fluxo seguro: aviso de modelo nao validado + coleta uid501, sem GhostLock
  const st = brs.slice(brs.indexOf('sub startParseJsonInstall'), brs.indexOf('sub installerWaitTick'));
  assert.ok(st.includes('deviceModelMatchesAny'));
  assert.ok(st.includes('Modelo especifico nao validado/ambiguo'));
  assert.ok(st.includes('talvez compativel'));
  assert.ok(st.includes('sem GhostLock/offsets estaticos ate modelNumber+modelName+kernel+build casarem'));
  assert.ok(st.includes('info2 = getDeviceInfo()'));
  assert.ok(st.includes('VERSION=" + kvLine(ktxt, "VERSION")'));
  assert.ok(st.includes('UNAME=" + kvLine(ktxt, "UNAME")'));
  assert.ok(st.includes('BUILD=" + kvLine(ktxt, "BUILD")'));
  assert.ok(st.includes('startU501Cmd()'));
  assert.ok(st.includes('if kt = invalid then'));
  assert.ok(st.includes('targetModelCompatible(kt, info2, kfull <> "" and Instr(1, ktxt, kfull) > 0)'));
  assert.ok(st.includes('coleta segura uid501 (uname/kernel/build) e GhostLock NAO executado'));
  assert.ok(st.includes('if not dynOk and tgt <> invalid then'));
  // autoApplyRoot espera ECP pelo IP antes de decidir alvo estatico
  assert.ok(brs.includes('autoRootWaitEcp'));
  // target.env grava modelo especifico e nao inclui G000X/Element
  assert.ok(brs.includes('lines.Push("model_numbers=" + modelListCsv(targetModelNumbers(kt)))'));
  assert.ok(brs.includes('lines.Push("model_names=" + modelListCsv(targetModelNames(kt)))'));
  assert.ok(brs.includes('lines.Push("hw_models=" + modelListCsv(targetHwModels(kt)))'));
  for (const f of ['kernels.json', 'brightscript_targets.json', 'apps/miragem-roku/targets.json', 'apps/miragem-roku/bin/targets.json', 'apps/miragem-roku/bin/kernels.json', 'studio/www/resources/kernels.json', 'studio/www/resources/brightscript_targets.json']) {
    const doc = JSON.parse(read(f));
    for (const t of doc.targets.filter((x) => String(x.id).startsWith('h536x-'))) {
      assert.deepEqual(t.model_ids, ['H536X', 'PTV24G5YR2CP'], f + ':' + t.id);
      assert.deepEqual(t.model_numbers, ['H536X'], f + ':' + t.id);
      assert.deepEqual(t.model_names, ['PTV24G5YR2CP'], f + ':' + t.id);
      assert.deepEqual(t.hw_models, ['H000X'], f + ':' + t.id);
      assert.equal(t.model_ids.includes('H000X') || t.model_ids.includes('G000X') || t.model_ids.includes('E450AC58R'), false, f + ':' + t.id);
    }
    assert.equal(doc.targets.some((x) => x.id === '3930br-15.3.4.2402'), false, f + ': alvo 15.3.4 nao pode estar no catalogo');
    const m3930doc = doc.targets.find((x) => x.id === '3930br-16.0.4.853');
    if (m3930doc) {
      assert.deepEqual(m3930doc.model_ids, ['3930X', '3930BR'], f + ':' + m3930doc.id);
      assert.deepEqual(m3930doc.model_numbers, ['3930X', '3930BR'], f + ':' + m3930doc.id);
      assert.deepEqual(m3930doc.model_names, ['EXPRESS'], f + ':' + m3930doc.id);
      assert.deepEqual(m3930doc.hw_models, [], f + ':' + m3930doc.id);
      assert.equal(m3930doc.stamp_shift, 0, f + ':' + m3930doc.id);
    }
    const n = doc.targets.find((x) => x.id === '3940x2-16.0.4.853');
    if (n) {
      assert.deepEqual(n.model_ids, ['3940X2', '3940BR2', '3940RW2'], f + ':' + n.id);
      assert.deepEqual(n.model_numbers, ['3940BR2', '3940RW2'], f + ':' + n.id);
      assert.deepEqual(n.model_names, ['ROKU EXPRESS 4K'], f + ':' + n.id);
      assert.equal(n.model_ids.includes('H000X') || n.model_ids.includes('G000X') || n.model_ids.includes('E450AC58R'), false, f + ':' + n.id);
    }
    const u = doc.targets.find((x) => x.id === '4850x-16.0.4.853');
    if (u) {
      assert.deepEqual(u.model_ids, ['4850X', 'ULTRA'], f + ':' + u.id);
      assert.deepEqual(u.model_numbers, [], f + ':' + u.id);
      assert.deepEqual(u.model_names, [], f + ':' + u.id);
      assert.equal(u.model_ids.includes('H000X') || u.model_ids.includes('G000X') || u.model_ids.includes('E450AC58R'), false, f + ':' + u.id);
    }
    const e = doc.targets.find((x) => x.id === '3941x-16.0.4.853');
    if (e) {
      assert.deepEqual(e.model_ids, ['3941X'], f + ':' + e.id);
      assert.deepEqual(e.model_numbers, ['3941X'], f + ':' + e.id);
      assert.deepEqual(e.model_names, ['ROKU EXPRESS 4K+'], f + ':' + e.id);
      assert.deepEqual(e.hw_models, [], f + ':' + e.id);
      assert.equal(e.model_ids.includes('H000X') || e.model_ids.includes('G000X') || e.model_ids.includes('E450AC58R'), false, f + ':' + e.id);
    }
  }
  // zip embutido atualizado (manifest 1.2.10 preservado)
  const files = unzipSync(BASE_ZIP);
  assert.match(dec.decode(files['manifest']), /build_version=12/);
  assert.equal(dec.decode(files['components/MiragemScene.brs']), brs);
  for (const f of ['bin/kernels.json', 'bin/targets.json', 'targets.json', 'bin/target.env', 'data/targets/h536x-15.0.4.5537.env', 'data/targets/h536x-15.3.4.2402.env', 'data/targets/3940x2-16.0.4.853.env', 'data/targets/3940x2-16.0.4.853.json', 'data/targets/3930br-16.0.4.853.env', 'data/targets/3930br-16.0.4.853.json', 'data/targets/4850x-16.0.4.853.env', 'data/targets/4850x-16.0.4.853.json', 'data/targets/3941x-16.0.4.853.env', 'data/targets/3941x-16.0.4.853.json']) {
    assert.ok(files[f], 'zip contem ' + f);
  }
  const zt = JSON.parse(dec.decode(files['targets.json']));
  assert.deepEqual(zt.targets[0].model_ids, ['H536X', 'PTV24G5YR2CP']);
  assert.deepEqual(zt.targets[0].model_numbers, ['H536X']);
  assert.deepEqual(zt.targets[0].model_names, ['PTV24G5YR2CP']);
  const legEnv = dec.decode(files['data/targets/h536x-15.0.4.5537.env']);
  assert.match(legEnv, /^model_ids=H536X,PTV24G5YR2CP$/m);
  assert.match(dec.decode(files['data/targets/3940x2-16.0.4.853.env']), /^stamp_mode=classic$/m);
  const z3930 = dec.decode(files['data/targets/3930br-16.0.4.853.env']);
  assert.match(z3930, /^stamp_mode=classic$/m); assert.match(z3930, /^stamp_shift=0$/m);
  assert.equal(/^stamp_iov=/m.test(z3930), false);
  assert.equal(files['data/targets/3930br-15.3.4.2402.env'], undefined);
  const uZipEnv = dec.decode(files['data/targets/4850x-16.0.4.853.env']);
  assert.match(uZipEnv, /^stamp_mode=classic$/m);
  assert.match(uZipEnv, /^dance_mode=helper$/m);
  assert.match(uZipEnv, /^lock_optional=0$/m);
  const eZipEnv = dec.decode(files['data/targets/3941x-16.0.4.853.env']);
  assert.match(eZipEnv, /^stamp_mode=classic$/m);
  assert.match(eZipEnv, /^dance_mode=helper$/m);
  assert.match(eZipEnv, /^lock_optional=0$/m);
  assert.match(eZipEnv, /^model_ids=3941X$/m);
  assert.match(eZipEnv, /^model_names=ROKU EXPRESS 4K\+$/m);
  assert.match(legEnv, /^model_numbers=H536X$/m);
  assert.match(legEnv, /^model_names=PTV24G5YR2CP$/m);
  assert.equal(legEnv.includes('\nghost_buf='), false);
});

test('dance_mode: serializacao/validacao presentes no BrightScript e no build tool Python', () => {
  const brs = read('apps/miragem-roku/components/MiragemScene.brs');
  assert.ok(brs.includes('dance_mode=helper'), 'targetEnvText serializa dance_mode=helper');
  assert.ok(brs.includes('"dance_mode"'), 'isV2GhostlockTarget/targetEnvText/isLegacyH536xTarget leem dance_mode');
  // legacy v1 falha fechado: isLegacyH536xTarget rejeita helper/unknown; targetEnvText idem (defesa em profundidade)
  assert.ok(brs.includes('if dm <> "" and dm <> "inline" then return false'), 'isLegacyH536xTarget rejeita dance_mode helper/unknown no legacy v1');
  assert.ok(brs.includes('if dm <> "" and dm <> "inline" then return ""'), 'targetEnvText (ramo legacy) rejeita dance_mode helper/unknown');
  const py = read('tools/build_parsejson_app.py');
  assert.ok(py.includes('dance_mode'), 'build_parsejson_app.py trata dance_mode');
  assert.ok(py.includes('"helper"'), 'build_parsejson_app.py valida valores de dance_mode');
});

test('app Roku: nenhum for each aninhado percorre o mesmo array (o enumerador BrightScript e compartilhado)', () => {
  const brs = read('apps/miragem-roku/components/MiragemScene.brs');
  const open = [];
  brs.split(/\r?\n/).forEach((line, i) => {
    const s = line.trim();
    const each = /^for each \w+ in ([^']+)/i.exec(s);
    if (each) {
      const list = each[1].trim().toLowerCase();
      assert.equal(open.includes(list), false, `linha ${i + 1}: for each aninhado em ${list}`);
      open.push(list);
    } else if (/^for \w+ *=/i.test(s)) open.push('');
    else if (/^end for\b/i.test(s)) open.pop();
    else if (/^end (sub|function)\b/i.test(s)) open.length = 0;
  });
});
