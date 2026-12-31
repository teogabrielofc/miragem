// aoc.js - registro experimental AOC 8300X (metodo /dev/system, NAO GhostLock).
// Separado de kernels.json de proposito: estes alvos sao ocultos/experimentais,
// nao entram no catalogo normal nem no fluxo gx_bind_soft/GhostLock.
export const AOC_EXPLOIT_METHOD = 'dev-system-spi';
export const AOC_STATUS = 'experimental-unofficial';

const HEX32 = /^0x[0-9a-fA-F]{1,8}$/;
const isHex32 = (v) => typeof v === 'string' && HEX32.test(v.trim());
const upper = (v) => String(v ?? '').trim().toUpperCase();

function listOf(v) {
  if (Array.isArray(v)) return v.map((x) => String(x ?? '').trim()).filter(Boolean);
  if (typeof v === 'string') return v.split(',').map((x) => x.trim()).filter(Boolean);
  return [];
}

/** Valida um alvo AOC experimental. Nunca aceita ghostlock_version ou metodo diferente. */
export function validateAocTarget(target) {
  const errors = [];
  const missing = [];
  if (!target || typeof target !== 'object') return { ok: false, missing: ['target'], errors: ['alvo ausente'] };
  for (const k of ['id', 'model', 'os', 'build', 'build_suffix', 'kernel', 'kernel_build', 'arch', 'device', 'ioctl']) {
    if (!target[k] || /TODO/i.test(String(target[k]))) missing.push(k);
  }
  if (target.exploit_method !== AOC_EXPLOIT_METHOD) errors.push(`exploit_method deve ser ${AOC_EXPLOIT_METHOD}`);
  if (target.experimental !== true) errors.push('experimental deve ser true');
  if (target.hidden !== true) errors.push('hidden deve ser true');
  if (target.unofficial !== true) errors.push('unofficial deve ser true');
  if (target.hardware_validated_by_miragem !== false) errors.push('hardware_validated_by_miragem deve ser false');
  if (Object.prototype.hasOwnProperty.call(target, 'ghostlock_version')) errors.push('alvo AOC nao pode ter ghostlock_version');
  if (target.superroot !== undefined) errors.push('alvo AOC nao pode ter bloco superroot/GhostLock');
  if (Array.isArray(target.verified) && target.verified.length) errors.push('verified deve ficar vazio (nao validado pelo Miragem)');
  const nums = listOf(target.model_numbers);
  const names = listOf(target.model_names);
  const ids = listOf(target.model_ids);
  if (!nums.length || !names.length) missing.push('model_numbers/model_names');
  if (!ids.length) missing.push('model_ids');
  if (nums.some((x) => ['?', 'UNKNOWN', 'GENERIC', 'TODO'].includes(upper(x)))) errors.push('model_numbers invalido');
  if (names.some((x) => ['?', 'UNKNOWN', 'GENERIC', 'TODO'].includes(upper(x)))) errors.push('model_names invalido');
  if (!/arm/i.test(String(target.arch || ''))) errors.push('arch deve ser ARM');
  if (String(target.kernel || '').indexOf('3.10.108') < 0) errors.push('kernel AOC esperado 3.10.108');
  if (!target.offsets || !isHex32(target.offsets.modprobe_path)) missing.push('offsets.modprobe_path');
  if (!target.offsets || !isHex32(target.offsets.grsec_lock)) missing.push('offsets.grsec_lock');
  if (target.offsets && isHex32(target.offsets.modprobe_path) && isHex32(target.offsets.grsec_lock)) {
    if (!(parseInt(target.offsets.modprobe_path, 16) >= 0xc0000000)) errors.push('modprobe_path fora da faixa de kernel');
    if (!(parseInt(target.offsets.grsec_lock, 16) >= 0xc0000000)) errors.push('grsec_lock fora da faixa de kernel');
  }
  const gate = target.gate || {};
  if (gate.fail_closed !== true) errors.push('gate.fail_closed deve ser true');
  if (!gate.build_info || !gate.version || !gate.model) missing.push('gate');
  const all = [...missing, ...errors];
  return { ok: all.length === 0, missing, errors, reason: all.join(', ') };
}

/** Valida o documento aoc_targets.json e a separacao em relacao aos alvos GhostLock. */
export function validateAocRegistry(doc, kernelsDoc = null) {
  const errors = [];
  if (!doc || typeof doc !== 'object') return { ok: false, errors: ['registro ausente'], targets: [] };
  if (doc.status !== AOC_STATUS) errors.push('status deve ser experimental-unofficial');
  if (doc.hardware_validated_by_miragem !== false) errors.push('hardware_validated_by_miragem deve ser false');
  if (!Array.isArray(doc.targets) || !doc.targets.length) errors.push('targets vazio');
  const targets = Array.isArray(doc.targets) ? doc.targets : [];
  const seenIds = new Set();
  for (const t of targets) {
    const v = validateAocTarget(t);
    if (!v.ok) errors.push(`${(t && t.id) || '?'}: ${v.reason}`);
    if (t && seenIds.has(t.id)) errors.push(`id duplicado: ${t.id}`);
    if (t && t.id) seenIds.add(t.id);
  }
  if (kernelsDoc && Array.isArray(kernelsDoc.targets)) {
    const kIds = new Set(kernelsDoc.targets.map((t) => t && t.id).filter(Boolean));
    for (const t of targets) {
      if (!t) continue;
      if (kIds.has(t.id)) errors.push(`id AOC colide com kernels.json: ${t.id}`);
      if (Object.prototype.hasOwnProperty.call(t, 'ghostlock_version')) errors.push(`AOC nao pode entrar no catalogo GhostLock: ${t.id}`);
    }
  }
  return { ok: errors.length === 0, errors, targets };
}

/**
 * Casa um aparelho real com um alvo AOC experimental.
 * Exige modelo (model-number + model-name) E build completa (nao apenas sufixo)
 * E kernel + kernel_build E arch arm. Nunca usa GhostLock.
 */
export function matchAocTarget(device, target) {
  if (!target || validateAocTarget(target).ok !== true) return false;
  if (!device || typeof device !== 'object') return false;
  const mn = upper(device.modelNumber ?? device.model_number);
  const md = upper(device.modelName ?? device.model_name);
  const nums = listOf(target.model_numbers).map(upper);
  const names = listOf(target.model_names).map(upper);
  if (!mn || !md || !nums.includes(mn) || !names.includes(md)) return false;
  const bi = String(device.buildInfo ?? device.build_info ?? device.build ?? '').trim();
  const build = String(target.build || '').trim();
  if (!bi || !build) return false;
  if (!(bi === build || bi.startsWith(build + '_'))) return false; // nunca casar so pelo sufixo
  const ver = String(device.kernelVersion ?? device.version ?? device.uname ?? device.kernel ?? '');
  if (!ver.includes(String(target.kernel || ''))) return false;
  if (!ver.includes(String(target.kernel_build || ''))) return false;
  if (device.arch && !/arm/i.test(String(device.arch))) return false;
  return true;
}

export function matchAocTargets(device, doc) {
  const targets = Array.isArray(doc?.targets) ? doc.targets : [];
  return targets.filter((t) => matchAocTarget(device, t));
}

/** Alvos AOC nunca podem ser executados pelo caminho GhostLock/gx_bind_soft. */
export function aocGhostlockForbidden(target) {
  return !!(target && target.exploit_method === AOC_EXPLOIT_METHOD && target.experimental === true && target.hidden === true);
}
