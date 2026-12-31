// firmware.js - aquisicao oficial do firmware por build-number (firmware.roku.com,
// DoH/HTTP quando necessario), analise estatica read-only (AImage/FIT/uImage/
// update.roku) e derivacao de alvo candidato para o Portal dev DCL.
// NUNCA grava/flasha na TV, NUNCA loga serial/MAC/device-id/senha/chave e NUNCA
// inclui firmware no repo: tudo fica em memoria; a saida e apenas metadados/offsets.
import { httpSend } from './http.js';
import { sha256, md5 } from './bytes.js';
import { inspectUpdateRoku, analyzeBlobRecursive, makeTargetEntry, compareWithKnown } from './kernel_engine.js';
import { isHex32, validateDerivedTarget } from './payload.js';
import { t } from './i18n.js';

const FIRMWARE_HOST = 'firmware.roku.com';
const BUILD_RE = /^([A-Z0-9]{3}\.[0-9A-F]{7,12}[A-Z])(?:[_.@].*)?$/;
const TODO = 'TODO';
const MAX_FIRMWARE_BYTES = 160 * 1024 * 1024;

export function normalizeBuildNumber(value) {
  const raw = String(value ?? '').trim();
  if (!raw) return '';
  const m = BUILD_RE.exec(raw.toUpperCase());
  return m ? m[1] : '';
}

/** URL oficial do pacote para um build-number ECP (ex.: AEH.14E01227A). */
export function firmwareUrlForBuild(buildNumber) {
  const code = normalizeBuildNumber(buildNumber);
  if (!code) throw Object.assign(new Error(t('fwErrBuildInvalid', { build: String(buildNumber ?? '?') })), { code: 'INVALID_BUILD' });
  return `http://${FIRMWARE_HOST}/${code}`;
}

export function isTofuBuildOk(value) {
  return !!normalizeBuildNumber(value);
}

/** Resolve A via DoH JSON (Google, fallback Cloudflare). Puro sobre transport.http. */
export async function resolveHostDoh(transport, host, { timeoutMs = 8000, onLog = () => {} } = {}) {
  if (!transport || typeof transport.http !== 'function' || !host) return [];
  const endpoints = [
    `https://dns.google/resolve?name=${encodeURIComponent(host)}&type=A`,
    `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(host)}&type=A`,
  ];
  for (const url of endpoints) {
    try {
      const r = await httpSend(transport, {
        method: 'GET', url, headers: { accept: 'application/dns-json' }, timeoutMs, maxBytes: 64 * 1024,
      });
      if (r.status !== 200) continue;
      const j = JSON.parse(new TextDecoder().decode(r.body));
      const ips = (j.Answer || [])
        .filter((a) => a && (a.type === 1 || a.type === '1') && /^\d{1,3}(\.\d{1,3}){3}$/.test(String(a.data || '')))
        .map((a) => String(a.data));
      if (ips.length) return Array.from(new Set(ips));
    } catch (e) {
      onLog(t('fwLogDohFail', { url: url.split('?')[0], err: e && e.message ? e.message : e }), 'dim');
    }
  }
  return [];
}

function looksLikeFirmware(data) {
  if (!data || data.length < 16) return false;
  const ascii = (o, s) => new TextDecoder().decode(data.subarray(o, o + s));
  if (ascii(8, 8) === 'imgARMcC') return true;
  if (data[0] === 0x27 && data[1] === 0x05 && data[2] === 0x19 && data[3] === 0x56) return true; // uImage
  if (data[0] === 0x7f && data[1] === 0x45 && data[2] === 0x4c && data[3] === 0x46) return true; // ELF
  if (data[0] === 0x1f && data[1] === 0x8b) return true; // gzip
  if (data[0] === 0xfd && data[1] === 0x37 && data[2] === 0x7a && data[3] === 0x58) return true; // xz
  if (data[0] === 0x68 && data[1] === 0x73 && data[2] === 0x71 && data[3] === 0x73) return true; // squashfs
  const head = ascii(0, Math.min(data.length, 512));
  if (head.startsWith('manifest_id=') || head.startsWith('./') || /ustar/.test(ascii(257, 5))) return true; // TAR/update.roku
  if (data.length > 1024 && new TextDecoder('latin1').decode(data.subarray(0, Math.min(data.length, 16 * 1024 * 1024))).includes('Linux version')) return true;
  return false;
}

function isHtmlResponse(data, headers = {}) {
  const ct = String(headers['content-type'] || '').toLowerCase();
  if (ct.includes('text/html')) return true;
  const head = new TextDecoder().decode(data.subarray(0, 64)).trim().toLowerCase();
  return head.startsWith('<!doctype html') || head.startsWith('<html');
}

/** Analisa bytes de firmware/update local em memoria (sem salvar/gravar). */
export async function analyzeFirmwareBytes(bytes, {
  name = 'firmware.bin', expectedSha256 = '', maxBytes = MAX_FIRMWARE_BYTES, log = () => {},
} = {}) {
  const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (!data.length || data.length > maxBytes) {
    throw Object.assign(new Error(t('fwErrSize', { size: data.length, max: maxBytes })), { code: 'INVALID_SIZE' });
  }
  const sum = sha256(data);
  if (expectedSha256 && sum.toLowerCase() !== String(expectedSha256).trim().toLowerCase()) {
    throw Object.assign(new Error(t('fwErrShaMismatch', { expected: String(expectedSha256).slice(0, 16), got: sum.slice(0, 16) })), { code: 'SHA_MISMATCH' });
  }
  if (!looksLikeFirmware(data)) {
    throw Object.assign(new Error(t('fwErrFormat')), { code: 'INVALID_FORMAT' });
  }
  log(t('fwLogAnalyze', { name, size: data.length, sha256: sum.slice(0, 16) }), 'dim');
  let info = null;
  let kernels = [];
  try {
    info = await inspectUpdateRoku(data, { sourceName: name, log });
    kernels = (info && info.kernels) || (info && info.report && info.report.kernels) || [];
  } catch { /* tenta analise direta (kernel cru/ELF/uImage/FIT/gzip) */ }
  if (!kernels.length) {
    try {
      const rep = await analyzeBlobRecursive(data, { origin: name, log });
      kernels = rep.kernels || [];
      info = { format: rep.format || (info && info.format) || '?', kernels, report: rep };
    } catch { /* mantem erro original */ }
  }
  if (!kernels.length) {
    throw Object.assign(new Error(t('fwErrNoKernel', { format: info && info.format ? info.format : '?' })), { code: 'NO_KERNEL' });
  }
  const main = kernels.find((k) => k.role === 'main')
    || kernels.find((k) => k.analysis && k.analysis.offsets && k.analysis.offsets.init_cred !== TODO && k.analysis.offsets.init_cred !== undefined)
    || kernels[0];
  if (!main || !main.analysis || !main.analysis.offsets || main.analysis.offsets.init_cred === TODO) {
    throw Object.assign(new Error(t('fwErrOffsets', { format: info && info.format ? info.format : '?' })), { code: 'NO_OFFSETS' });
  }
  return {
    ok: true, name, size: data.length, sha256: sum, md5: md5(data),
    format: (info && info.format) || (info && info.report && info.report.format) || '?',
    formatOk: true, expectedShaMatch: expectedSha256 ? true : null,
    kernels, main, info,
  };
}

/**
 * Baixa o firmware oficial pelo build-number do ECP (sem serial/MAC/device-id).
 * Tenta DoH + IP com Host header (HTTP) e cai para o hostname direto se preciso.
 */
export async function downloadOfficialFirmware(transport, {
  buildNumber, timeoutMs = 180000, maxBytes = MAX_FIRMWARE_BYTES, minBytes = 1024 * 1024,
  expectedSha256 = '', preferDoh = true, onLog = () => {},
} = {}) {
  if (!transport || typeof transport.http !== 'function') {
    throw Object.assign(new Error(t('fwErrNoTransport')), { code: 'NO_TRANSPORT' });
  }
  const build = normalizeBuildNumber(buildNumber);
  if (!build) throw Object.assign(new Error(t('fwErrBuildInvalid', { build: String(buildNumber ?? '?') })), { code: 'INVALID_BUILD' });
  const url = firmwareUrlForBuild(build);
  const attempts = [];
  let ips = [];
  if (preferDoh) {
    ips = await resolveHostDoh(transport, FIRMWARE_HOST, { onLog });
    if (ips.length) onLog(t('fwLogDohOk', { host: FIRMWARE_HOST, ip: ips[0] }), 'dim');
    else onLog(t('fwLogDohNone', { host: FIRMWARE_HOST }), 'dim');
  }
  for (const ip of ips.slice(0, 2)) attempts.push({ url: `http://${ip}/${build}`, headers: { Host: FIRMWARE_HOST }, viaDoh: true, ip });
  attempts.push({ url, headers: {}, viaDoh: false, ip: '' });
  let lastErr = null;
  for (const at of attempts) {
    try {
      onLog(t('fwLogDownload', { build, url: at.viaDoh ? `DoH ${at.ip}` : FIRMWARE_HOST }), 'info');
      const r = await httpSend(transport, {
        method: 'GET', url: at.url, headers: { Accept: '*/*', 'User-Agent': 'MiragemStudio/1.1.3', ...at.headers },
        timeoutMs, maxBytes,
      });
      if (r.status !== 200) throw new Error(t('fwErrHttp', { status: r.status }));
      const cl = Number(r.headers['content-length'] || 0);
      if (cl > 0 && cl !== r.body.length) throw new Error(t('fwErrContentLength', { expected: cl, got: r.body.length }));
      if (r.body.length < minBytes) throw new Error(t('fwErrTooSmall', { size: r.body.length, min: minBytes }));
      if (isHtmlResponse(r.body, r.headers)) throw new Error(t('fwErrHtml'));
      const analysis = await analyzeFirmwareBytes(r.body, { name: `firmware@${build}`, expectedSha256, maxBytes, log: onLog });
      return { ...analysis, build, url, resolvedIp: at.ip, viaDoh: at.viaDoh, transportUrl: at.url };
    } catch (e) {
      lastErr = e;
      onLog(t('fwLogAttemptFail', { build, err: e && e.message ? e.message : e }), 'warn');
    }
  }
  throw Object.assign(new Error(t('fwErrDownload', { build, err: lastErr && lastErr.message ? lastErr.message : '?' })), { code: 'DOWNLOAD_FAILED', cause: lastErr });
}

function slug(s) {
  return String(s || 'dispositivo').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 32) || 'dispositivo';
}
function deviceOsFull(device) {
  const base = String(device?.osVersion || device?.softwareVersion || device?.os || '').trim();
  const swb = String(device?.softwareBuild || device?.software_build || '').trim();
  if (/^\d+\.\d+\.\d+\.\d+$/.test(base)) return base;
  if (/^\d+\.\d+\.\d+$/.test(base) && /^\d+$/.test(swb)) return `${base}.${swb}`;
  if (/^\d+\.\d+\.\d+$/.test(base)) return base;
  return 'TODO';
}
function deviceModelIds(device) {
  const raw = [
    device?.modelNumber, device?.model_number, device?.modelName, device?.friendlyModelName,
    device?.modelDisplayName, device?.model, Array.isArray(device?.model_ids) ? device.model_ids : null,
  ].flat();
  const out = [];
  for (const x of raw) {
    for (const tok of String(x ?? '').trim().toUpperCase().split(/[,\s/]+/)) {
      if (!tok || ['?', 'UNKNOWN', 'UNKNOWNMODEL', 'GENERIC', 'ROKU', 'ROKUTV', 'TV', 'TODO', 'H000X'].includes(tok)) continue;
      if (!out.includes(tok)) out.push(tok);
    }
  }
  return out;
}
const hex0 = (n) => '0x' + (Number(n) >>> 0).toString(16);

/** Monta alvo candidato (nao validado) para o aparelho conectado a partir da analise. */
export function derivePortalTargetFromAnalysis(analysis, {
  device = {}, helperMd5 = TODO, helperMd5ByVersion = null, knownDoc = null, targetId = null, firmwareBuild = '', firmwareSha256 = '',
} = {}) {
  if (!analysis || !analysis.main) throw new Error(t('fwErrNoKernel', { format: '?' }));
  const main = analysis.main;
  const offs = (main.analysis && main.analysis.offsets) || {};
  const portal = (main.analysis && main.analysis.portal) || {};
  const build = normalizeBuildNumber(device.buildNumber || device.buildInfo || device.build || firmwareBuild) || firmwareBuild || TODO;
  const osFull = deviceOsFull(device);
  const modelNumber = String(device.modelNumber || device.model || '').trim();
  const modelName = String(device.modelName || device.friendlyModelName || device.modelDisplayName || '').trim();
  const model = [modelNumber, modelName && modelName !== modelNumber ? `(${modelName})` : ''].filter(Boolean).join(' ') || 'unknown';
  const modelIds = deviceModelIds(device);
  const tid = targetId || `${slug(modelNumber || model)}-${osFull !== TODO ? osFull : (build !== TODO ? build.toLowerCase() : 'derivado')}`;
  const base = makeTargetEntry(main, {
    target_id: tid, model, model_ids: modelIds, os_version: osFull, build,
    arch: 'armv7', verified: [],
    kimage: `derivado estaticamente (${analysis.format || '?'}, base=${main.base || '?'}); KASLR nao validado`,
  }, 0);
  const initUts = typeof portal.init_uts_ns === 'number' ? hex0(portal.init_uts_ns) : TODO;
  const commOff = typeof portal.task_comm_offset === 'number' ? hex0(portal.task_comm_offset) : TODO;
  const portalTodos = Array.isArray(portal.todos) ? portal.todos.slice() : [];
  const glv = Number(base.ghostlock_version);
  const helperName = glv === 3 ? 'roku161_root_orch3_v3.arm' : 'roku161_root_orch3.arm';
  const chosenHelperMd5 = (helperMd5ByVersion && helperMd5ByVersion[glv]) || helperMd5 || TODO;
  base.root_method = 'dev-portal-dcl-ghostlock';
  base.parsejson_uaf = 'patched';
  base.experimental = true;
  base.hidden = true;
  base.unofficial = true;
  base.unvalidated = true;
  base._draft = true;
  base._unverified = true;
  base.verified = [];
  base.root_chain = {
    impl: glv === 3 ? 'root_orch3_v3' : 'root_orch3',
    helper: helperName,
    helper_md5: chosenHelperMd5,
    device_uid: 33,
    portal_root: '/cgi-bin/pkgs',
    root_port: 23230,
    task_comm_offset: commOff,
    init_uts_ns: initUts,
    v_rq: glv === 3 ? '0x0' : TODO,
    derived: true,
    unvalidated: true,
    note: glv === 3
      ? 'Alvo derivado estaticamente do firmware oficial (GhostLock v3/plist 3.0); offsets/helper/superroot NAO validados na TV. Root via Portal dev DCL exige confirmacao explicita e falha fechado se faltar campo; superroot v3 usa srpatch tcp_wmem/gr_chrooted.'
      : 'Alvo derivado estaticamente do firmware oficial; offsets NAO validados na TV. Root via Portal dev DCL exige confirmacao explicita e falha fechado se faltar campo; nao reivindicar superroot/persistencia.',
  };
  base.derived_from = {
    firmware_build: build,
    firmware_sha256: firmwareSha256 || analysis.sha256 || '',
    kernel_sha256: main.raw_kernel_sha256 || '',
    kernel_md5: main.raw_kernel_md5 || '',
    format: analysis.format || '',
  };
  const todos = [...(base._todos || []), ...portalTodos];
  if (todos.length) {
    base._todos = todos;
    base._todo = todos.map((x) => `${x.field || '?'}: ${x.why || 'TODO'}`);
  }
  const readiness = portalTargetReadiness(base);
  const compare = knownDoc ? compareWithKnown(main, knownDoc) : null;
  return { target: base, readiness, compare, main, portal };
}

/** Checagem fail-closed dos campos necessarios para aplicar root no alvo derivado. */
export function portalTargetReadiness(target) {
  const missing = [];
  const errors = [];
  const warnings = [];
  if (!target || typeof target !== 'object') return { ok: false, missing: ['target'], errors: [], warnings: [], validated: false };
  const v = validateDerivedTarget(target);
  missing.push(...(v.missing || []));
  errors.push(...(v.errors || []));
  const rc = target.root_chain || {};
  if (!isHex32(rc.init_uts_ns)) missing.push('root_chain.init_uts_ns');
  if (!isHex32(rc.task_comm_offset)) missing.push('root_chain.task_comm_offset');
  if (!rc.helper_md5 || !/^[0-9a-f]{32}$/i.test(String(rc.helper_md5))) missing.push('root_chain.helper_md5');
  if (!Number.isInteger(rc.root_port) || rc.root_port < 1024 || rc.root_port > 65535) missing.push('root_chain.root_port');
  const glv = Number(target.ghostlock_version);
  if (glv === 3) {
    if (rc.helper && String(rc.helper) !== 'roku161_root_orch3_v3.arm') errors.push('root_chain.helper v3 invalido');
    if (rc.impl && String(rc.impl) !== 'root_orch3_v3') errors.push('root_chain.impl v3 invalido');
    if (!Number.isInteger(target.plist_iov) || !Number.isInteger(target.plist_addr_off) || !Number.isInteger(target.plist_namelen)) missing.push('plist_layout');
  } else if (glv === 2 && rc.helper && String(rc.helper) !== 'roku161_root_orch3.arm') {
    errors.push('root_chain.helper v2 invalido');
  }
  if (Array.isArray(target._todos) && target._todos.length) {
    for (const x of target._todos) if (x && x.field) missing.push(`todo.${x.field}`);
  }
  if (Array.isArray(target._todo) && target._todo.length) missing.push('_todo');
  const validated = !!(
    !target.unvalidated && !target._draft && !target._unverified && !rc.unvalidated &&
    Array.isArray(target.verified) && target.verified.includes('root')
  );
  if (!validated) warnings.push('unvalidated_derived_target');
  const outMissing = Array.from(new Set(missing));
  const outErrors = Array.from(new Set(errors));
  return { ok: outMissing.length === 0 && outErrors.length === 0, missing: outMissing, errors: outErrors, warnings, validated };
}

export function summarizeFirmwareAnalysis(analysis, { maxKernels = 1 } = {}) {
  if (!analysis) return null;
  const main = analysis.main || null;
  return {
    size: analysis.size || 0,
    sha256: analysis.sha256 || '',
    md5: analysis.md5 || '',
    format: analysis.format || '',
    build: analysis.build || '',
    viaDoh: !!analysis.viaDoh,
    kernels: (analysis.kernels || []).slice(0, maxKernels).map((k) => ({
      origin: k.origin || '', container: k.container || '', role: k.role || '',
      kernel: (k.kernel_info && k.kernel_info.version) || '',
      kernel_build: (k.kernel_info && k.kernel_info.build_line) || '',
      raw_kernel_sha256: k.raw_kernel_sha256 || '',
      raw_kernel_md5: k.raw_kernel_md5 || '',
      offsets_count: Object.values((k.analysis && k.analysis.offsets) || {}).filter((x) => x !== TODO && x !== undefined).length,
      portal: main && k === main && main.analysis && main.analysis.portal ? {
        init_uts_ns: main.analysis.portal.init_uts_ns, task_comm_offset: main.analysis.portal.task_comm_offset,
      } : null,
    })),
  };
}
