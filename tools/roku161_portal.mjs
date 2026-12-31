#!/usr/bin/env node
// roku161_portal.mjs - PC CLI wrapper for the dev-portal DCL +
// GhostLock root chain (same JS core as Miragem Studio). The DCL injection is
// a legacy dev-portal path (seen on old Telstra TV 2 and still present in
// Roku OS 16.1.4); the validated target in kernels.json remains trusted, and
// other builds can auto-fetch the official firmware by ECP build-number
// (firmware.roku.com via DoH/HTTP), derive offsets statically and, only with
// explicit --allow-unvalidated-root --confirm-unvalidated, opt in to root.
//
// Examples:
//   ROKU_PORTAL_PASSWORD=... node tools/roku161_portal.mjs --host 192.168.1.50 --dry-run
//   ROKU_PORTAL_PASSWORD=... node tools/roku161_portal.mjs --host 192.168.1.50 --dry-run --derive
//   ROKU_PORTAL_PASSWORD=... node tools/roku161_portal.mjs --host 192.168.1.50 --derive --firmware-file AEH.14E01227A --emit-target /tmp/derived.json
//   ROKU_PORTAL_PASSWORD=... node tools/roku161_portal.mjs --host 192.168.1.50 --derive --allow-unvalidated-root --confirm-unvalidated --no-handoff
//
// No TV change happens with --dry-run (ECP device-info + optional firmware
// download/static analysis only).
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as io from '../studio/electron/node-io.mjs';
import { getDeviceInfo } from '../studio/www/core/ecp.js';
import { md5 } from '../studio/www/core/bytes.js';
import {
  evaluatePortalRouting, runRoku161PortalRoot, runRoku161ManagerHandoff, cleanupRoku161Temp,
  runPortalDclProbe, validatePortalRootTarget, runRoku161Persistence,
  portalHelperName, matchPortalUnvalidatedCandidate,
} from '../studio/www/core/portal_dcl.js';
import {
  downloadOfficialFirmware, analyzeFirmwareBytes, derivePortalTargetFromAnalysis,
  summarizeFirmwareAnalysis, normalizeBuildNumber, firmwareUrlForBuild,
} from '../studio/www/core/firmware.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const transport = {
  http: io.httpRequest, tcpOpen: io.tcpOpen, tcpWrite: io.tcpWrite, tcpRead: io.tcpRead, tcpClose: io.tcpClose,
  probePort: io.probePort, scan: io.scan, localAddresses: io.localAddresses,
};

function parseArgs(argv) {
  const out = {
    host: '', dryRun: false, probe: false, handoff: true, timeoutMs: 90000,
    derive: false, firmwareFile: '', firmwareSha256: '', emitTarget: '', targetId: '',
    allowUnvalidatedRoot: false, confirmUnvalidated: false, useDerived: false, superroot: true,
    persist: true, persistDisable: false, persistPurge: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--host') out.host = argv[++i] || '';
    else if (a === '--password') out.password = argv[++i] || '';
    else if (a === '--dry-run') out.dryRun = true;
    else if (a === '--probe') out.probe = true;
    else if (a === '--no-handoff' || a === '--root-only') out.handoff = false;
    else if (a === '--timeout-ms') out.timeoutMs = Number(argv[++i]) || 90000;
    else if (a === '--app-zip') out.appZip = argv[++i] || '';
    else if (a === '--helper') out.helper = argv[++i] || '';
    else if (a === '--helper-v3') out.helperV3 = argv[++i] || '';
    else if (a === '--handoff-script') out.handoffScript = argv[++i] || '';
    else if (a === '--kernels') out.kernels = argv[++i] || '';
    else if (a === '--derive') out.derive = true;
    else if (a === '--firmware-file' || a === '--update-roku' || a === '--kernel') { out.firmwareFile = argv[++i] || ''; out.derive = true; }
    else if (a === '--firmware-sha256') out.firmwareSha256 = argv[++i] || '';
    else if (a === '--emit-target') out.emitTarget = argv[++i] || '';
    else if (a === '--target-id') out.targetId = argv[++i] || '';
    else if (a === '--allow-unvalidated-root') out.allowUnvalidatedRoot = true;
    else if (a === '--confirm-unvalidated') out.confirmUnvalidated = true;
    else if (a === '--use-derived') out.useDerived = true;
    else if (a === '--no-superroot') out.superroot = false;
    else if (a === '--no-persist') out.persist = false;
    else if (a === '--persist-disable') out.persistDisable = true;
    else if (a === '--persist-purge') out.persistPurge = true;
    else if (a === '-h' || a === '--help') { out.help = true; }
    else throw new Error(`argumento desconhecido: ${a}`);
  }
  return out;
}

function log(msg, lv = 'info') {
  const line = `[16.1 ${lv}] ${msg}`;
  if (lv === 'error') console.error(line); else console.log(line);
}
function sanitize(msg) {
  return String(msg || '').replace(/password[^,;\s]*/gi, 'password=[redacted]');
}

async function obtainDerivedTarget(args, meta, kernelsDoc, helperPaths) {
  let analysis;
  if (args.firmwareFile) {
    const bytes = new Uint8Array(fs.readFileSync(args.firmwareFile));
    log(`analisando firmware local ${path.basename(args.firmwareFile)} (${bytes.length} bytes, read-only)`, 'info');
    analysis = await analyzeFirmwareBytes(bytes, {
      name: path.basename(args.firmwareFile), expectedSha256: args.firmwareSha256,
      log: (m, lv) => log(sanitize(m), lv || 'dim'),
    });
  } else {
    const buildNumber = normalizeBuildNumber(meta.buildNumber || meta.buildInfo || meta.build);
    if (!buildNumber) throw new Error('ECP sem build-number valido para obter firmware oficial');
    log(`firmware oficial: ${firmwareUrlForBuild(buildNumber)} (build ${buildNumber}; sem serial/MAC/device-id)`, 'info');
    analysis = await downloadOfficialFirmware(transport, {
      buildNumber, expectedSha256: args.firmwareSha256, timeoutMs: 180000,
      onLog: (m, lv) => log(sanitize(m), lv || 'dim'),
    });
  }
  const v2Bytes = new Uint8Array(fs.readFileSync(helperPaths[2]));
  const v3Bytes = new Uint8Array(fs.readFileSync(helperPaths[3]));
  const helperMd5ByVersion = { 2: md5(v2Bytes), 3: md5(v3Bytes) };
  const derived = derivePortalTargetFromAnalysis(analysis, {
    device: meta, helperMd5: helperMd5ByVersion[2], helperMd5ByVersion,
    knownDoc: kernelsDoc, targetId: args.targetId || null,
    firmwareBuild: analysis.build || '', firmwareSha256: analysis.sha256 || '',
  });
  const helperBytes = Number(derived.target.ghostlock_version) === 3 ? v3Bytes : v2Bytes;
  const sum = summarizeFirmwareAnalysis(analysis);
  log(`firmware OK: build=${sum.build || meta.buildNumber || '?'} size=${sum.size} sha256=${sum.sha256.slice(0, 16)}... format=${sum.format} viaDoh=${sum.viaDoh}`, 'ok');
  const main = analysis.main;
  log(`kernel: ${main.kernel_info?.version || '?'} ${main.kernel_info?.build_line || ''} base=${main.base || '?'} sha256=${String(main.raw_kernel_sha256 || '').slice(0, 16)}...`, 'info');
  const offs = derived.target.offsets || {};
  log(`alvo derivado ${derived.target.id}: build=${derived.target.build} os=${derived.target.os} kernel=${derived.target.kernel}`, 'info');
  log(`offsets derivados: ${Object.entries(offs).map(([k, v]) => `${k}=${v}`).join(' ')}`, 'dim');
  log(`portal: init_uts_ns=${derived.target.root_chain.init_uts_ns} task_comm_offset=${derived.target.root_chain.task_comm_offset} helper=${derived.target.root_chain.helper} helper_md5=${derived.target.root_chain.helper_md5}`, 'info');
  if (derived.compare) {
    for (const c of derived.compare) {
      if (c.exact_match || (c.known_target || '').includes('16.1.4')) {
        log(`comparacao vs ${c.known_target}: exact=${c.exact_match} mismatches=${JSON.stringify(c.offsets_mismatches)} missing=${JSON.stringify(c.offsets_missing)}`, c.exact_match ? 'ok' : 'warn');
      }
    }
  }
  if (!derived.readiness.ok) {
    log(`alvo derivado INCOMPLETO (root fail-closed): missing=${derived.readiness.missing.join(', ')} errors=${derived.readiness.errors.join(', ')}`, 'warn');
  } else {
    log(`alvo derivado pronto estaticamente (NAO validado na TV${derived.readiness.validated ? '' : '; exige confirmacao explicita para root'})`, 'warn');
  }
  if (args.emitTarget) {
    fs.writeFileSync(args.emitTarget, JSON.stringify(derived.target, null, 2) + '\n');
    log(`alvo derivado exportado para ${args.emitTarget} (somente JSON/metadados; sem firmware)`, 'ok');
  }
  return { derived, analysis, helperBytes };
}

async function main() {
  let args;
  try { args = parseArgs(process.argv.slice(2)); } catch (e) { console.error(e.message); process.exit(2); }
  if (args.help || !args.host) {
    console.log('usage: ROKU_PORTAL_PASSWORD=... node tools/roku161_portal.mjs --host <tv-ip> [--dry-run] [--probe] [--no-handoff] [--timeout-ms N]');
    console.log('       --derive [--firmware-file F] [--firmware-sha256 HEX] [--emit-target F]');
    console.log('                 : baixa firmware oficial pelo build-number (DoH/HTTP), analisa e deriva offsets/alvo (sem tocar na TV)');
    console.log('       --allow-unvalidated-root --confirm-unvalidated : opt-in explicito para root em alvo derivado NAO validado');
    console.log('       --use-derived : forca usar o alvo derivado do firmware mesmo quando o alvo validado casaria');
    console.log('       --no-superroot : pula o superroot automatico (default: aplica os 12 flags via srpatch step --no-prim + probes)');
    console.log('       --no-handoff   : pula o handoff automatico manager 8090/SSH 22');
    console.log('       --no-persist   : pula a instalacao automatica do root persistente (hook NVRAM S20nvram_sharedobject)');
    console.log('       --persist-disable | --persist-purge : desativa/remove o bundle persistente via shell root');
    console.log('       --probe : generic dev-portal DCL uid33 probe/collection on any dev-mode Roku (never runs GhostLock/root)');
    console.log('       --helper-v3 PATH : helper GhostLock v3 (default studio/www/resources/roku161_root_orch3_v3.arm)');
  console.log('       root    : validated target 3930br-16.1.4.1227 stays trusted; hidden 4200x-16.1.4.1227 (v3) and derived targets require explicit opt-in');
    console.log('       no flash/MTD/update. DCL injection is a legacy dev-portal path (old Telstra TV 2 / still in 16.1.4).');
    process.exit(args.help ? 0 : 2);
  }
  if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(args.host)) { console.error('host IPv4 invalido'); process.exit(2); }
  const password = args.password || process.env.ROKU_PORTAL_PASSWORD || process.env.MIRAGEM_PORTAL_PASSWORD || '';
  const kernelsPath = args.kernels || path.join(ROOT, 'kernels.json');
  const helperPaths = {
    2: args.helper || path.join(ROOT, 'studio', 'www', 'resources', 'roku161_root_orch3.arm'),
    3: args.helperV3 || path.join(ROOT, 'studio', 'www', 'resources', 'roku161_root_orch3_v3.arm'),
  };
  const helperPath = helperPaths[2];
  const srpatchPath = path.join(ROOT, 'apps', 'miragem-roku', 'bin', 'srpatch');
  const handoffPath = args.handoffScript || path.join(ROOT, 'studio', 'www', 'resources', 'roku161_handoff.sh');
  const appZipPath = args.appZip || path.join(ROOT, 'apps', 'miragem-roku', 'dist', 'miragem-roku.zip');
  let kernelsDoc;
  try { kernelsDoc = JSON.parse(fs.readFileSync(kernelsPath, 'utf8')); }
  catch (e) { console.error(`kernels.json: ${e.message}`); process.exit(2); }

  const dev = await getDeviceInfo(transport, args.host, { port: 8060, timeoutMs: 4500 });
  if (!dev.ok) { console.error(`ECP /query/device-info falhou: ${dev.error || dev.status}`); process.exit(1); }
  const d = dev.data;
  const meta = {
    modelNumber: d.modelNumber, modelName: d.modelName, friendlyModelName: d.friendlyModelName,
    modelDisplayName: d.modelName || d.friendlyModelName, osVersion: d.softwareVersion, softwareBuild: d.softwareBuild,
    buildNumber: d.buildNumber, model: d.modelNumber, hw: d.hw || '',
  };
  const routing = evaluatePortalRouting(meta, kernelsDoc);
  const gate = routing.gate || { ok: false, reason: 'no_kernels' };
  log(`OS ${routing.osVersion || '?'} (${routing.family}) · rota=${routing.autoMethod} · metodos=${routing.availableMethods.join('+')}`, 'info');
  if (gate.ok) log(`alvo validado ${gate.target.id} · build ${gate.target.build} · kernel ${gate.target.kernel} (root automatizado permitido)`, 'ok');
  else log(`root automatizado bloqueado (${gate.reason || 'target'}); --derive deriva do firmware oficial; --probe sonda uid33`, 'warn');

  let derivedRes = null;
  if (args.derive) {
    try {
      derivedRes = await obtainDerivedTarget(args, meta, kernelsDoc, helperPaths);
    } catch (e) {
      console.error(`derivacao falhou: ${sanitize(e.message || e)}`);
      process.exit(1);
    }
  }

  if (args.dryRun) {
    log('dry-run: ECP device-info (+ derivacao opcional); nenhum POST ao portal/TV.', 'ok');
    return;
  }
  if (!password) { console.error('defina ROKU_PORTAL_PASSWORD (senha do portal dev; nao e gravada)'); process.exit(2); }
  if (args.probe) {
    const probe = await runPortalDclProbe(transport, {
      host: args.host, password,
      onLog: (m, lv) => log(sanitize(m), lv || 'info'),
    });
    if (!probe.ok) { console.error(`probe falhou: ${probe.error || '?'}`); process.exitCode = 1; return; }
    log(`probe generico ok: uid=${probe.uid || (probe.uid33 ? '33' : '?')} (sem GhostLock/root)`, probe.uid33 ? 'ok' : 'warn');
    return;
  }

  let target = gate.target;
  let useDerived = false;
  let unvalidatedStatic = false;
  if (!gate.ok || args.useDerived) {
    if (derivedRes) {
      const readiness = validatePortalRootTarget(derivedRes.derived.target);
      if (!readiness.ok) {
        console.error(`root fail-closed: alvo derivado incompleto (${[...readiness.missing, ...readiness.errors].join(', ')}). Nada foi enviado a TV.`);
        process.exit(1);
      }
      if (!(args.allowUnvalidatedRoot && args.confirmUnvalidated)) {
        log(`alvo derivado ${derivedRes.derived.target.id} NAO validado; root nao enviado. Use --allow-unvalidated-root --confirm-unvalidated para opt-in explicito.`, 'warn');
        process.exitCode = 0;
        return;
      }
      target = derivedRes.derived.target;
      useDerived = true;
    } else {
      const cand = routing.candidate || matchPortalUnvalidatedCandidate(meta, kernelsDoc);
      if (!cand.ok || !cand.target) {
        console.error(`TV nao casa o alvo validado aceito (${gate.reason}); use --derive para derivar do firmware oficial ou --probe para sonda uid33.`);
        process.exit(1);
      }
      if (!(args.allowUnvalidatedRoot && args.confirmUnvalidated)) {
        log(`alvo ${cand.target.id} (${cand.target.kernel}) e NAO validado; root nao enviado. Use --allow-unvalidated-root --confirm-unvalidated para opt-in explicito.`, 'warn');
        process.exitCode = 1;
        return;
      }
      const readiness = validatePortalRootTarget(cand.target);
      if (!readiness.ok) {
        console.error(`root fail-closed: alvo nao validado incompleto (${[...readiness.missing, ...readiness.errors].join(', ')}). Nada foi enviado a TV.`);
        process.exit(1);
      }
      target = cand.target;
      unvalidatedStatic = true;
    }
    log(`AVISO: root em alvo ${useDerived ? 'DERIVADO/' : ''}NAO VALIDADO ${target.id} (${target.build}, ${target.kernel}); confirmacao explicita recebida. Root/superroot em RAM; persistencia NVRAM reversivel se habilitada (padrao).`, 'warn');
  }
  if (!target) { console.error('alvo ausente'); process.exit(1); }
  const selectedHelperPath = helperPaths[Number(target.ghostlock_version) === 3 ? 3 : 2];
  const helperBytes = derivedRes && useDerived ? derivedRes.helperBytes : new Uint8Array(fs.readFileSync(selectedHelperPath));
  log(`helper: ${portalHelperName(target)} md5=${md5(helperBytes)}`, 'info');
  const srpatchBytes = args.superroot ? new Uint8Array(fs.readFileSync(srpatchPath)) : null;
  if (args.superroot && !srpatchBytes.length) { console.error('srpatch ausente para superroot automatico'); process.exit(1); }
  const tags = [];
  let rootOk = false;
  let rootPort = 23230;
  try {
    const rootRes = await runRoku161PortalRoot(transport, {
      host: args.host, password, device: meta, kernelsDoc, helperBytes,
      srpatchBytes, applySuperroot: args.superroot,
      derivedTarget: useDerived ? target : null,
      allowUnvalidated: useDerived || unvalidatedStatic, confirmUnvalidated: useDerived || unvalidatedStatic,
      rootTimeoutMs: args.timeoutMs,
      onLog: (m, lv) => log(sanitize(m), lv || 'info'),
      onStage: (st) => log(`estagio: ${st}`, 'dim'),
    });
    tags.push(...(rootRes.tempTags || []));
    if (!rootRes.ok) { console.error(`FALHOU: ${rootRes.error || '?'}`); process.exitCode = 1; return; }
    rootOk = true;
    rootPort = rootRes.rootPort || target.root_chain?.root_port || 23230;
    log(`root confirmado: tcp/${rootPort} uid=0 kernel=${rootRes.kernelOutput.split(/\n/)[0] || target.kernel}`, 'ok');
    if (args.superroot) {
      const sr = rootRes.superroot;
      if (!sr) { log('superroot: nao executado (sem resultado)', 'error'); process.exitCode = 1; }
      else {
        const pr = (sr.probeResults || []).map((x) => `${x.name}=${x.ok ? 'OK' : 'FAIL'}`).join(' ');
        log(`superroot: ok=${sr.ok} verified=${sr.verified} flags=${(sr.applied || []).length}/${(target.superroot?.apply || []).length} lock=${sr.lock ?? '?'}`, sr.ok ? 'ok' : 'error');
        log(`superroot probes: ${pr || 'nenhum'}`, sr.ok ? 'ok' : 'warn');
        if (!sr.ok) {
          log(`superroot falhou: ${sr.error || '?'}${sr.rollback ? ` rollback(restored=${(sr.rollback.restored||[]).length},failed=${(sr.rollback.failed||[]).length})` : ''}`, 'error');
          process.exitCode = 1;
        }
      }
    }
    const appZipBytes = new Uint8Array(fs.readFileSync(appZipPath));
    const handoffScript = fs.readFileSync(handoffPath, 'utf8');
    let handoffOk = true;
    if (args.handoff) {
      log('handoff automatico manager 8090/SSH 22...', 'info');
      const hRes = await runRoku161ManagerHandoff(transport, {
        host: args.host, password, target, appZipBytes, handoffScript, rootPort,
        tempTags: tags, onLog: (m, lv) => log(sanitize(m), lv || 'info'),
        onStage: (st) => log(`estagio handoff: ${st}`, 'dim'),
      });
      tags.push(...(hRes.tags || []));
      handoffOk = !!hRes.ok;
      log(`handoff status: manager8090=${hRes.managerOnline ? 'online' : 'offline'} ssh22=${hRes.sshOpen ? 'open' : 'closed'} root=${hRes.status ? String(!!hRes.status.root) : '?'}`, hRes.ok ? 'ok' : 'warn');
      if (!hRes.ok) log(`handoff nao confirmou manager/SSH (root shell ${rootPort} continua): ${hRes.error || '?'}`, 'warn');
    } else log('handoff pulado (--no-handoff)', 'dim');
    if (args.persistDisable || args.persistPurge) {
      const act = args.persistPurge ? 'purge' : 'disable';
      log(`persistencia: acao ${act}...`, 'info');
      const pRes = await runRoku161Persistence(transport, { host: args.host, rootPort, target, action: act, onLog: (m, lv) => log(sanitize(m), lv || 'info') });
      if (!pRes.ok) { log(`persistencia ${act} falhou: ${pRes.error || '?'}`, 'error'); process.exitCode = 1; }
      else log(`persistencia ${act} ok: hook=${pRes.enabled ? 'enabled' : 'disabled'}`, 'ok');
    } else if (args.persist) {
      const canPersist = rootRes.ok && (!args.superroot || rootRes.superrootVerified) && handoffOk;
      if (!canPersist) {
        log(`persistencia nao instalada (root/superroot/handoff incompletos ok=${rootRes.ok} superroot=${!!rootRes.superrootVerified} handoff=${handoffOk})`, 'warn');
      } else {
        log('persistencia automatica via hook NVRAM /nvram/SharedObjectNumPages (boot uid501 -> root_orch3 -> superroot -> handoff)...', 'info');
        const pRes = await runRoku161Persistence(transport, {
          host: args.host, rootPort, target, helperBytes, srpatchBytes, appZipBytes, handoffScript,
          action: 'enable', onLog: (m, lv) => log(sanitize(m), lv || 'info'),
        });
        if (!pRes.ok) { log(`persistencia falhou: ${pRes.error || '?'}`, 'error'); process.exitCode = 1; }
        else log(`persistencia habilitada: hook=${pRes.hook} arquivos=${pRes.files} bundle_md5=${pRes.bundleMd5.slice(0, 12)} (ativa no proximo boot; sem portal/senha/UAF)`, 'ok');
      }
    } else log('persistencia pulada (--no-persist)', 'dim');
  } finally {
    if (rootOk) {
      try { await cleanupRoku161Temp(transport, args.host, { port: rootPort, tags }); } catch { /* best effort */ }
    }
  }
}

main().catch((e) => { console.error(`erro: ${sanitize(e.message || e)}`); process.exit(1); });
