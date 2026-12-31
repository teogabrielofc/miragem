#!/usr/bin/env node
// roku161_portal.mjs - PC CLI wrapper for the experimental dev-portal DCL +
// GhostLock root chain (same JS core as Miragem Studio). The DCL injection is
// a legacy dev-portal path (seen on old Telstra TV 2 and still present in
// Roku OS 16.1.4); the currently validated helper/offsets and strict target
// gate remain only 3930br-16.1.4.1227 (Express 3930BR/3930X). Other builds
// fail closed until a validated target-specific helper/offsets exist.
//
// Examples:
//   ROKU_PORTAL_PASSWORD=... node tools/roku161_portal.mjs --host 192.168.1.50 --dry-run
//   ROKU_PORTAL_PASSWORD=... node tools/roku161_portal.mjs --host 192.168.1.50 --no-handoff
//   ROKU_PORTAL_PASSWORD=... node tools/roku161_portal.mjs --host 192.168.1.50
//
// No TV change happens with --dry-run (ECP device-info read only).
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as io from '../studio/electron/node-io.mjs';
import { getDeviceInfo } from '../studio/www/core/ecp.js';
import { evaluatePortalRouting, runRoku161PortalRoot, runRoku161ManagerHandoff, cleanupRoku161Temp, runPortalDclProbe } from '../studio/www/core/portal_dcl.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const transport = {
  http: io.httpRequest, tcpOpen: io.tcpOpen, tcpWrite: io.tcpWrite, tcpRead: io.tcpRead, tcpClose: io.tcpClose,
  probePort: io.probePort, scan: io.scan, localAddresses: io.localAddresses,
};

function parseArgs(argv) {
  const out = { host: '', dryRun: false, probe: false, handoff: true, timeoutMs: 90000 };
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
    else if (a === '--handoff-script') out.handoffScript = argv[++i] || '';
    else if (a === '--kernels') out.kernels = argv[++i] || '';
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

async function main() {
  let args;
  try { args = parseArgs(process.argv.slice(2)); } catch (e) { console.error(e.message); process.exit(2); }
  if (args.help || !args.host) {
    console.log('usage: ROKU_PORTAL_PASSWORD=... node tools/roku161_portal.mjs --host <tv-ip> [--dry-run] [--probe] [--no-handoff] [--timeout-ms N]');
    console.log('       --probe : generic dev-portal DCL uid33 probe/collection on any dev-mode Roku (never runs GhostLock/root)');
    console.log('       root    : automated GhostLock only for validated target 3930br-16.1.4.1227 (Express 3930BR/3930X); other builds fail closed');
    console.log('       no flash/MTD/update. DCL injection is a legacy dev-portal path (old Telstra TV 2 / still in 16.1.4).');
    process.exit(args.help ? 0 : 2);
  }
  if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(args.host)) { console.error('host IPv4 invalido'); process.exit(2); }
  const password = args.password || process.env.ROKU_PORTAL_PASSWORD || process.env.MIRAGEM_PORTAL_PASSWORD || '';
  const kernelsPath = args.kernels || path.join(ROOT, 'kernels.json');
  const helperPath = args.helper || path.join(ROOT, 'studio', 'www', 'resources', 'roku161_root_orch3.arm');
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
  else log(`root automatizado bloqueado (${gate.reason || 'target'}); sonda generica uid33 disponivel via --probe`, 'warn');
  if (args.dryRun) {
    log('dry-run: somente ECP device-info; nenhum POST ao portal/TV.', 'ok');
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
  if (!gate.ok) {
    console.error(`TV nao casa o alvo validado 16.1.4.1227 (${gate.reason}); root automatizado nao foi enviado. Use --probe para sonda generica uid33.`);
    process.exit(1);
  }
  const target = gate.target;
  const helperBytes = new Uint8Array(fs.readFileSync(helperPath));
  const tags = [];
  let rootOk = false;
  try {
    const rootRes = await runRoku161PortalRoot(transport, {
      host: args.host, password, device: meta, kernelsDoc, helperBytes, rootTimeoutMs: args.timeoutMs,
      onLog: (m, lv) => log(sanitize(m), lv || 'info'),
    });
    tags.push(...(rootRes.tempTags || []));
    if (!rootRes.ok) { console.error(`FALHOU: ${rootRes.error || '?'}`); process.exitCode = 1; return; }
    rootOk = true;
    log(`root confirmado: tcp/${rootRes.rootPort} uid=0 kernel=${rootRes.kernelOutput.split(/\n/)[0] || target.kernel}`, 'ok');
    if (args.handoff) {
      const appZipBytes = new Uint8Array(fs.readFileSync(appZipPath));
      const handoffScript = fs.readFileSync(handoffPath, 'utf8');
      const hRes = await runRoku161ManagerHandoff(transport, {
        host: args.host, password, target, appZipBytes, handoffScript, rootPort: rootRes.rootPort,
        tempTags: tags, onLog: (m, lv) => log(sanitize(m), lv || 'info'),
      });
      tags.push(...(hRes.tags || []));
      if (hRes.ok) log(`handoff: manager online root=${!!(hRes.status && hRes.status.root)} ssh=${hRes.sshOpen} (melhor esforco)`, 'ok');
      else log(`handoff nao confirmou manager/SSH (root shell 23230 continua): ${hRes.error || '?'}`, 'warn');
    }
  } finally {
    if (rootOk) {
      try { await cleanupRoku161Temp(transport, args.host, { port: 23230, tags }); } catch { /* best effort */ }
    }
  }
}

main().catch((e) => { console.error(`erro: ${sanitize(e.message || e)}`); process.exit(1); });
