import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { unzipSync } from 'fflate';
import { STUDIO_DIR } from './helpers.mjs';

const REPO = path.resolve(STUDIO_DIR, '..');
const read = (p) => fs.readFileSync(path.join(REPO, p), 'utf8');
const BRS_REL = 'apps/miragem-roku/components/MiragemScene.brs';

function declIndex(src, name) {
  let best = -1;
  for (const prefix of ['function ', 'sub ']) {
    const i = src.indexOf(prefix + name + '(');
    if (i >= 0 && (best < 0 || i < best)) best = i;
  }
  return best;
}

function fnBody(src, name, nextName) {
  const start = declIndex(src, name);
  assert.ok(start >= 0, 'funcao/sub ausente: ' + name);
  let end = -1;
  if (nextName) {
    for (const prefix of ['function ', 'sub ']) {
      const i = src.indexOf(prefix + nextName + '(', start + 1);
      if (i > start && (end < 0 || i < end)) end = i;
    }
  }
  return src.slice(start, end > start ? end : start + 12000);
}

test('descoberta ParseJSON (issue #3): diagnostico de alinhamento/leitura curta, guardas e sem escrita', () => {
  const brs = read(BRS_REL);

  // Bucket 256B: nao assumir 4K, nao mascarar para 4K.
  assert.ok(brs.includes('function dynAlignLabel(addr as LongInteger) as String'));
  // P-spray marker (0x5050505A) seen on second run in same session/16.0.4: never accept as classHigh3
  assert.ok(brs.includes('h <> &h505050'));
  assert.ok(brs.includes('high3 <> &h505050'));
  assert.ok(brs.includes('marcador P-spray 0x505050'));
  assert.ok(brs.includes('if (addr and &hfff) = 0 then return "4K"'));
  assert.ok(brs.includes('if (addr and 255) = 0 then return "256B"'));
  assert.ok(brs.includes('page = (leak >> 8) * 256'), 'bucket 256B deve continuar sendo classHigh3 << 8');
  const prep = fnBody(brs, 'dynPrepareParseJson', 'findParseJsonTarget');
  assert.ok(prep.includes('align = dynAlignLabel(page)'));
  assert.ok(prep.includes('nao exigir alinhamento 4K'));
  assert.ok(prep.includes('st["discPageAlign"] = align'));
  assert.equal(/Int\(page\s*\/\s*4096\)\s*\*\s*4096/.test(prep), false, 'nao pode arredondar o bucket de classes para 4K');

  // Leituras curtas/NUL: contar em vez de exigir Count()=12 silenciosamente.
  assert.equal(brs.includes('if b.Count() = 12 then'), false, 'varredura nao pode exigir exatamente 12 bytes');
  assert.ok(prep.includes('if cnt >= 12 then'));
  assert.ok(prep.includes('scanShort = scanShort + 1'));
  assert.ok(prep.includes('scanEmpty = scanEmpty + 1'));
  assert.ok(prep.includes('scanNameShort = scanNameShort + 1'));
  assert.ok(prep.includes('scanMaxLen'));
  assert.ok(prep.includes('curtos/NUL='));
  assert.ok(prep.includes('leituras curtas/NUL impedem header de 12B'));
  assert.ok(prep.includes('st["dynScan"] = { bucket: page, align: align'));
  assert.ok(brs.includes('sub dynNote(st as Object, msg as String)'));
  assert.ok(brs.includes('function dynWalkSummary(st as Object) as String'));
  assert.ok(brs.includes('function dynLibScanSummary(st as Object) as String'));
  assert.ok(brs.includes('MIRAGEM: dyn diag '));

  // Walk: nunca GetSignedLong antes de Count() >= 12; motivo de saida e ciclo.
  const walk = fnBody(brs, 'dynFindClassByName', 'dynFindLibBaseByReader');
  assert.ok(walk.includes('if bh < 12 then'));
  assert.ok(walk.indexOf('if bh < 12 then') < walk.indexOf('b.GetSignedLong(1)'), 'guard de header antes de GetSignedLong');
  assert.ok(walk.includes('exitWhy = "name_ptr_invalid"'));
  assert.ok(walk.includes('exitWhy = "short_header('));
  assert.ok(walk.includes('exitWhy = "header_empty"'));
  assert.ok(walk.includes('exitWhy = "cycle"'));
  assert.ok(walk.includes('exitWhy = "step_limit"'));
  assert.ok(walk.includes('exitWhy = "next_out_of_region"'));
  assert.ok(walk.includes('st["dynWalk"] = {'));
  assert.ok(walk.includes('maxHeaderLen'));
  assert.equal(/GetSignedLong\(2\)/.test(walk.slice(0, walk.indexOf('if bh < 12 then'))), false);

  // Reader: setup invalido e vazio nao viram resultado stale/crash.
  const setup = fnBody(brs, 'dynSetupReader', 'dynFakeRead');
  assert.ok(setup.includes('st["readerOk"] = false'));
  assert.ok(setup.includes('if j = invalid then'));
  assert.ok(setup.includes('st["rJ"] = invalid'));
  const fakeRead = fnBody(brs, 'dynFakeRead', 'dynCleanupReader');
  assert.ok(fakeRead.includes('if rys = invalid then'));
  assert.ok(fakeRead.includes('if rj = invalid then'));
  assert.ok(fakeRead.includes('if v = invalid or (type(v) <> "String" and type(v) <> "roString") then'));
  assert.ok(fakeRead.includes('return CreateObject("roByteArray")'));

  // Header NUL-truncado (16.0.4 build 853): reconstruir relendo no endereco
  // seguinte (endereco-relativo), sem cruzar pagina 4K nem inventar NUL
  // quando a leitura real continua; leitura completa e no-op (15.0.4/15.3.4).
  assert.ok(brs.includes('function dynGrowBytes('));
  assert.ok(brs.includes('function dynReadBytesAt('));
  assert.ok(brs.includes('function dynReadHeaderBytes('));
  assert.ok(brs.includes('sub dynProbeClassLayout('));
  const grow = fnBody(brs, 'dynGrowBytes', 'dynReadBytesAt');
  assert.ok(grow.includes('pageEnd = (addr - (addr mod 4096)) + 4096'));
  assert.ok(grow.includes('if raw >= maxLen then'));
  assert.ok(grow.includes('if pageRemain < limit then limit = pageRemain'));
  assert.ok(grow.includes('if limit <= 0 then return empty'));
  assert.ok(grow.includes('c = dynFakeRead(st, domain, addr + cur)'));
  assert.ok(grow.includes('if addr + cur >= pageEnd then exit while'));
  assert.ok(grow.includes('if m <= 0 then'));
  assert.ok(grow.includes('hx = hx + "00"'));
  assert.ok(grow.includes('st["dynReadInvalid"] = true or st["dynReadUnavailable"] = true'));
  assert.equal(grow.includes('pos = raw + 1'), false, 'sem pular cegamente o byte apos leitura curta');
  const hdr = fnBody(brs, 'dynReadHeaderBytes', 'dynWordHexFromBa');
  assert.ok(hdr.includes('dynGrowBytes(st, domain, cls, 12, b)'));
  assert.ok(hdr.includes('st["dynHdrRaw12"] = st["dynHdrRaw12"] + 1'));
  assert.ok(hdr.includes('st["dynHdrShortRaw"] = st["dynHdrShortRaw"] + 1'));
  assert.ok(hdr.includes('st["dynHdrRecovered"] = st["dynHdrRecovered"] + 1'));
  assert.ok(hdr.includes('st["dynHdrPageEdge"] = st["dynHdrPageEdge"] + 1'));
  assert.ok(hdr.includes('dynNote(st, "hdr rec 0x"'));
  assert.ok(walk.includes('b = dynReadHeaderBytes(st, domain, cls)'));
  assert.ok(walk.includes('exitWhy = "reader_invalid"'));
  assert.ok(walk.includes('namep < region or namep >= region + 16777216'));
  assert.ok(walk.includes('nxt < region or nxt >= region + 16777216'));
  assert.ok(walk.includes('hdrRaw12: hdrRaw12'));
  assert.ok(walk.includes('hdrRec: hdrRec'));
  assert.ok(walk.includes('hdrPage: hdrPageEdge'));
  assert.ok(walk.includes('hdrRaw12=" + Str(hdrRaw12)'));
  assert.ok(walk.includes('hdrRec=" + Str(hdrRec)'));
  assert.ok(walk.includes('hdrPage=" + Str(hdrPageEdge)'));
  assert.ok(brs.includes('hdrRaw12=" + Str(raw12)'));
  assert.ok(brs.includes('hdrRec=" + Str(rec)'));
  assert.ok(brs.includes('hdrPage=" + Str(pageEdge)'));
  // Nome ASCII (sem NUL interno) nao e reconstruido; e aceito antes de validar next.
  assert.ok(walk.includes('nb = dynFakeRead(st, domain, namep)'));
  assert.equal(walk.includes('dynReadBytesAt(st, domain, namep'), false, 'nao reconstroi/nao inventa zero no nome');
  const idxNameOk = walk.indexOf('if nb.ToHexString() = wantHex then');
  const idxNextChk = walk.indexOf('if nxt = cls then');
  assert.ok(idxNameOk > 0 && idxNextChk > idxNameOk, 'nome valido deve retornar antes de rejeitar next=0');
  // Varredura limita nome a regiao de 16 MB (libBrightScript pode cruzar 1 MB,
  // ex.: classe 0x43908b00/name 0x438f1b5c) e conta fora.
  assert.ok(prep.includes('region = page and &hff000000'));
  assert.ok(prep.includes('np > 4096 and np >= region and np < region + 16777216'));
  const findlibfake = fnBody(brs, 'dynFindLibBaseByFake', 'dynPrepareParseJson');
  assert.ok(findlibfake.includes('page = startAddr - (startAddr mod 4096)'));
  assert.equal(findlibfake.includes('Int(startAddr / 4096) * 4096'), false, 'endereco libc >0x7fffffff nao pode estourar 32-bit');
  // AOC 8300X (patch v2): diagnostico libcscan + janela de 15 MB (&hF00004).
  assert.ok(findlibfake.includes('function dynFindLibBaseByFake(st as Object, v as Object, W as LongInteger, startAddr as LongInteger) as LongInteger'));
  assert.ok(findlibfake.includes('okN = 0') && findlibfake.includes('badN = 0'));
  assert.ok(findlibfake.includes('if val >= 0 then okN = okN + 1 else badN = badN + 1'));
  assert.ok(findlibfake.includes('dynNote(st, "libcscan start=0x"'));
  assert.ok(findlibfake.includes('pageFinal=0x'));
  assert.ok(findlibfake.includes('ok=" + Str(okN).Trim() + " bad=" + Str(badN).Trim()'));
  assert.ok(prep.includes('buf2 = dynChooseBufBase(strtod, &hF00004)'), 'janela libc 15 MB do patch AOC');
  assert.equal(prep.includes('dynChooseBufBase(strtod, &h400104)'), false, 'janela antiga de 4 MB removida');
  assert.ok(prep.includes('libcBase = dynFindLibBaseByFake(st, v2, buf2, strtod)'));
  // fallback AOC e apenas um aviso manual (sem GhostLock/automatico)
  const fallback = fnBody(brs, 'startFallback', 'startParseJsonInstall');
  assert.ok(fallback.includes('AOC 8300X'));
  assert.ok(fallback.includes('dev-system-spi'));
  assert.ok(fallback.includes('SEM GhostLock/gx_bind_soft'));
  assert.ok(fallback.includes('pkg:/data/aoc8300x/'));
  const findlibreader = fnBody(brs, 'dynFindLibBaseByReader', 'dynFullFakeGroom');
  assert.ok(findlibreader.includes('page = ptr - (ptr mod 4096)'));
  assert.ok(prep.includes('scanNameOut = scanNameOut + 1'));
  assert.ok(prep.includes('name fora='));
  assert.ok(prep.includes('dynProbeClassLayout(st, domain, found, page)'));
  assert.ok(prep.includes('dynHdrRaw12: 0'));
  assert.ok(prep.includes('dynHdrPageEdge: 0'));

  // Diagnostico de layout/reader (passivo): prev-4, +8 nome, big-endian
  // guardado pela pagina 4K conhecida, leituras raw0/+1/+4 e limites de pagina.
  const probe = fnBody(brs, 'dynProbeClassLayout', 'dynFindClassByName');
  assert.ok(probe.includes('found - 4'));
  assert.ok(probe.includes('prev-4='));
  assert.ok(probe.includes('offF >= 4'));
  assert.ok(probe.includes('offF <= &hffe'));
  assert.ok(probe.includes('offF <= &hffb'));
  assert.ok(probe.includes('found + 1'));
  assert.ok(probe.includes('found + 4'));
  assert.ok(probe.includes('raw0=') && probe.includes('+1=') && probe.includes('+4='));
  assert.ok(probe.includes('page4k = page - (page mod 4096)'));
  assert.ok(probe.includes('if beVal >= page4k and beVal < page4k + 4096 then'));
  assert.ok(probe.includes('be_fora_4k(leitura ignorada)'));
  assert.ok(probe.includes('layout roString=0x'));
  assert.ok(probe.includes('reader roString=0x'));
  for (const forbidden of ['SetEntry(', 'gx_bind', 'GhostLock', 'applySysGot', 'FromAsciiString(']) {
    assert.equal(probe.includes(forbidden), false, 'probe de layout nao deve escrever/executar ' + forbidden);
    assert.equal(grow.includes(forbidden), false, 'grow de leitura nao deve escrever/executar ' + forbidden);
  }

  // Scan ELF: limite de leituras vazias consecutivas e resumo.
  const libscan = fnBody(brs, 'dynFindLibBaseByReader', 'dynFullFakeGroom');
  assert.ok(libscan.includes('if emptyStreak >= 128 then'));
  assert.ok(libscan.includes('exitWhy = "empty_streak_128"'));
  assert.ok(libscan.includes('st["dynLibScan"] = {'));

  // Resumo do instalador mostra diagnostico, nao mascara falha.
  assert.ok(prep.includes('dynFailSummary(st,'));
  assert.ok(brs.includes('sub dynFailSummary(st as Object, msg as String)'));
  const startInst = brs.slice(brs.indexOf('sub startParseJsonInstall()'));
  assert.ok(startInst.includes('stD["dynDiag"]'));
  assert.ok(startInst.includes('instLogLine("  " + stD["dynDiag"][iD])'));

  // A descoberta nao pode ganhar escrita/GhostLock (Val("1") so resolve o binding
  // de strtod depois de ELF/GOT/libc validados; nao e escrita na GOT/kernel).
  for (const forbidden of ['SetEntry(', 'gx_bind', 'GhostLock', 'applySysGot']) {
    assert.equal(prep.includes(forbidden), false, 'dynPrepareParseJson nao deve chamar ' + forbidden);
  }
  const groom = fnBody(brs, 'dynFullFakeGroom', 'dynFaByte');
  assert.ok(groom.includes('fake groom recusado: ponteiro com byte zero'));
});

test('docs issue #3: relato 16.0.4 build 853 honesto (historico + validacao parcial 3940X2)', () => {
  const uaf = read('docs/PARSEJSON-UAF.md');
  assert.match(uaf, /16\.0\.4 build 853/);
  assert.match(uaf, /issue #3/i);
  assert.match(uaf, /não validado/i);
  assert.match(uaf, /0x455D9B/i);
  assert.match(uaf, /0x455D9BD4/i);
  assert.match(uaf, /não 4K-alinhado|não.*4K/i);
  assert.match(uaf, /NUL/i);
  assert.match(uaf, /name_ptr_invalid/);
  assert.match(uaf, /previous/i);
  assert.match(uaf, /big-endian/i);
  assert.match(uaf, /proveniência/i);
  assert.match(uaf, /endereço-relativo/i);
  assert.match(uaf, /reconstrói headers/i);
  assert.match(uaf, /prev-4/);
  assert.match(uaf, /raw0\/\+1\/\+4/);
  assert.match(uaf, /correção candidata/i);
  assert.match(uaf, /não foi testada em hardware/i);
  assert.match(uaf, /3940X2\/3940BR2/);
  assert.match(uaf, /hdrRaw12/);
  assert.match(uaf, /hdrRec/);
  assert.match(uaf, /hdrPage/);
  assert.match(uaf, /Express 4K/i);
  assert.match(uaf, /3940BR2/);
  assert.match(uaf, /E4H\.04E00853A/);
  assert.match(uaf, /0x440B9B5A/i);
  assert.match(uaf, /0x5050505A/i);
  assert.equal(/não se comportam como o mesmo buffer/i.test(uaf), false);
  assert.match(uaf, /não[\s>]*atualize/i);
  assert.equal(/(foi corrigido|está suportado|suportado plenamente|resolve o 16\.0\.4)/i.test(uaf), false);

  for (const [file, label] of [
    ['docs/PORTING.md', 'PORTING'],
    ['docs/TESTERS.md', 'TESTERS'],
    ['README.md', 'README'],
    ['apps/miragem-roku/README.md', 'app README'],
  ]) {
    const txt = read(file);
    assert.match(txt, /16\.0\.4 build 853/, label + ' deve citar 16.0.4 build 853');
    assert.match(txt, /issue #3/i, label + ' deve citar issue #3');
    assert.match(txt, /não\s+(é\s+)?(validado|validada|validados|suportado)|seguem não validados|seguem não validadas/i, label + ' deve manter o limite de validacao');
  }
  const porting = read('docs/PORTING.md');
  assert.match(porting, /leituras curtas\/NUL|leituras.*NUL/i);
  assert.match(porting, /previous/);
  assert.match(porting, /256B|256 B/);
  assert.match(porting, /endereço-relativas confirmadas/i);
  assert.match(porting, /reconstrói o header/i);
  assert.match(porting, /hdrRaw12/);
  assert.match(porting, /hdrRec/);
  assert.match(porting, /Express 4K/i);
});

test('fallback uid501 (issue #18): u501sh como filho limpo + cleanup de fake refs antes do fallback', () => {
  const brs = read(BRS_REL);

  // startU501Cmd: mesmo cuidado de higiene do ghostLaunchCmd/rootagent_clean:
  // fecha fds 3..127 herdados, cd /, setsid, env minimo com fallback, mantem
  // killall/sleep/marcador e nao bloqueia o Val(cmd)->system() do app.
  const cmd = fnBody(brs, 'startU501Cmd', 'runValCmd');
  assert.ok(cmd.includes('chmod 755 /tmp/appx'));
  assert.ok(cmd.includes('/bin/busybox killall u501sh'));
  assert.ok(cmd.includes('sleep 1;'));
  assert.ok(cmd.includes('cd /;'), 'deve sair do cwd do plugin');
  assert.ok(cmd.includes('i=3'), 'deve fechar fds 3..127 (preserva 0..2 em /dev/null)');
  assert.ok(cmd.includes('i -lt 128'));
  assert.ok(cmd.includes('eval ""exec $i>&-""'), 'deve fechar fds herdados como ghostLaunchCmd');
  assert.ok(cmd.includes('env -i PATH=/bin:/sbin:/usr/bin:/usr/sbin HOME=/'), 'deve sanitizar ambiente');
  assert.ok(cmd.includes('/bin/busybox setsid /tmp/appx/u501sh 2223'));
  assert.ok(cmd.includes('</dev/null >/dev/null 2>&1 &'), 'deve destacar o filho sem prender stdio');
  assert.ok(cmd.includes('echo U501SH_STARTED > $d/u501.log'));
  assert.equal(cmd.includes('( /bin/busybox setsid /tmp/appx/u501sh 2223 >/dev/null 2>&1 </dev/null & )'), false, 'nao usar o launch antigo sem fechar fds 3..127');

  // Cleanup: solta refs fake/UAF pesadas e mantem so strings de UI/log.
  assert.ok(brs.includes('sub dynCleanupDiscoveryState()'));
  const cleanup = fnBody(brs, 'dynCleanupDiscoveryState', 'dynGrowBytes');
  for (const field of ['discV1', 'discV2', 'fakeJs', 'fakeHolds', 'leakRefs', 'setupRefs', 'leakHold', 'leakDrain', 'leakJ', 'leakX', 'rJ', 'rYs', 'out', 'keep', 'spray']) {
    assert.ok(cleanup.includes('st["' + field + '"] = invalid'), 'cleanup deve invalidar ' + field);
  }
  assert.ok(cleanup.includes('m.installer.hold = invalid'));
  assert.ok(cleanup.includes('dynCleanupReader(st)'));
  assert.ok(cleanup.includes('m.installer.disc = invalid'));
  assert.ok(cleanup.includes('m.installer.discOk = false'));

  // Fallback restaura GOT e limpa refs antes de ficar na tela de fallback.
  const fallback = fnBody(brs, 'startFallback', 'startParseJsonInstall');
  assert.ok(fallback.includes('restoreGot(false)'));
  assert.ok(fallback.includes('dynCleanupDiscoveryState()'));
  assert.ok(fallback.indexOf('restoreGot(false)') < fallback.indexOf('dynCleanupDiscoveryState()'));
  assert.ok(fallback.includes('m.installer.stage = "fallback"'));

  // Caminho unsupported (descoberta falhou) tambem limpa refs parciais.
  const install = fnBody(brs, 'startParseJsonInstall', 'installerWaitTick');
  assert.ok(install.includes('dynCleanupDiscoveryState()'));
  assert.ok(install.includes('restoreGot(false)'));
  assert.ok(install.indexOf('stD["dynDiag"]') < install.lastIndexOf('dynCleanupDiscoveryState()'), 'diag deve ser exibido antes do cleanup');

  // Fluxo validado: apos DONE/erro/timeout tambem solta refs (apos restoreGot).
  const waitTick = fnBody(brs, 'installerWaitTick', 'renderInstallerView');
  assert.ok(waitTick.includes('restoreGot(false)'));
  assert.ok(waitTick.includes('dynCleanupDiscoveryState()'));
  assert.equal((waitTick.match(/dynCleanupDiscoveryState\(\)/g) || []).length >= 3, true, 'DONE/erro/timeout devem limpar refs');
});

test('zip local do app (quando presente): 1.2.10 preservado e contem MiragemScene atualizado', (t) => {
  const zipPath = path.join(REPO, 'apps/miragem-roku/dist/miragem-roku.zip');
  if (!fs.existsSync(zipPath)) {
    t.skip('apps/miragem-roku/dist/miragem-roku.zip ausente (rode build_parsejson_app.py --no-compile)');
    return;
  }
  const files = unzipSync(new Uint8Array(fs.readFileSync(zipPath)));
  const dec = new TextDecoder();
  const manifest = dec.decode(files['manifest']);
  assert.match(manifest, /major_version=1/);
  assert.match(manifest, /minor_version=2/);
  assert.match(manifest, /build_version=12/, 'app deve continuar 1.2.12');
  const brs = dec.decode(files['components/MiragemScene.brs']);
  assert.equal(brs, read(BRS_REL), 'ZIP deve conter o MiragemScene.brs atual');
  assert.ok(brs.includes('m.appVersion = "1.2.12"'));
  for (const f of ['discovery_class.json', 'discovery_split.json', 'discovery_fake_lib.json', 'discovery_fake_libc.json']) {
    assert.ok(files[f] && files[f].length > 100, 'ZIP contem ' + f);
  }
});
