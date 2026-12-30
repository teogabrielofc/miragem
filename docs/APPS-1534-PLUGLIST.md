# Fix `apps.sh` / `pluglist` / `patchtool` — Roku OS 15.3.4

Status: **validado ao vivo** na TV H536X (`192.168.18.76`), Roku OS **15.3.4.2402**
(`DDG.34E02402A`), kernel 4.9.118, root+superroot de sessão (sem escrita
persistente em flash/partição).

## Causa raiz

1. Em 15.3.4 o `Application` não usa mais o vetor de `Plugin` no endereço fixo
   15.0.4 (`0x41d1b188 + 0x40`) nem `/tmp/ipc/plugins/<id>.attr` (JSON por
   plugin). Os atributos ficam em `/tmp/ipc/plugins/all.attr`, um **FlexBuffers
   map** único (`id -> [install_dir, [channel_size, checksum, dev_id,
   install_path, is_signed_dev, location, pkg_path, sync_scope, attrs_map]]`),
   mapeado `rw-s` no `Application` e `r--p` no `SdkLauncher`.
2. O `pluglist` antigo lia o vetor antigo sem validar; em 15.3.4 o lixo virava
   `count` gigante e o loop de `pread` em `/proc/<pid>/mem` travava o
   `apps.sh` (`live_plugins`). O parser novo inicialmente limitava a varredura
   a 96 MB / 6 s; em boot limpo os 53 `PluginAttributes` ficam em regiões
   anônimas além desse limite (a varredura completa lê ~366 MB em ~2,6 s).
3. `PluginAttributes` 15.3.4 tem layout novo: `install_dir` SSO em `+0x00`,
   ID SSO em `+0x18`, e `+0x38` é `shared_ptr` para o objeto `P` cujo primeiro
   word `D` aponta para o struct nativo (`D+0x2c` channel_size, `D+0x30`...
   `D+0x80` install_path, `D+0xa0` cabeçalho da árvore de atributos dinâmicos,
   raiz em `D+0xa8`; nós têm filhos em `+0x08/+0x0c`, chave `std::string` em
   `+0x10` e valor `std::string` em `+0x28`).
4. O `patchtool` 15.0.4 (offsets `attr+0x10/0x164/0xac`) não se aplica. Além
   disso, escrever só no arquivo `all.attr` não basta: ao sair do canal/Home o
   `Application` regrava o `all.attr` a partir do seu mapa nativo em memória,
   revertendo título/descrição/hidden/classification/theme (tile voltava a
   “Folhas tropicais” e `hidden=1`).
5. O bypass de whitelist NDK também mudou: `libUILib` 15.3.4 tem vtable em
   `0x42006fc8`, slot 2 (`hasPerm`) em `0x42006fd0`; o gadget
   `movs r0,#1; bx lr` fica em `0x4117a235` (Thumb). O patch é de sessão, em
   memória, nos processos `Application` e `SdkLauncher`.
6. Slots de tema/screensaver (mesmo `hidden=1`) herdam
   `m.autoExitTimeoutMinutes=60` (apps de loja também têm 60; `dev` tem 120;
   Roku Media Player tem `-1`). O `apps.sh` não limpava esse atributo, então o
   Roku podia encerrar o app por inatividade (`EXIT_IDLE_AUTO_EXIT`) — o
   Ária saiu sozinho ~5 min após o launch de 19:24 com `aria_ndk` vivo, sem
   OOM/crash do processo nativo e com `Application: foreground plugin none`.
   Além disso, o Roku restaurou o pacote+attrs originais do slot de tema
   `291714` às 19:53:48 (`291714.zip` voltou ao md5 do tema "Folhas
   tropicais" e `all.attr` foi regravado), então slots de tema/screensaver
   precisam de detecção de drift/reaplicação.
7. O `roku_display_helper` do Ária gera coredump no teardown (SIGTERM/Home),
   inclusive no exit normal reproduzido às 20:15; é um bug do app (limpeza
   DirectFB), não a causa do encerramento — o `aria_ndk` permanece vivo até o
   teardown e não há crash/OOM registrado para ele.

## O que mudou

- **`tools/pluglist.c` + `tools/pluglist.arm`**
  - Parser completo de `all.attr` FlexBuffers (`--attrs-list/get/field/split/diag`),
    com validação de bounds, tipos, strings e offsets; saída JSON normalizada
    (uma linha por plugin, chaves originais do attr com prefixo `m.`).
  - Descoberta dinâmica 15.3.4 (`scan_attrs1534` + `validate_attr1534`):
    varre mappings `rw` do `Application`, valida `install_dir`/ID SSO e a
    cadeia `attr+0x38 -> P -> D`; limite de 512 MB e timeout `alarm(12s)`
    (o fallback antigo 15.0.4 continua).
  - `--attrs-split` alimenta o cache de sessão `/tmp/miragem/apps/attrs/` e o
    watcher de overlay exec.
- **`tools/patchtool.c` + `tools/patchtool.arm`** (novo)
  - Operações 15.3.4: `layout` (`1534`/`1504`), `attrdump`, `attrset`,
    `setndk`.
  - `attrset`/`setndk` gravam no arquivo `all.attr` (FlexBuffers in-place:
    reusa string existente/SSO ou reescreve o alvo se não compartilhado) **e**
    atualizam a árvore nativa em memória do `Application` via
    `PTRACE_ATTACH`/`PTRACE_POKEDATA` (nós casados por chave; valor SSO para
    `<=15` bytes ou reuso de heap com capacidade suficiente). Assim o
    `GetValue`/`GetTitle` do Roku já enxerga o valor na hora (Home/ECP) e a
    regravação no exit preserva as mudanças.
  - `setndk`: injeta `ndk_app_path` renomeando `minor_version` na primeira
    instalação (ordem do mapa mantida) ou atualiza a chave existente; mantém
    operações legadas 15.0.4 (`attrsetid`, `rawstr`, `strref`, `repokey`, …).
- **`tools/apps.sh` (e cópia em `apps/miragem-roku/bin/apps.sh`)**
  - `is_1534()` por `/tmp/miragem/target.env` ou `/etc/build-info`.
  - `write_patch_script` com branch 1534 usando `patchtool attrset` (título,
    descrição, hidden, classification, `_c.has_theme/ui`, versões, theme vazio,
    `usingBytecodeURL`, **`autoExitTimeoutMinutes=-1`**, etc.) + `setndk`; sem
    `rawstr`/offsets antigos. O branch legado e `write_patched_attr_json`
    também gravam `autoExitTimeoutMinutes=-1`, e `remove` restaura o original.
  - `ndk_allow_patch`/`got_patch_start`/`got_patch_stop`: watcher que aplica o
    gadget `hasPerm` em `Application`/`SdkLauncher` (patch e restore).
    `got_patch=1` é gravado no meta de apps NDK e o stop só desliga o loop se
    não restar nenhum app NDK; pidfiles são validados pelo cmdline
    (`pid_matches`) antes de `kill -0`/`kill` (evita PID reutilizado/stale).
  - Watcher NDK extrai o zip para `/tmp/miragem/ndk_exec/<id>` (755), monta
    bind sobre `pkg:` e mantém modo 775; sync de `all.attr` via
    `pluglist --attrs-split` em diretório temporário + troca atômica; remove o
    pidfile ao sair quando não restam apps NDK.
  - `ensure_plugin_overlay` reidrata na view os zips dos apps já registrados
    (`rehydrate_view_zips`) ao recriar o overlay, em vez de perder apps
    anteriores (ex.: Doom sumia e ficava apontando para o zip original).
  - `app_pkg_ok` confere o md5 do zip ativo contra o meta; `status`/`reapply`
    tratam attr ou pacote restaurado como app não aplicado. Reinstalação de
    app existente preserva `backup/<id>/attr.dump`/`original.attr.json`/
    `original.pkg.zip` para o `remove` restaurar o slot original, não o retag.
  - **auto-reapply em background** (`__auto_daemon` em
    `$SESS/auto_reapply.pid`/`auto_reapply.d`): sobe automaticamente em
    `install`/`reapply` (e no caminho de boot que chama `reapply`), reinicia no
    install/reapply para carregar a versão atual do script, valida pid por
    cmdline, para em `remove` quando não restam apps e faz poll a cada 3s (sem
    `pluglist` de processo a cada poll). Detecta: overlay `/nvram/plugins`
    ausente/desmontado, zip da view diferente do pacote/meta (tamanho+md5),
    attrs restaurados (`all.attr`/cache: título, `autoExitTimeoutMinutes`,
    `hidden`, classificação/flags, `ndk_app_path`) e watcher NDK/GOT morto.
    Ao detectar drift de um app que estava saudável na sessão (`.ok`), pega
    `apps.lock` (mkdir atômico com PID/stale, também usado por
    install/remove/reapply, com modo interno para subchamadas), loga
    `auto-reapply: drift detectado...` e reaplica no mesmo slot via
    `cmd_install` em subshell, preservando backups e re-erguendo
    overlay/attrs/zip/watchers NDK. Apps já divergentes antes de o watcher
    subir são logados uma vez e ignorados (protege Doom/legado de ser tocado
    sem pedido); `apps.sh reapply` continua reparando todos explicitamente.
    Cache de endereço attr (`live_attrs.cache` validado por `procwrite` ID SSO
    no processo `Application`) e `attr_file_of`/`plugin_field` direto no cache
    deixam o reparo em ~5s em vez de ~55s.
    Auto-relaunch do app não foi ligado: ECP local na TV (`127.0.0.1:8060`)
    responde 403 (`ECP is not allowed from loopback address`), e distinguir se
    estava em foreground antes do restore é incerto; o tile/attrs/zip ficam
    restaurados e listáveis/launchable via ECP externo.
  - Loops que liam `/proc/*/cmdline` foram trocados por pidfiles/lista segura
    de `/proc` (um processo preso em D-state pode bloquear a leitura de
    `cmdline`). `app_pid` usa `pidof Application` quando disponível (fallback
    para a varredura antiga).
- **`tools/test_apps1534.py`**
  - Fixtures atualizados: `all.attr` FlexBuffers sintético (sem segredos),
    fixture de processo no layout 15.3.4 (`attr+0x18` ID + `attr+0x38 -> P -> D`),
    testes de `--attrs-list/get/field/split/diag`, erro em arquivo inválido,
    integração `apps.sh list-slots` (legado vs `all.attr`), patch de cache,
    estático/sintaxe/cópias sincronizadas e binários ARM via `qemu-arm`.

## Validação ao vivo (TV H536X, 15.3.4.2402)

- Boot limpo (root+superroot restaurados pelo rootpersist; `chroot_findtask=0`,
  `chroot_deny_mount=0`, `grsec_lock=0`).
- `ROKU_HOST=192.168.18.76 MIRAGEM_APP_PACKAGE=.../aria.zip bash tools/apps.sh install aria 291714`
  → `ok`, slot/runtime `291714`, `/nvram/plugins/291714.zip` e
  `/nvram/miragem/apps/packages/aria.zip` com o mesmo md5.
- `patch-aria.out`: todos os `attrset` aplicados (os `theme*` avisam string
  compartilhada no arquivo, mas o `(mem)` é aplicado na árvore em memória).
- Antes mesmo do launch: `/query/apps` já lista `291714` como **Ária**; Home
  mostra o tile correto (`hidden=0`, `classification=Video`, `_c.has_theme=0`),
  e depois de Home/exit o `all.attr` continua com título **Ária**.
- Launch NDK: `roNDK`, `aria_ndk` uid 500, display helper DirectFB
  `system=roku` (`Allocated IPC Compositor layer`, `READY`, `GEOM 1280x720`,
  `STATS ~8 fps` em repouso), input helper `roku_input_helper` ativo, sem
  Oops/ban no `dmesg`.
- Navegação por ECP (setas/Select/Play/Back) refletida em frames reais
  (1280×720 BGRA): biblioteca, álbum, Now Playing (capa/progresso), pausa,
  letras e fila; áudio ALSA `hw:0,1` em `RUNNING` (48 kHz S16_LE, 2 canais).
- Exit via Home encerra app/helpers sem resíduos de processo e sem ban.
- Reaplicação do Ária em `291714` com o fix (2026-12-30 20:15): attr vivo e
  `all.attr` com `title=Ária`, `hidden=0`, `classification=Video`,
  `theme` removido, `autoExitTimeoutMinutes=-1`, `ndk_app_path=/bin/aria_ndk`
  e zip md5 `979f43f93847c84ebd2b94f1e25c281d`. Launch por ECP → `aria_ndk` +
  `roku_display_helper` + `roku_input_helper` vivos, watcher re-bound
  `pkg:`; após Home, `all.attr` regravado pelo `Application` manteve
  `title=Ária` e `autoExitTimeoutMinutes=-1`. Doom/`696778` não foi alterado.
  `remove`/restore completo continua não exercitado nesta rodada.
- Auto-reapply validado ao vivo (2026-12-30 20:37–20:39): watcher iniciado por
  `install aria` (`pid 16251`/`4590`), estado `aria.ok`/`doom.skip`; Doom ficou
  intacto (symlink/zip/título originais). Com o watcher pausado (`SIGSTOP`),
  simulei restore do Roku no slot `291714`: copiei
  `backups/aria/original.pkg.zip` (md5 `de3d4d66…` do tema) para
  `/nvram/plugins/291714.zip` e reverti attrs via `patchtool attrset` para
  `title=AriaX`, `hidden=1`, `autoExitTimeoutMinutes=60`, `_c.has_theme=1`,
  `usingBytecodeURL=1`. Após `SIGCONT`, o log mostrou
  `20:38:44 auto-reapply: drift detectado em aria ... reaplicando`,
  `20:38:47 install aria: retag 291714 -> 291714 ok` e
  `20:38:49 auto-reapply: aria reaplicado com sucesso` (~5s). Estado final:
  `title=Ária`, `hidden=0`, `classification=Video`, `theme`/flags limpos,
  `autoExitTimeoutMinutes=-1`, `ndk_app_path=/bin/aria_ndk`, zip md5
  `979f43f9…`, backup original preservado (`Folhas tropicais`/`60`),
  `/query/apps` lista `291714` Ária, `/launch/291714` → 200 com `aria_ndk`,
  `roku_display_helper` e `roku_input_helper` vivos. Depois Home +
  `/launch/tvinput.hdmi1` deixaram a TV em `tvinput.hdmi1`; watcher segue
  ativo (`pid 4590`), sem lock preso nem loop de reparo.

## Observações / limites

- O patch NDK/attrs é de sessão (RAM); em reboot o rootpersist restaura root e
  o `apps.sh install`/`reapply` reaplica o slot. Nada foi gravado em flash.
- Em 15.3.4 o `mmap` de `/dev/fb1` em `mtk_fbdev` (`do_mstar_fb_mmap`) dispara
  Oops (`dma_buf_put` de `ERR_PTR(-EBADF)`) e o grsec bane o uid 500 até
  reboot. O Ária passou a usar apresentação própria (`present_roku.c` +
  `roku_display_helper` via arquivo tmpfs) sem abrir/mapear fb1; o SDL Roku
  fica com `ROKU_SDL_PRESENT=0`/`ROKU_SDL_HELPER=0`.
- `remove`/restore do app não foi exercitado nesta rodada (o foco foi instalar,
  rodar e validar a persistência do título no ciclo Home/launch).
