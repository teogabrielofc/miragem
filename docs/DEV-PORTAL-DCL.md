# Roku OS 16.1.4 — portal dev DCL + GhostLock (alvo experimental `3930br-16.1.4.1227`)

> **Status:** experimental, oculto e não oficial (`hidden`/`experimental`/`unofficial`), fora do catálogo normal de alvos. Validado somente na **Roku Express 3930BR/3930X** do proprietário em **Roku OS 16.1.4 build 1227 (`AEH.14E01227A`)**, kernel **`4.9.185-grsec`** (build do kernel 2026-12-23, ARMv7, sem KASLR). Não é uma promessa para outras builds/modelos; o gate falha fechado se modelo, build completa, OS ou kernel não casarem.
>
> **Técnica legada x alvo validado (importante):** a injeção de comando no portal de desenvolvimento DCL é um **caminho legado do portal dev**, observado no **Telstra TV 2 antigo** (origem pública da técnica em `RebeccaSkittles/Telinux`) e **ainda presente no Roku OS 16.1.4** (podendo existir em **versões antigas**); ela **não é conceitualmente exclusiva do 16.1**. O que o Miragem valida e libera automaticamente hoje é apenas o alvo **`3930br-16.1.4.1227`**, com o helper `root_orch3`/offsets GhostLock 16.1 e o gate estrito de modelo/build/OS/kernel. Não reivindicamos root em builds antigas ou outras versões sem validar o GhostLock, os offsets e o helper específicos do alvo; o núcleo de portal DCL em `studio/www/core/portal_dcl.js` pode ser reutilizado por futuros alvos validados sem afrouxar o gate atual.

## 0. Studio genérico: roteamento por versão e sonda uid 33

## 0.1 Aquisição automática do kernel/firmware e derivação genérica

O Studio/CLI agora **obtém o kernel do firmware oficial pelo `build-number` do ECP e deriva os offsets automaticamente** para o aparelho conectado (método Portal dev DCL genérico):

- **Fonte oficial:** `downloadOfficialFirmware` (`studio/www/core/firmware.js`) monta `http://firmware.roku.com/<build-number>` (ex.: `AEH.14E01227A`), resolve o host via **DoH JSON** (`dns.google`/`cloudflare-dns.com`) e baixa via HTTP com header `Host` (fallback para hostname direto). Só usa modelo/build/OS do ECP; **nunca loga serial/MAC/device-id/senha/chave**. Valida HTTP/Content-Length/tamanho, rejeita HTML, confere **SHA-256** (opcional `--firmware-sha256`) e valida o container pelo parser existente (AImage/FIT/uImage/update.roku/kernel).
- **Análise estática:** `kernel_engine.js`/`tools/fallback_kernel.py` extraem vmlinux/kallsyms e derivam os 23 offsets + superroot/grsec/flags; além disso derivam **`init_uts_ns`** (`init_nsproxy+4` com assinatura `Linux` em `+4`) e **`task_comm_offset`** (immediate de `__set_task_comm`/`__get_task_comm` + `strlcpy`/`strncpy` len `0x10`). Para `AEH.14E01227A` o resultado derivado bate exatamente com o alvo validado `3930br-16.1.4.1227` (incluindo `init_uts_ns=0xc076b2e0`, `task_comm=0x3b8`, `rb_erase=0xc0386774`, todos os 23 offsets). Se um campo não for derivável fica `TODO` explícito (nunca valor inventado) e o root falha fechado.
- **Fallback local:** `--firmware-file`/`--update-roku`/`--kernel` no CLI e o botão **Usar update.roku/kernel local** no Studio analisam um arquivo local em memória (mesmo parser; nada é salvo no repo).
- **Alvo derivado x validado:** o alvo exato em `kernels.json` (`3930br-16.1.4.1227`) continua **trusted** pelo gate estrito (`matchRoku161Device`). Um alvo derivado é marcado `unvalidated/_draft/_unverified/root_chain.unvalidated` e `verified:[]`; o gate estrito o rejeita (`unvalidated_target`). O Studio mostra offsets derivados, comparação com `kernels.json` e campos faltando/TODO; o root em alvo derivado só ocorre com **opt-in explícito** (checkbox + confirmação no Studio; CLI `--allow-unvalidated-root --confirm-unvalidated`) e ainda falha fechado se faltar qualquer campo obrigatório. A sonda/diagnóstico uid 33 genérica continua funcionando em qualquer TV dev-mode.
- **Helper `root_orch3` parametrizado:** além dos 6/9 args antigos (compatibilidade preservada), o modo de **15 args** recebe todos os campos específicos do alvo (`init_nsproxy init_cred init_fs init_uts_ns panic_on_oops v_rq runqueues pcpu_read rq_curr_off init_task task_fs task_real_cred task_cred task_comm_off root_port`); `V_RQ` continua sendo calculado dinamicamente via `__per_cpu_offset[0]`; `v_rq=0x0` é aceito/ignorado no modo dinâmico quando o alvo é derivado. O MD5 do helper é conferido contra `root_chain.helper_md5` antes de qualquer upload. O `root_orch3` também aceita um 16º arg opcional (`post_script`) executado como root antes do root shell; o boot persistente usa esse gancho para rodar `rootpersist_after.sh` (superroot + probes + `handoff.sh`).


O **Portal dev DCL** não é mais uma opção “só 16.1”: o Studio reconhece a versão pelo ECP/device-info (`softwareVersion`/`osVersion`, build e metadata `parsejson_uaf`) e roteia automaticamente:

- **Roku OS 16.1+** (`16.1`, `16.1.4`, builds futuras): o ParseJSON UAF está corrigido; o Studio **seleciona automaticamente** a aba **Instalar → Portal dev DCL (experimental)**, marca a aba ParseJSON UAF como **indisponível/corrigida** (não oferecida como root) e explica o motivo. Em qualquer Roku 16.1+ com **dev mode + senha do portal + mesma LAN**, o botão **Provar portal DCL / uid33 (genérico, sem root)** executa comandos fixos de diagnóstico (`busybox id`, `pwd`, `uname -a`, `ls -la /incoming`, `cat /etc/build-info`) via portal DCL e confirma a execução como **uid 33**, sem subir helper/offset de GhostLock.
- **Antes do 16.1 (pré-16.1 / pre-16.1)** (`15.x`, `16.0.4`, etc.): o Studio informa que **os dois métodos estão disponíveis** — **ParseJSON UAF** (fluxo existente, preservado) e **Portal dev DCL** (experimental) — e deixa a escolha para o usuário; a sonda genérica uid 33 também funciona, mas o helper/offsets GhostLock 16.1 **não** são executados nesse aparelho.
- **Versão desconhecida** (TV ainda não detectada): ambos os métodos ficam disponíveis e a nota orienta detectar a TV para priorizar automaticamente.
- **Root automatizado (GhostLock)** continua **fail closed**: só roda quando modelo, build completa, OS/build code e kernel pós-root casam um alvo validado com `root_method=dev-portal-dcl-ghostlock`, `parsejson_uaf=patched`, `root_chain` e `helper_md5` — hoje somente **`3930br-16.1.4.1227`** (Express 3930BR/3930X). Sem alvo validado, o botão de root fica bloqueado e somente a sonda uid 33 é oferecida. Novos alvos podem ser adicionados em `kernels.json` com o mesmo schema (`root_method`/`root_chain`/`helper_md5`/offsets) e o gate/roteador passa a reconhecê-los sem afrouxar os existentes.
- **CLI:** `tools/roku161_portal.mjs --dry-run` mostra o roteamento (`OS/família/métodos/alvo validado`); `--dry-run --derive` (ou `--firmware-file F`) baixa/analisa o firmware oficial e deriva offsets/alvo sem tocar na TV (`--emit-target F` exporta só JSON/metadados); `--probe` roda a sonda genérica uid 33 em qualquer Roku com dev portal; sem `--probe`, o root automatizado exige o alvo validado, ou alvo derivado com `--allow-unvalidated-root --confirm-unvalidated` (falha fechado se faltar campo/TODO).

## 1. Por que o método mudou no 16.1

O **ParseJSON UAF** usado pelo app Miragem (`miragem-roku.zip`) foi **corrigido no Roku OS 16.1.4**. A tabela de interning de strings do `libBrightScript.so` passou a incrementar o **refcount do `roString`** (objeto `+0x0c`, com `ldrex/strex`) antes de guardar o ponteiro na entrada; no baseline 16.0.4 esse incremento não existia. Com isso, sobrescrever uma chave duplicada não deixa mais um ponteiro stale para o `roString` vazio/não-vazio, e os testes comportamentais (`uaf_min`, `oracle3`, `oracle_lenbypass`, `oracle_split`, `oracle_nonempty`) não devolvem objeto fake. O alvo 16.1.4 registra isso em `kernels.json` como `parsejson_uaf: "patched"` e `root_method: "dev-portal-dcl-ghostlock"`.

O `libBrightScript.so` 16.1.4 tem MD5 `6f8aca87288e782baff016249da6740b` (base `0x43750000`); o 16.0.4 tem MD5 `fa65adba0c991298b5c2d7221276d8d4` (base `0x436f0000`). O GhostLock continua aplicável ao kernel 16.1.4: os offsets de dados são os mesmos do 3930BR 16.0.4, com **`rb_erase` deslocado `+0x40`** (`0xc0386774`) e **`task_struct.comm` em `0x3b8`** (usado pelo `root_orch3`; no 16.0.4 era `0x3bc`).

## 2. Cadeia validada

1. **Portal de desenvolvimento (TCP 80, HTTP Digest `rokudev`)** — o portal só existe com **dev mode** ativo e a senha definida pelo dono. A senha não tem valor padrão no Miragem Studio/CLI e não é registrada em logs.
2. **Upload de component library DCL** em `POST /plugin_install` com `multipart/form-data`, campo `mysubmit=InstallLib_<sufixo>` e `archive` (ZIP DCL). O portal grava o arquivo como `/incoming/devlib_<sufixo>.zip`.
3. **Injeção de comando no `Convert to squash`** (`POST /plugin_install` com `mysubmit=Convert to squash`, `app_type=dcl`, `filename=`): o portal executa o nome armazenado em shell dentro do jail, como **uid 33 (`www-data`)**, sem aspas. O sufixo usa substituição de comando:
   `dcl_X$(S=${PWD%${PWD#?}};(<comando>)>pkgs${S}out 2>&1)`
   - `S=${PWD%${PWD#?}}` recupera o primeiro caractere de `PWD` (`/`), permitindo escrever caminhos como `${S}incoming${S}devlib_....zip` sem `/` literal no nome do arquivo;
   - o sufixo inteiro precisa ter **até 117 caracteres** (limite validado);
   - a saída do comando aparece em `GET /pkgs/out` (relativo a `/cgi-bin`).
4. **Transferência de binário estático ARMv7** — o Studio gera seu próprio ZIP DCL (manifest + `source/main.brs` + `data.bin` placeholder de 4 MiB + `p` + `r`), sobe com um sufixo curto, extrai em `/incoming/w` (uid 33), copia `p` para `/cgi-bin/pkgs/p` (executável) e executa o script `r` via `busybox sh`.
- **GhostLock 16.1 (`root_orch3`)** — do uid 33, a dança GhostLock clássica (`stamp_mode=classic`, `stamp_shift=0`, 12 bytes) escreve `panic_on_oops=0`, usa `init_nsproxy.uts_ns` + `uname()` para ler `__per_cpu_offset[0]` dinamicamente a cada boot e calcular `V_RQ = runqueues + pcpu0 + rq_curr_off - 4` (sem depender de `__per_cpu_offset` fixo após reboot; fallback para o modo antigo de 6 args), localiza `rq->curr`/`task_struct` (comm `gagent` em `0x3b8`), valida e escreve `real_cred`/`cred = init_cred` (`0xc0771cd8`) e `task->fs = init_fs` (`0xc07780d4`), restaura `uts_ns` (`0xc076b2e0`) e sobe um shell root em **TCP 23230** (RAM apenas). O helper aceita os endereços/offsets como argumentos (9 args no modo dinâmico antigo e 15 args no modo completo, com `init_task`/`task_fs`/`task_real_cred`/`task_cred`/`task_comm_off`/`root_port`); o Studio só os passa depois de casar o alvo em `kernels.json` (validado) ou de opt-in explícito em alvo derivado, sempre conferindo o MD5 do binário.
6. **Handoff manager/SSH (validado em RAM no 16.1.4 em 2026-12-31)** — o Studio sobe um bundle com `miragemd`/`manager.html`/alvos/SSH extraído pelo uid 33 em `/incoming/m`, localiza o root do jail via `/proc/<pid>/root` a partir do shell root e executa `handoff.sh` para iniciar o manager 8090 e o SSH 22. Live test: `handoff.sh` rc=0, `miragemd` PID ativo, `GET :8090/api/status` respondeu `root=true` e Dropbear na porta 22; o staging de SSH fica em `/nvram/miragem/ssh` (sessão; reboot limpa).
7. **Superroot em RAM (validado no 16.1.4 em 2026-12-31, sem persistência)** — os 12 flags de `superroot.apply` (`grsec_block=0xc0765514`) foram zerados via `srpatch step <flag> --no-prim` (GhostLock clássico, 1 escrita por filho; **sem** `kread2`/pré-primitiva) com probes reais: `mount(tmpfs)`, `mount(proc)`, `klogctl`, `chmod 0777`, `mknod`, unix bind/connect, `shmget/shmat` e escrita de sysctl (`printk`). `grsec_lock` permaneceu **1** (não foi desligado). `sroot_tool` via `/proc/sys/kernel/grsecurity` falha `EPERM` no 16.1 (usar `srpatch` direto). O fluxo Studio/CLI de root não aplica superroot automaticamente; o alvo registra `superroot.verified`.

## 3. O que NÃO é feito

- Sem **flash, escrita em MTD/NVRAM/bootloader, update ou downgrade** (sem flash/MTD/update); root e artefatos são de sessão/RAM (o `/nvram/miragem/ssh` do handoff opcional é apenas staging de SSH, como no fluxo existente).
- Sem persistência de root no 16.1: `tools/root_persist.sh` e `tools/root_persist_tv.sh` **recusam** `root_method=dev-portal-dcl-ghostlock` / `parsejson_uaf=patched`.
- Sem credenciais no app/repo/logs: o app Roku **não** conhece a senha do portal e não executa a injeção; ele detecta o 16.1/ParseJSON corrigido e orienta o usuário a usar o Miragem Studio (PC/Android) no método Portal dev DCL (alvo validado 16.1.4). O Studio pede a senha no campo já existente e redige logs.
- Sem copiar/redistribuir binários ou assets do Telinux: o ZIP DCL placeholder é gerado localmente (`MiragemDevLib`, `data.bin` de 4 MiB), o `root_orch3` é build próprio do projeto a partir de `exploit/roku161/` e o helper não contém IP fixo de PC (o callback original foi removido; logs vão para stderr/`/pkgs/out`).
- Sem validação além da Express 16.1.4 do proprietário; sem validação de superroot, persistência, outros modelos/builds 16.x ou jailbreak de outros aparelhos.

## 4. Alvo em `kernels.json`

```json
{
  "id": "3930br-16.1.4.1227",
  "ghostlock_version": 2,
  "stamp_mode": "classic",
  "stamp_shift": 0,
  "root_method": "dev-portal-dcl-ghostlock",
  "parsejson_uaf": "patched",
  "experimental": true,
  "hidden": true,
  "unofficial": true,
  "model_ids": ["3930X", "3930BR"],
  "model_numbers": ["3930X", "3930BR"],
  "model_names": ["EXPRESS"],
  "os": "16.1.4.1227",
  "build": "AEH.14E01227A",
  "build_suffix": "14E01227A",
  "kernel": "4.9.185-grsec",
  "arch": "armv7"
}
```

- `offsets` tem os 23 campos GhostLock v2 derivados do kernel 16.1.4 (`rb_erase=0xc0386774`, `task_comm=0x3b8` em `root_chain.task_comm_offset`; `init_cred=0xc0771cd8`, `init_fs=0xc07780d4`, `init_nsproxy=0xc0771c24`, `panic_on_oops=0xc079f76c`, `_stext=0xc02081c0`, `page_offset=0xc0000000` etc.).
- `superroot` é derivado estaticamente (mesmo bloco grsec do 16.0.4 AEH), com `verified: []` e `lock_optional: false`; **não** foi validado no 16.1.4.
- O build completo `AEH.14E01227A` distingue 16.1.4 de `AEH.04E00853A` (16.0.4); o gate exige modelo (`3930BR`/`3930X` + `EXPRESS`), build completa, OS 16.1.4/1227 e kernel `4.9.185-grsec` pós-root.
- O alvo é oculto/experimental/fora do catálogo normal (`build.mjs` e landing filtram `experimental`; `hidden`/`unofficial` também ficam fora de listagens de catálogo), mas continua em `kernels.json`/app/Studio para metadata pós-root e validação.

## 5. Studio, CLI e app

- **Núcleo compartilhado:** `studio/www/core/portal_dcl.js` (puro JS; roda no Electron, Android WebView e testes Node) + roteamento puro em `core/method_routing.js`. Implementa Digest com cache de challenge, multipart, ZIP DCL próprio, sufixo validado, `InstallLib_`/`Convert to squash` com retries, `GET /pkgs/out`, **sonda genérica uid 33** (`runPortalDclProbe`, comandos fixos whitelisted, sem helper/root), verificação do helper MD5, gate de alvo/build/modelo/kernel genérico por alvo (`matchRoku161Device`/`evaluatePortalRouting`), `root_orch3`, verificação `uid=0`/kernel pelo shell root 23230, bundle/handoff best effort e cleanup.
- **UI:** aba **Instalar → Portal dev DCL (experimental)** com nota de roteamento automático: 16.1+ cai direto nela e marca ParseJSON UAF como corrigido/indisponível; pré-16.1 mostra os dois métodos para escolha; card no Manager (**Portal dev DCL**) e suporte no wizard (validação de versão/ParseJSON corrigido). Botão de root só habilita com o alvo validado (`3930br-16.1.4.1227`); botão **Provar portal DCL / uid33 (genérico, sem root)** fica disponível para sonda/diagnóstico em qualquer TV com dev portal, sem executar GhostLock em build desconhecida. O mesmo campo de IP/senha do portal é usado; nenhum helper/offset 16.1 é enviado a aparelho fora do alvo validado.
- **CLI PC:** `tools/roku161_portal.mjs` (usa o mesmo núcleo/transporte Node). Exemplos:
  - `ROKU_PORTAL_PASSWORD=... node tools/roku161_portal.mjs --host <ip> --dry-run` (só lê ECP, mostra roteamento/alvo, não envia nada);
  - `node tools/roku161_portal.mjs --host <ip> --dry-run --derive [--emit-target /tmp/derived.json]` (baixa firmware oficial pelo build-number, analisa e deriva; não envia nada à TV);
  - `... --derive --firmware-file update.roku` (fallback local, mesmo parser);
  - `... --derive --allow-unvalidated-root --confirm-unvalidated --no-handoff` (opt-in explícito de root em alvo derivado não validado; fail closed se faltar campo);
  - `ROKU_PORTAL_PASSWORD=... node tools/roku161_portal.mjs --host <ip>` (cadeia completa automática: root → superroot via `srpatch step <flag> --no-prim` + probes → handoff manager/SSH → root persistente NVRAM/`SharedObjectNumPages`; use `--no-superroot`, `--no-handoff`, `--no-persist` para pular etapas; `--persist-disable`/`--persist-purge` para remover);
  - `ROKU_PORTAL_PASSWORD=... node tools/roku161_portal.mjs --host <ip> --probe` (sonda genérica uid 33, sem GhostLock/root, em qualquer Roku com dev portal);
  - `ROKU_PORTAL_PASSWORD=... node tools/roku161_portal.mjs --host <ip> --no-handoff` (root shell 23230 apenas; exige o alvo validado 16.1.4.1227);
  - `ROKU_PORTAL_PASSWORD=... node tools/roku161_portal.mjs --host <ip>` (root + handoff best effort).
- **App Roku:** detecta o alvo 16.1 validado (`parsejson_uaf=patched`/`root_method=dev-portal-dcl-ghostlock`) por modelo+build completa em `bin/kernels.json` **e também qualquer Roku OS 16.1+** (`isOs161Plus`) para bloquear o caminho ParseJSON/GhostLock antigo (`isV2GhostlockTarget` retorna falso) e mostrar orientação genérica para usar o Studio (Portal dev DCL / sonda uid 33; root automatizado só com alvo validado); mantém manager/status pós-root (8090) e metadata em `data/targets/3930br-16.1.4.1227.{env,json}`. O app não embute senha do portal.
- **Núcleo de firmware:** `studio/www/core/firmware.js` (`normalizeBuildNumber`, `firmwareUrlForBuild`, `resolveHostDoh`, `downloadOfficialFirmware`, `analyzeFirmwareBytes`, `derivePortalTargetFromAnalysis`, `portalTargetReadiness`).
- **Assets:** `exploit/roku161/{ghost_write.c,root_orch3.c,handoff.sh}`, `tools/roku161_root_orch3.arm` (ELF32 ARM estático, MD5 em `root_chain.helper_md5`), `tools/build_roku161.py` (verifica/sincroniza/permite recompilar com musl), `studio/www/resources/{roku161_root_orch3.arm,roku161_handoff.sh}`.

## 6. Atribuição e créditos

A técnica de **injeção de comando no portal de desenvolvimento DCL** (`InstallLib_...` + `Convert to squash`, uid 33, `/pkgs/out`) foi encontrada no repositório público no GitHub **`RebeccaSkittles/Telinux`** (que não possui README nem arquivo de licença). Este repositório **reimplementou** a técnica de forma independente em JS/C, com ZIP DCL próprio e helpers próprios; **nenhum binário, asset, `blockD.zip` ou script do Telinux é copiado ou redistribuído** aqui. O exploit de kernel do Telinux (**CVE-2017-11176**, `mq_notify`/netlink) **nao se aplica** ao kernel Roku `4.9.185` e **não foi usado**; a escalada uid 33 → root usa o GhostLock (CVE-2026-43499) já pesquisado pelo Miragem.

## 7. Limites e segurança

- **Experimental/oculto/não oficial** para o root automatizado: somente Express 3930BR/3930X 16.1.4.1227 do proprietário; qualquer outro modelo/build falha fechado antes de enviar helper/offset de GhostLock (`matchRoku161Device` / gate estrito). Alvos derivados do firmware são exibidos como não validados e exigem opt-in explícito; campos `TODO` são fail-closed. Um alvo derivado nao validado nunca e aceito pelo gate estrito; campos ausentes ficam TODO e o root falha fechado. A **sonda genérica uid 33** do portal DCL pode rodar em outras versões/builds com dev mode/portal, mas não executa GhostLock, não grava offsets e não é root.
- Requer **dev mode + senha do portal dev + mesma LAN**; o portal sem senha correta não executa nada. Sem senha, o Studio orienta e não tenta senha padrão.
- A injeção executa apenas comandos gerados/whitelisted (`SAFE_COMMAND_RE`), sem texto do usuário; o sufixo é limitado a 117 caracteres e os caminhos usam o truque `${S}`.
- Root/superroot/manager/SSH são de sessão/RAM; **não há flash/MTD/bootloader/update/FOTA**. A cadeia automática agora aplica **superroot** (12 flags via `srpatch step <flag> --no-prim` + probes reais; `grsec_lock` permanece 1; sem `kread2`/`--dry`/`sroot_tool`), executa **handoff manager 8090/SSH 22** e instala **root persistente opcional** pelo hook NVRAM **`/nvram/SharedObjectNumPages`** (S20nvram_sharedobject → `su app -c "shared_object_alloc <hook>"` → `boot.sh` como uid 501). No 16.1 o boot usa `root_orch3` direto (sem portal/senha/ParseJSON UAF), depois superroot e handoff; para alvos **ParseJSON UAF (pré-16.1/patched=vulnerable)** o boot preserva o caminho `gx_bind_soft esc`. A persistência é genérica por método no `target.env` (não exclusiva do 16.1); `disable`/`purge` removem/restauram o hook.
- Se a TV reiniciar, o root em RAM e o shell 23230 somem; reaplique pelo Studio (nova sessão) se necessário.

## 8. Evidência resumida (2026-12-31, TV do proprietário)

- `libBrightScript.so` 16.1.4 vivo/extraído com MD5 `6f8aca87288e782baff016249da6740b`; prova binária do incremento de refcount na tabela de interning (`0x4377779a` no 16.1 vs `0x437176ca` no 16.0.4).
- Foothold uid 33 repetível via portal DCL (`/incoming` noexec, `/cgi-bin/pkgs` exec), saída em `/pkgs/out`.
- GhostLock 16.1.4: escrita em memória de usuário, `dmesg`/`panic_on_oops` e `init_nsproxy.uts_ns`; `root_orch3` escreveu `real_cred`/`cred=init_cred` e `task->fs=init_fs`, restaurou `uts_ns`, confirmou `uid=0(root)` e rootfs do host (`/bin/sh`, `/bin/busybox`, `/bin/Application`, `/proc/version`); shell root em TCP 23230.
- **Fixes live-test (2026-12-31):** `busybox mkdir -p /incoming/w` antes do unzip do helper e `mkdir -p /incoming/m` antes do bundle de handoff (jail limpo não tinha esses diretórios); `root_orch3` passou a ler `__per_cpu_offset[0]` dinamicamente (após reboot o `V_RQ` fixo não servia; o target child podia aparecer com `w0=w1=init_task`), calculando `V_RQ = runqueues + pcpu0 + rq_curr_off - 4` e mantendo `SH->spin=1` na amostragem `uts_rq`; helper recompilado (musl ARMv7, MD5 `fa50f5fdcf99160c1f18ea7dc2ad7b42`) e sincronizado em `tools/`, `studio/www/resources/`, `kernels.json`, `bin/kernels.json` e `data/targets/`. CLI `node tools/roku161_portal.mjs --host <ip> --no-handoff` **passou ao vivo na Express 16.1.4** (uid=0 root shell em 23230 e kernel verificado); `--allow`/handoff manager/SSH continua não validado.
- **Validação live 2026-12-31:** (1) CLI genérico `--derive --use-derived --allow-unvalidated-root --confirm-unvalidated` baixou `AEH.14E01227A` via DoH (`firmware.roku.com`), derivou os 23 offsets + `init_uts_ns=0xc076b2e0` + `task_comm=0x3b8` (comparação `exact=true` com o alvo validado) e chegou a `uid=0` root shell 23230 com o helper de 15 args; (2) handoff manager 8090 (`root=true`) + SSH 22; (3) superroot RAM: 12 flags via `srpatch step --no-prim` + probes mount/proc/dmesg/chmod/mknod/unix/shmat/sysctl, `grsec_lock=1`, `sroot_tool` via sysctl EPERM; (4) **root persistente pelo hook NVRAM** (`/nvram/SharedObjectNumPages` → `root_persist/boot.sh` uid 501 → `root_orch3` → superroot → handoff) validado em reboot real e depois `disable`+reboot confirmou hook removido/portas fechadas; ParseJSON UAF pré-16.1 continua aceito pelo mesmo mecanismo (rota `gx_bind_soft`). Express final limpa (slot dev Miragem 1.2.12 preservado, sem hook/root/manager/SSH); nenhum MTD/bootloader/flash/update tocado; sem serial/MAC/device-id/chave/senha nos artefatos do repositório.
