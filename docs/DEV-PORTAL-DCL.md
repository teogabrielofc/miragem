# Roku OS 16.1.4 — portal dev DCL + GhostLock (alvo experimental `3930br-16.1.4.1227`)

> **Status:** experimental, oculto e não oficial (`hidden`/`experimental`/`unofficial`), fora do catálogo normal de alvos. Validado somente na **Roku Express 3930BR/3930X** do proprietário em **Roku OS 16.1.4 build 1227 (`AEH.14E01227A`)**, kernel **`4.9.185-grsec`** (build do kernel 2026-12-23, ARMv7, sem KASLR). Não é uma promessa para outras builds/modelos; o gate falha fechado se modelo, build completa, OS ou kernel não casarem.
>
> **Técnica legada x alvo validado (importante):** a injeção de comando no portal de desenvolvimento DCL é um **caminho legado do portal dev**, observado no **Telstra TV 2 antigo** (origem pública da técnica em `RebeccaSkittles/Telinux`) e **ainda presente no Roku OS 16.1.4**; ela **não é conceitualmente exclusiva do 16.1**. O que o Miragem valida e libera automaticamente hoje é apenas o alvo **`3930br-16.1.4.1227`**, com o helper `root_orch3`/offsets GhostLock 16.1 e o gate estrito de modelo/build/OS/kernel. Não reivindicamos root em builds antigas ou outras versões sem validar o GhostLock, os offsets e o helper específicos do alvo; o núcleo de portal DCL em `studio/www/core/portal_dcl.js` pode ser reutilizado por futuros alvos validados sem afrouxar o gate atual.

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
5. **GhostLock 16.1 (`root_orch3`)** — do uid 33, a dança GhostLock clássica (`stamp_mode=classic`, `stamp_shift=0`, 12 bytes) escreve `panic_on_oops=0`, usa `init_nsproxy.uts_ns` + `uname()` para localizar `rq->curr`/`task_struct` (comm `gagent` em `0x3b8`), valida e escreve `real_cred`/`cred = init_cred` (`0xc0771cd8`) e `task->fs = init_fs` (`0xc07780d4`), restaura `uts_ns` (`0xc076b2e0`) e sobe um shell root em **TCP 23230** (RAM apenas). O helper aceita os endereços como argumentos, mas o Studio só os passa depois de casar o alvo em `kernels.json` e conferir o MD5 do binário.
6. **Handoff (melhor esforço)** — o Studio pode, opcionalmente, subir um bundle com `miragemd`/`manager.html`/alvos/SSH extraído pelo uid 33 em `/incoming/m`, localizar o root do jail via `/proc/<pid>/root` a partir do shell root e executar `handoff.sh` para iniciar o manager 8090 e o SSH 22. O **root shell 23230 é o que foi validado**; o handoff de manager/SSH e o superroot **não foram validados separadamente no 16.1.4** (não reivindicar superroot/persistência).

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

- **Núcleo compartilhado:** `studio/www/core/portal_dcl.js` (puro JS; roda no Electron, Android WebView e testes Node). Implementa Digest com cache de challenge, multipart, ZIP DCL próprio, sufixo validado, `InstallLib_`/`Convert to squash` com retries, `GET /pkgs/out`, verificação do helper MD5, gate de alvo/build/modelo/kernel, `root_orch3`, verificação `uid=0`/kernel pelo shell root 23230, bundle/handoff best effort e cleanup.
- **UI:** nova aba **Instalar → Portal dev DCL (experimental)**, com subtítulo indicando que foi validado no 16.1.4 e que a injeção DCL é caminho legado do portal dev que pode existir em versões antigas; card no Manager (**Portal dev DCL**) e suporte no wizard (quando o build 16.1.4.1227 casa, explica que o ParseJSON UAF foi corrigido e aponta para o método). O mesmo campo de IP/senha do portal é usado; o botão só habilita com o alvo exato casado — o rótulo é genérico, mas o gate/helper continuam restritos ao alvo 16.1.4.1227.
- **CLI PC:** `tools/roku161_portal.mjs` (usa o mesmo núcleo/transporte Node). Exemplos:
  - `ROKU_PORTAL_PASSWORD=... node tools/roku161_portal.mjs --host <ip> --dry-run` (só lê ECP, não envia nada);
  - `ROKU_PORTAL_PASSWORD=... node tools/roku161_portal.mjs --host <ip> --no-handoff` (root shell 23230 apenas);
  - `ROKU_PORTAL_PASSWORD=... node tools/roku161_portal.mjs --host <ip>` (com handoff best effort).
- **App Roku:** detecta o alvo 16.1 (`parsejson_uaf=patched`/`root_method=dev-portal-dcl-ghostlock`) por modelo+build completa em `bin/kernels.json`, bloqueia o caminho ParseJSON/GhostLock antigo (`isV2GhostlockTarget` retorna falso), mostra orientação para usar o Studio e mantém manager/status pós-root (8090) e metadata em `data/targets/3930br-16.1.4.1227.{env,json}`. O app não embute senha do portal.
- **Assets:** `exploit/roku161/{ghost_write.c,root_orch3.c,handoff.sh}`, `tools/roku161_root_orch3.arm` (ELF32 ARM estático, MD5 em `root_chain.helper_md5`), `tools/build_roku161.py` (verifica/sincroniza/permite recompilar com musl), `studio/www/resources/{roku161_root_orch3.arm,roku161_handoff.sh}`.

## 6. Atribuição e créditos

A técnica de **injeção de comando no portal de desenvolvimento DCL** (`InstallLib_...` + `Convert to squash`, uid 33, `/pkgs/out`) foi encontrada no repositório público no GitHub **`RebeccaSkittles/Telinux`** (que não possui README nem arquivo de licença). Este repositório **reimplementou** a técnica de forma independente em JS/C, com ZIP DCL próprio e helpers próprios; **nenhum binário, asset, `blockD.zip` ou script do Telinux é copiado ou redistribuído** aqui. O exploit de kernel do Telinux (**CVE-2017-11176**, `mq_notify`/netlink) **nao se aplica** ao kernel Roku `4.9.185` e **não foi usado**; a escalada uid 33 → root usa o GhostLock (CVE-2026-43499) já pesquisado pelo Miragem.

## 7. Limites e segurança

- **Experimental/oculto/não oficial**, somente para a Express 3930BR/3930X 16.1.4.1227 do proprietário; qualquer outro modelo/build falha fechado antes de enviar algo (`matchRoku161Device`).
- Requer **dev mode + senha do portal dev + mesma LAN**; o portal sem senha correta não executa nada. Sem senha, o Studio orienta e não tenta senha padrão.
- A injeção executa apenas comandos gerados/whitelisted (`SAFE_COMMAND_RE`), sem texto do usuário; o sufixo é limitado a 117 caracteres e os caminhos usam o truque `${S}`.
- Root/superroot/manager/SSH são de sessão; **não há flash/MTD/NVRAM/bootloader/update/FOTA/reboot** e **não há persistência V2** para este alvo. O handoff manager/SSH é melhor esforço e nao validado isoladamente no 16.1.4.
- Se a TV reiniciar, o root em RAM e o shell 23230 somem; reaplique pelo Studio (nova sessão) se necessário.

## 8. Evidência resumida (2026-12-31, TV do proprietário)

- `libBrightScript.so` 16.1.4 vivo/extraído com MD5 `6f8aca87288e782baff016249da6740b`; prova binária do incremento de refcount na tabela de interning (`0x4377779a` no 16.1 vs `0x437176ca` no 16.0.4).
- Foothold uid 33 repetível via portal DCL (`/incoming` noexec, `/cgi-bin/pkgs` exec), saída em `/pkgs/out`.
- GhostLock 16.1.4: escrita em memória de usuário, `dmesg`/`panic_on_oops` e `init_nsproxy.uts_ns`; `root_orch3` escreveu `real_cred`/`cred=init_cred` e `task->fs=init_fs`, restaurou `uts_ns`, confirmou `uid=0(root)` e rootfs do host (`/bin/sh`, `/bin/busybox`, `/bin/Application`, `/proc/version`); shell root em TCP 23230.
- O slot dev foi restaurado e nenhum MTD/NVRAM/bootloader/flash/update foi tocado. Sem serial/MAC/device-id/chave/senha nos artefatos do repositório.
