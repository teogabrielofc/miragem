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


## 0.2 Roku 3 4200X 16.1.4 — GhostLock v3 plist + helper `root_orch3_v3` (experimental, NÃO validado em TV)

O firmware oficial **`04H.14E01227A`** (Roku OS 16.1.4.1227, Roku 3 4200X/Austin) foi baixado de `http://firmware.roku.com/04H.14E01227A` (HTTP 200, 49.201.664 B, `Last-Modified` 2026-12-30, SHA-1 de metadata `7a1e2aba036808c1423764f4261a8a334e040395`, SHA-256 `b8fd1bc8f9f95f7606c9637f4ab145cf457494943cd82646597fbf676879114e`) e analisado localmente (fora do repo) com o analisador 3.x (Python e JS em paridade). O container é um **bundle AImage com padding 0x00/0xff entre imagens** (o parser Python/JS agora aceita esse padding), com kernel em `section3 kind=0x18` uImage **self-extracting LZMA**:

- kernel **`3.0.82-grsec`** ARMv7 (modo ARM, sem KASLR, base `0xc0008000`), build line `#1 SMP PREEMPT Tue Apr 5 23:00:00 UTC 2011`, raw kernel 5.400.164 B SHA-256 `7658c7bca798b51cfe62e3398ff9fa767adba311ce190fc92fe65e213ae3fba4` (diferente do kernel 16.0.4 do issue #11, embora a versão seja a mesma: offsets mudam);
- offsets derivados: `_stext=0xc0008000`, `init_cred=0xc05130f8`, `tcp_wmem_data=0xc052cd08`, `tcp_wmem_orig=0xc04fdfd8`, `__per_cpu_offset=0xc04fcb18`, `runqueues=0xc002cc40`, `rq_curr=0x464`, `rq_idle=0x468`, `task_fs=0x298`, `task_nsproxy=0x2a4`, `task_real_cred=0x31c`, `task_cred=0x29c`, `init_task=0xc04ff058`, `init_fs=0xc0515ba0`, `init_nsproxy=0xc0512f58`, `page_offset=0xc0000000`, `task_size=0xbf000000`, `thread_size=0x2000`; plist `plist_iov=7`, `plist_addr_off=8`, `plist_namelen=32`;
- superroot grsec 2.2.2: `grsec_block=0xc05c20c8`, `grsec_lock=0xc05c2148`, `flag.grsec_lock=0x80`, `flag.romount_protect=0xb0`, `apply` 11 flags (sem `chroot_deny_bad_rename`), método `ghostlock-v3-plist-tcp-wmem-zero`;
- portal: `init_uts_ns=0xc04ffcac`, `task_comm_offset=0x1f0` (fallback `init_task.comm` `swapper` quando o padrão de disassembly de `__set_task_comm`/`__get_task_comm` não se aplica ao 3.0), `root_port=23230`, `v_rq=0x0` (dinâmico via `__per_cpu_offset[0]`).

O alvo `4200x-16.1.4.1227` é **oculto/experimental/não oficial**, com `ghostlock_version:3`, `root_method:dev-portal-dcl-ghostlock`, `parsejson_uaf:patched`, `verified:[]`, `superroot.verified:[]`, `lock_optional:false`; o gate estrito o rejeita (`unvalidated_target`) e o root só roda com **opt-in explícito** (checkbox + confirmação no Studio ou `--allow-unvalidated-root --confirm-unvalidated` no CLI), nunca por test ZIP/ParseJSON UAF (corrigido no 16.1; app e Studio bloqueiam essa rota e direcionam ao Portal dev DCL).

- **Helper `root_orch3_v3`** (`exploit/roku161/root_orch3_v3.c`, `tools/roku161_root_orch3_v3.arm`, MD5 `8ed757c92e6ce150fd512377deeb2738`): estático ARMv7 musl, executa do uid 33 via DCL, valida `kernel`/`/etc/build-info` esperados antes de tocar no kernel, usa o primitivo **GhostLock v3 plist** (`GHOST3 ghost3`), lê `__per_cpu_offset[0]` via `uname/uts_ns`, acha a task (`comm gagent`), grava `real_cred/cred=init_cred` e `task->fs=init_fs`, restaura `uts_ns`, sobe root shell **TCP 23230**, aceita `post_script` opcional (persistência), grava `/tmp/appx/wmem_orig` e `/tmp/appx/v3_state` para o `srpatch` v3 e **não tem callback/IP de PC** (logs em stderr/`/pkgs/out`). Args: 19 posicionais (`plist_iov plist_addr_off plist_namelen init_nsproxy init_cred init_fs init_uts_ns v_rq|0 runqueues pcpu_read rq_curr_off init_task task_fs task_real_cred task_cred task_comm_off root_port expected_kernel expected_build`) + `post_script` opcional.
- **Superroot v3 seguro**: o `srpatch` v3 **não usa zero literal no plist** (prev=0 faultaria); recalcula `task->gr_chrooted` via `clone(CLONE_FS)+unshare(CLONE_FS)`, aponta `tcp_wmem.data` ao alvo via GhostLock v3 (escrita de ponteiro não-zero), grava `0` via `/proc/sys/net/ipv4/tcp_wmem`, restaura `tcp_wmem.data` para `tcp_wmem_orig` e os 3 ints originais, e repara os side-effects das leituras (`pcpu_last_unit_cpu`, `rq->nr_uninterruptible`). O fluxo automático `runRoku161Superroot` aplica os 11 flags via `srpatch step <flag> --no-prim` + probes reais + rollback; `grsec_lock` permanece 1.
- **Handoff/persistência**: o mesmo `runRoku161ManagerHandoff`/`runRoku161Persistence` funcionam para v3 (bundle com `root_orch3_v3` renomeado para `appx/root_orch3`, `root_orch3.args` de 19 args, `target.env` v3 com plist/tcp_wmem_orig, `MODE=portal161`); `root_persist.sh`/`root_persist_tv.sh`/`root_persist_boot.sh` escolhem helper/args v2 ou v3 por `ghostlock_version` e o boot uid 501 executa `root_orch3` (v3) → `rootpersist_after.sh`/`srpatch` v3 → `handoff.sh`, mantendo o caminho ParseJSON UAF pré-16.1 via `gx_bind_soft`. **Nada disso foi validado em hardware 4200X**: o primitivo plist/zero-write v3 só foi validado em QEMU vanilla 3.0.82 (issue #11); root, superroot, handoff e persistência no 4200X real permanecem **não validados** e o gate fica fail-closed sem opt-in.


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
7. **Superroot em RAM (validado no 16.1.4 em 2026-12-31, em sessão e no boot persistente)** — os 12 flags de `superroot.apply` (`grsec_block=0xc0765514`) foram zerados via `srpatch step <flag> --no-prim` (GhostLock clássico, 1 escrita por filho; **sem** `kread2`/pré-primitiva) com probes reais: `mount(tmpfs)`, `mount(proc)`, `klogctl`, `chmod 0777`, `mknod`, unix bind/connect, `shmget/shmat` e escrita de sysctl (`printk`). `grsec_lock` permaneceu **1** (não foi desligado). `sroot_tool` via `/proc/sys/kernel/grsecurity` falha `EPERM` no 16.1 (usar `srpatch` direto). O fluxo Studio/CLI aplica esse superroot automaticamente (`runRoku161Superroot`), com retries, probes reais e rollback seguro via `srpatch restore`/sysctl; `--no-superroot` pula a etapa. O alvo registra `superroot.verified`.

## 3. O que NÃO é feito

- Sem **flash, escrita em MTD/bootloader, update ou downgrade** (sem flash/MTD/update). A sessão atual (root/superroot/manager/SSH) fica em RAM; a persistência opcional grava apenas o bundle e o hook NVRAM reversível (`/nvram/SharedObjectNumPages`, removido/restaurado por `disable`/`purge`), além do staging de SSH em `/nvram/miragem/ssh`.
- **Persistência de root no 16.1:** roteada pelo método no `target.env`; `portal161` executa `root_orch3` direto no boot uid 501 → superroot → handoff, sem portal/senha/UAF, e o mesmo hook mantém ParseJSON UAF pré-16.1 via `gx_bind_soft`. O Studio/CLI instala por padrão (checkbox/`--no-persist` desliga; `--persist-disable`/`--persist-purge` removem/restauram o hook).
- Sem credenciais no app/repo/logs: o app Roku **não** conhece a senha do portal e não executa a injeção; ele detecta o 16.1/ParseJSON corrigido e orienta o usuário a usar o Miragem Studio (PC/Android) no método Portal dev DCL (alvo validado 16.1.4). O Studio pede a senha no campo já existente e redige logs.
- Sem copiar/redistribuir binários ou assets do Telinux: o ZIP DCL placeholder é gerado localmente (`MiragemDevLib`, `data.bin` de 4 MiB), o `root_orch3` é build próprio do projeto a partir de `exploit/roku161/` e o helper não contém IP fixo de PC (o callback original foi removido; logs vão para stderr/`/pkgs/out`).
- Validação somente na Express 16.1.4 do proprietário: `read`/`root`/`chroot-escape`/`superroot`/`handoff`/`persistência` validados em reboot real; outros modelos/builds 16.x ou jailbreak de outros aparelhos não foram validados.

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
- `superroot` é derivado estaticamente (mesmo bloco grsec do 16.0.4 AEH), com `lock_optional: false`; **validado no 16.1.4 em 2026-12-31** (`superroot.verified` com mount/proc/dmesg/chmod/mknod/unix/shmat/sysctl; `grsec_lock` permanece 1).
- O build completo `AEH.14E01227A` distingue 16.1.4 de `AEH.04E00853A` (16.0.4); o gate exige modelo (`3930BR`/`3930X` + `EXPRESS`), build completa, OS 16.1.4/1227 e kernel `4.9.185-grsec` pós-root.
- O alvo é oculto/experimental/fora do catálogo normal (`build.mjs` e landing filtram `experimental`; `hidden`/`unofficial` também ficam fora de listagens de catálogo), mas continua em `kernels.json`/app/Studio para metadata pós-root e validação.


### Alvo `4200x-16.1.4.1227` (Roku 3 4200X, GhostLock v3 — derivado, NÃO validado)

```json
{
  "id": "4200x-16.1.4.1227",
  "ghostlock_version": 3,
  "plist_iov": 7,
  "plist_addr_off": 8,
  "plist_namelen": 32,
  "root_method": "dev-portal-dcl-ghostlock",
  "parsejson_uaf": "patched",
  "experimental": true,
  "hidden": true,
  "unofficial": true,
  "model_ids": ["4200X"],
  "os": "16.1.4.1227",
  "build": "04H.14E01227A",
  "build_suffix": "14E01227A",
  "kernel": "3.0.82-grsec",
  "verified": [],
  "root_chain": {
    "impl": "root_orch3_v3",
    "helper": "roku161_root_orch3_v3.arm",
    "helper_md5": "8ed757c92e6ce150fd512377deeb2738",
    "init_uts_ns": "0xc04ffcac",
    "task_comm_offset": "0x1f0",
    "v_rq": "0x0",
    "root_port": 23230
  }
}
```

`superroot.verified`/`verified` são vazios de propósito; `validateDerivedTarget`/`validatePortalRootTarget` aceitam o schema v3, mas o gate estrito (`matchRoku161Device`) recusa `unvalidated_target` até validação em TV. O Studio/CLI expõem o alvo como candidato com opt-in; a derivação pelo firmware oficial `04H.14E01227A` reproduz exatamente os 18 offsets, plist e superroot e retorna `compareWithKnown.exact_match=true` contra este alvo (diferente do `4200x-16.0.4.853`, cujo kernel é outro).

## 5. Studio, CLI e app

- **Núcleo compartilhado:** `studio/www/core/portal_dcl.js` (puro JS; roda no Electron, Android WebView e testes Node) + roteamento puro em `core/method_routing.js`. Implementa Digest com cache de challenge, multipart, ZIP DCL próprio, sufixo validado, `InstallLib_`/`Convert to squash` com retries, `GET /pkgs/out`, **sonda genérica uid 33** (`runPortalDclProbe`, comandos fixos whitelisted, sem helper/root), verificação do helper MD5, gate de alvo/build/modelo/kernel genérico por alvo (`matchRoku161Device`/`evaluatePortalRouting`), `root_orch3`, verificação `uid=0`/kernel pelo shell root 23230, superroot automático, handoff automático manager 8090/SSH 22, persistência NVRAM automática e cleanup.
- **UI:** aba **Instalar → Portal dev DCL (experimental)** com nota de roteamento automático: 16.1+ cai direto nela e marca ParseJSON UAF como corrigido/indisponível; pré-16.1 mostra os dois métodos para escolha; card no Manager (**Portal dev DCL**) e suporte no wizard (validação de versão/ParseJSON corrigido). Botão de root só habilita com o alvo validado (`3930br-16.1.4.1227`); botão **Provar portal DCL / uid33 (genérico, sem root)** fica disponível para sonda/diagnóstico em qualquer TV com dev portal, sem executar GhostLock em build desconhecida. O mesmo campo de IP/senha do portal é usado; nenhum helper/offset 16.1 é enviado a aparelho fora do alvo validado.
- **CLI PC:** `tools/roku161_portal.mjs` (usa o mesmo núcleo/transporte Node). Exemplos:
  - `ROKU_PORTAL_PASSWORD=... node tools/roku161_portal.mjs --host <ip> --dry-run` (só lê ECP, mostra roteamento/alvo, não envia nada);
  - `node tools/roku161_portal.mjs --host <ip> --dry-run --derive [--emit-target /tmp/derived.json]` (baixa firmware oficial pelo build-number, analisa e deriva; não envia nada à TV);
  - `... --derive --firmware-file update.roku` (fallback local, mesmo parser);
  - `... --derive --allow-unvalidated-root --confirm-unvalidated --no-handoff` (opt-in explícito de root em alvo derivado não validado; fail closed se faltar campo); o mesmo opt-in vale para o alvo oculto não validado `4200x-16.1.4.1227` (helper v3; `--helper-v3` opcional), sempre bloqueado sem confirmação;
  - `ROKU_PORTAL_PASSWORD=... node tools/roku161_portal.mjs --host <ip>` (cadeia completa automática: root → superroot via `srpatch step <flag> --no-prim` + probes → handoff manager/SSH → root persistente NVRAM/`SharedObjectNumPages`; use `--no-superroot`, `--no-handoff`, `--no-persist` para pular etapas; `--persist-disable`/`--persist-purge` para remover);
  - `ROKU_PORTAL_PASSWORD=... node tools/roku161_portal.mjs --host <ip> --probe` (sonda genérica uid 33, sem GhostLock/root, em qualquer Roku com dev portal);
  - `ROKU_PORTAL_PASSWORD=... node tools/roku161_portal.mjs --host <ip> --no-handoff` (root shell 23230 apenas; exige o alvo validado 16.1.4.1227);
  - `ROKU_PORTAL_PASSWORD=... node tools/roku161_portal.mjs --host <ip> --no-superroot --no-handoff --no-persist` (somente root shell 23230, sessão mínima).
- **App Roku:** detecta o alvo 16.1 validado (`parsejson_uaf=patched`/`root_method=dev-portal-dcl-ghostlock`) por modelo+build completa em `bin/kernels.json` **e também qualquer Roku OS 16.1+** (`isOs161Plus`) para bloquear o caminho ParseJSON/GhostLock antigo (`isV2GhostlockTarget` retorna falso) e mostrar orientação genérica para usar o Studio (Portal dev DCL / sonda uid 33; root automatizado só com alvo validado); mantém manager/status pós-root (8090) e metadata em `data/targets/3930br-16.1.4.1227.{env,json}`. O app não embute senha do portal.
- **Núcleo de firmware:** `studio/www/core/firmware.js` (`normalizeBuildNumber`, `firmwareUrlForBuild`, `resolveHostDoh`, `downloadOfficialFirmware`, `analyzeFirmwareBytes`, `derivePortalTargetFromAnalysis`, `portalTargetReadiness`).
- **Assets:** `exploit/roku161/{ghost_write.c,root_orch3.c,root_orch3_v3.c,handoff.sh}`, `tools/roku161_root_orch3.arm` (v2, MD5 em `root_chain.helper_md5`) e `tools/roku161_root_orch3_v3.arm` (v3, MD5 em `root_chain.helper_md5`), `tools/build_roku161.py` (verifica/sincroniza/recompila ambos com musl), `studio/www/resources/{roku161_root_orch3.arm,roku161_root_orch3_v3.arm,roku161_handoff.sh}`.

## 6. Atribuição e créditos

A técnica de **injeção de comando no portal de desenvolvimento DCL** (`InstallLib_...` + `Convert to squash`, uid 33, `/pkgs/out`) foi encontrada no repositório público no GitHub **`RebeccaSkittles/Telinux`** (que não possui README nem arquivo de licença). Este repositório **reimplementou** a técnica de forma independente em JS/C, com ZIP DCL próprio e helpers próprios; **nenhum binário, asset, `blockD.zip` ou script do Telinux é copiado ou redistribuído** aqui. O exploit de kernel do Telinux (**CVE-2017-11176**, `mq_notify`/netlink) **nao se aplica** ao kernel Roku `4.9.185` e **não foi usado**; a escalada uid 33 → root usa o GhostLock (CVE-2026-43499) já pesquisado pelo Miragem.

## 7. Limites e segurança

- **Experimental/oculto/não oficial** para o root automatizado: somente Express 3930BR/3930X 16.1.4.1227 do proprietário; qualquer outro modelo/build falha fechado antes de enviar helper/offset de GhostLock (`matchRoku161Device` / gate estrito). Alvos derivados do firmware são exibidos como não validados e exigem opt-in explícito; campos `TODO` são fail-closed. Um alvo derivado nao validado nunca e aceito pelo gate estrito; campos ausentes ficam TODO e o root falha fechado. A **sonda genérica uid 33** do portal DCL pode rodar em outras versões/builds com dev mode/portal, mas não executa GhostLock, não grava offsets e não é root.
- Requer **dev mode + senha do portal dev + mesma LAN**; o portal sem senha correta não executa nada. Sem senha, o Studio orienta e não tenta senha padrão.
- A injeção executa apenas comandos gerados/whitelisted (`SAFE_COMMAND_RE`), sem texto do usuário; o sufixo é limitado a 117 caracteres e os caminhos usam o truque `${S}`.
- A sessão atual (root/superroot/manager/SSH) fica em RAM; **não há flash/MTD/bootloader/update/FOTA**. A cadeia automática agora aplica **superroot** (12 flags via `srpatch step <flag> --no-prim` + probes reais; `grsec_lock` permanece 1; sem `kread2`/`--dry`/`sroot_tool`), executa **handoff manager 8090/SSH 22** e instala **root persistente opcional** pelo hook NVRAM **`/nvram/SharedObjectNumPages`** (S20nvram_sharedobject → `su app -c "shared_object_alloc <hook>"` → `boot.sh` como uid 501). No 16.1 o boot usa `root_orch3` direto (sem portal/senha/ParseJSON UAF), depois superroot e handoff; para alvos **ParseJSON UAF (pré-16.1/patched=vulnerable)** o boot preserva o caminho `gx_bind_soft esc`. A persistência é genérica por método no `target.env` (não exclusiva do 16.1); `disable`/`purge` removem/restauram o hook.
- Se a TV reiniciar, a sessão RAM (root/superroot/shell 23230/manager/SSH) se perde; com a persistência NVRAM habilitada o boot restaura tudo automaticamente; sem ela (`--no-persist` ou após `disable`/`purge`), reaplique pelo Studio (nova sessão) se necessário.

## 8. Evidência resumida (2026-12-31, TV do proprietário)

- `libBrightScript.so` 16.1.4 vivo/extraído com MD5 `6f8aca87288e782baff016249da6740b`; prova binária do incremento de refcount na tabela de interning (`0x4377779a` no 16.1 vs `0x437176ca` no 16.0.4).
- Foothold uid 33 repetível via portal DCL (`/incoming` noexec, `/cgi-bin/pkgs` exec), saída em `/pkgs/out`.
- GhostLock 16.1.4: escrita em memória de usuário, `dmesg`/`panic_on_oops` e `init_nsproxy.uts_ns`; `root_orch3` escreveu `real_cred`/`cred=init_cred` e `task->fs=init_fs`, restaurou `uts_ns`, confirmou `uid=0(root)` e rootfs do host (`/bin/sh`, `/bin/busybox`, `/bin/Application`, `/proc/version`); shell root em TCP 23230.
- **Fixes live-test (2026-12-31):** `busybox mkdir -p /incoming/w` antes do unzip do helper e `mkdir -p /incoming/m` antes do bundle de handoff (jail limpo não tinha esses diretórios); `root_orch3` passou a ler `__per_cpu_offset[0]` dinamicamente (após reboot o `V_RQ` fixo não servia; o target child podia aparecer com `w0=w1=init_task`), calculando `V_RQ = runqueues + pcpu0 + rq_curr_off - 4` e mantendo `SH->spin=1` na amostragem `uts_rq`; helper recompilado (musl ARMv7, MD5 `fa50f5fdcf99160c1f18ea7dc2ad7b42`) e sincronizado em `tools/`, `studio/www/resources/`, `kernels.json`, `bin/kernels.json` e `data/targets/`. CLI `node tools/roku161_portal.mjs --host <ip> --no-handoff` **passou ao vivo na Express 16.1.4** (uid=0 root shell em 23230 e kernel verificado); naquele teste inicial só o root shell havia sido validado — superroot, handoff manager/SSH e persistência foram validados depois (itens seguintes).
- **Validação live 2026-12-31:** (1) CLI genérico `--derive --use-derived --allow-unvalidated-root --confirm-unvalidated` baixou `AEH.14E01227A` via DoH (`firmware.roku.com`), derivou os 23 offsets + `init_uts_ns=0xc076b2e0` + `task_comm=0x3b8` (comparação `exact=true` com o alvo validado) e chegou a `uid=0` root shell 23230 com o helper de 15 args; (2) handoff manager 8090 (`root=true`) + SSH 22; (3) superroot RAM: 12 flags via `srpatch step --no-prim` + probes mount/proc/dmesg/chmod/mknod/unix/shmat/sysctl, `grsec_lock=1`, `sroot_tool` via sysctl EPERM; (4) **root persistente pelo hook NVRAM** (`/nvram/SharedObjectNumPages` → `root_persist/boot.sh` uid 501 → `root_orch3` → superroot → handoff) validado em reboot real e depois `disable`+reboot confirmou hook removido/portas fechadas; ParseJSON UAF pré-16.1 continua aceito pelo mesmo mecanismo (rota `gx_bind_soft`). Express final limpa (slot dev Miragem 1.2.12 preservado, sem hook/root/manager/SSH); nenhum MTD/bootloader/flash/update tocado; sem serial/MAC/device-id/chave/senha nos artefatos do repositório.
