# Kernels suportados

Registro das builds de kernel em que o **GhostLock** tem offsets confirmados.
O arquivo de dados é **`kernels.json`** (raiz do repositório).

O Miragem roda no **Roku OS 15.0.4/15.3.4/16.0.4** por dois caminhos: em **TVs
Roku com Ginga/DTV Play** (fluxo original) e, **sem Ginga**, pelo app Roku
**ParseJSON UAF** (`miragem-roku.zip`, `Miragem 1.2.12`, dev mode/sideload). O
registro (`kernels.json`, 7 alvos: 5 normais + 2 experimentais/ocultos) tem entradas verificadas na TV para o
**H536X / Philco PTV24G5YR2CP** (kernel **4.9.118 ARMv7** sem KASLR):
**15.0.4.5537** (build `G1G.04E05537A`, caminho legacy 1.2.0) e **15.3.4.2402**
(build `DDG.34E02402A`, GhostLock v2 — `ghost_buf`/`init_task`/`init_fs`/
`init_nsproxy`/`panic_on_oops` — validado em root, superroot e reboot real com
persistência V2 runtime-config/experimental); para o **Roku Express 4K
3940X2/3940BR2** (alias de modelo **3940RW2** aceito na mesma build `E4H.04E00853A`/kernel/`_stext`/`rb_erase`/`current_chrooted` via issue #16, não validado separadamente no hardware) em **16.0.4.853** (`E4H.04E00853A`, `4.9.185-grsec`,
`stamp_mode=classic`/16 B) validação completa em root/superroot/escape/reboot;
para o **Roku Express 3930BR/3930X** em **16.0.4.853** (`AEH.04E00853A`,
`4.9.185-grsec`, `stamp_mode=classic` + `stamp_shift=0`) validação completa
(read/root/chroot-escape/superroot, fluxo padrão do app 1.2.12 e persistência
V2 `MODE=experimental` em 2 reboots controlados); e para o **Roku Express 4K+
3941X** em **16.0.4.853** (`CRH.04E00853A`, `4.9.185-grsec`) validação completa
(read/root/chroot-escape/superroot, fluxo do app 1.2.12 e persistência V2 em 2
reboots controlados); o **Roku Ultra 4850X/4850R** (`G6H.04E00853A`) segue como
alvo **experimental**, fora do catálogo normal (ver §2). Em **Roku OS 16.1.4 build
1227 (`AEH.14E01227A`)** o UAF do ParseJSON está corrigido; o alvo **experimental/oculto/não
oficial `3930br-16.1.4.1227`** (Express 3930BR/3930X, `4.9.185-grsec`, `stamp_mode=classic`/
`stamp_shift=0`) usa o método **dev-portal DCL + GhostLock 16.1** do Studio
(`root_method: "dev-portal-dcl-ghostlock"`, `parsejson_uaf: "patched"`) — ver
[`DEV-PORTAL-DCL.md`](DEV-PORTAL-DCL.md). Outras builds entram como novas
entradas em `kernels.json` (basta portar o GhostLock — `docs/PORTING.md`, com
autoport via uid 501); até lá, o app/instalador deve recusar o GhostLock em
kernel desconhecido (e o app ParseJSON abre o fallback uid 501 `u501sh` 2223
para coleta/port).

> O root persistente pós-boot V2 (**Miragem v1.1.3 / Studio 1.1.3 — em
> app Roku 1.2.12)** foi validado em reboot real na H536X 15.0.4.5537
> (`4.9.118`/`04E05537A`, `MODE=validated` **GhostLock v1 legacy**) e na
> **H536X 15.3.4.2402** (`4.9.118`/`34E02402A`, `MODE=experimental`
> runtime-config com `target.env` v2); `boot.sh` valida kernel/build/MD5 e
> aborta em alvo diferente. Ver [`PERSISTENCE.md`](PERSISTENCE.md).
>
> **Split explícito GhostLock v1 x v2:** cada alvo de `kernels.json` traz
> `ghostlock_version` (`1` = legacy v1, **somente** H536X 15.0.4.5537;
> `2` = GhostLock v2, **somente** alvos não-legacy como H536X 15.3.4.2402).
> O alvo `default_target` do registro é **`h536x-15.3.4.2402`** (último/latest):
> `bin/target.env`/`bin/target.json` do app e o default do Studio são v2
> 15.3.4, enquanto o app grava/instala `target.env`/`target.json` do **alvo
> selecionado** por OS/build (15.0.4 recebe sempre o v1 legacy, sem os 5 campos
> v2; 15.3.4 recebe o v2 com os 5 campos). `data/targets/<id>.env|json` guarda
> cada alvo para a persistência escolher pelo kernel/build real, e os binários
> `target_config.h`/scripts recusam v2 no 15.0.4 ou v2 sem os 5 campos.
>
> **Checagem de modelo específico (H000X sozinho NÃO basta):** H536X exige o
> par `model_numbers: ["H536X"]` + `model_names: ["PTV24G5YR2CP"]` (comparados
> normalizados, sem substring) contra `roDeviceInfo.GetModelDetails()/
> GetModelDisplayName()` e ECP `/query/device-info` **pelo IP da TV**
> (`model-number`/`model-name`/`friendly-model-name`). `GetModel()` retornou
> `H000X` na H536X, mas vários modelos Roku TV retornam `H000X`; por isso
> `model_ids` do H536X é `["H536X","PTV24G5YR2CP"]` e `H000X` fica só em
> `hw_models` (informativo, nunca aprova sozinho). `modelNumber`/`modelName`
> vazios/ambíguos ou ECP 403/offline = não confirmado => bloqueia alvo
> estático/legacy/GhostLock. Caso real de incompatibilidade: Element E450AC58R
> com HW `G000X` (e TCL com `H000X` + modelNumber/modelName próprios) no mesmo
> Roku OS 15.0.4 build 5537 **não** pode receber payload/offsets/legacy H536X —
> o app ignora o alvo H536X, avisa “modelo não validado / talvez compatível” e
> segue na descoberta dinâmica ParseJSON + coleta uid501 (`uname -a`/`kernel
> raw`/build), sem GhostLock até modelo específico+kernel+build casarem com um
> alvo validado. `target.env` inclui `model_ids=`/`model_numbers=`/
> `model_names=`/`hw_models=` e os validadores (app/Studio/persistência/TV)
> recusam env sem modelo ou com modelo divergente.

> **EN (short):** `kernels.json` is the supported-kernel registry. Miragem runs
> on Roku OS 15.0.4/15.3.4 via Ginga/DTV Play or, without Ginga, via the
> ParseJSON UAF app (dev mode/sideload); verified entries cover the H536X
> (Roku OS 15.0.4.5537 and 15.3.4.2402, Linux 4.9.118, armv7, no KASLR).
> Other builds only need the GhostLock ported (uid-501 autoport). The
> installer/exploit must select the entry that matches the device's reported
> OS/build (and, when available, the extracted kernel) and **refuse to run
> GhostLock on an unknown kernel**.

## 1. Schema (`schema: 1`)

```json
{
  "schema": 1,
  "updated": "AAAA-MM-DD",
  "default_target": "h536x-15.3.4.2402",
  "targets": [
    {
      "id": "h536x-15.0.4.5537",
      "ghostlock_version": 1,
      "model": "H536X / PTV24G5YR2CP",
      "model_ids": ["H536X", "PTV24G5YR2CP"],
      "model_numbers": ["H536X"],
      "model_names": ["PTV24G5YR2CP"],
      "hw_models": ["H000X"],
      "os": "15.0.4.5537",
      "build": "G1G.04E05537A",
      "kernel": "4.9.118",
      "arch": "armv7",
      "kimage": "no KASLR",
      "verified": ["read", "root", "chroot-escape"],
      "offsets": { "...": "0x..." }
    }
  ]
}
```

| Campo | Tipo | Uso |
|---|---|---|
| `id` | string | chave estável; use `<modelo>-<os>` em minúsculas (ex.: `h536x-15.0.4.5537`) |
| `ghostlock_version` | int | **obrigatório no alvo**: `1` = GhostLock v1 legacy (somente `h536x-15.0.4.5537`/4.9.118/`04E05537A`, sem os 5 campos v2) ou `2` = GhostLock v2 (demais alvos, exige os 5 campos v2) |
| `default_target` | string (raiz) | `id` preferido/default/latest (hoje `h536x-15.3.4.2402`); o app/Studio/persistência ainda escolhem pelo OS/build/kernel real da TV |
| `model` | string | modelo comercial / codinome que a TV reporta |
| `model_ids` | array | **obrigatório**: IDs de modelo aceitos (normalizados; H536X = `["H536X","PTV24G5YR2CP"]`; **não** usar `H000X` genérico). OS/build iguais **não** bastam; sem interseção explícita ou modelo vazio/genérico o alvo é recusado. |
| `model_numbers` / `model_names` | array | **obrigatórios no H536X**: par específico `["H536X"]` + `["PTV24G5YR2CP"]` (ECP/roDeviceInfo model-number+model-name; ambos precisam casar; vazio/ambíguo/ECP offline bloqueia). |
| `hw_models` | array | informativo (ex.: `["H000X"]`); **sozinho nunca aprova alvo** (vários modelos retornam H000X). `G000X`/Element proibido em H536X. |
| `os` | string | versão do Roku OS, como em `/etc/BUILD_PLID` ou no update |
| `build` | string | build interno do OS (opcional, mas recomendado) |
| `kernel` | string | `uname -r` / versão do Linux |
| `arch` | string | arquitetura (`armv7`, `aarch64`, ...) |
| `kimage` | string | propriedade do kernel: `no KASLR`, `KASLR`, ... |
| `verified` | array | o que foi testado nessa build: `read`, `root`, `chroot-escape` |
| `offsets` | object | tabela abaixo; valores hex em string para não perder formatação |
| `root_method` | string | opcional; `dev-portal-dcl-ghostlock` nos alvos experimentais 16.1.4.1227 (Express 3930BR/3930X v2 validado e Roku 3 4200X v3 não validado; exige `parsejson_uaf=patched`, `hidden/experimental/unofficial=true` e `root_chain`) |
| `parsejson_uaf` | string | opcional; `patched` (16.1.4) ou `vulnerable`; `patched` significa que o app ParseJSON não se aplica |
| `root_chain` | object | metadados do helper `root_orch3` (v2) ou `root_orch3_v3` (v3) (`impl`, `helper`, `helper_md5`, `root_port`, `task_comm_offset`, `init_uts_ns`, `v_rq`, opcionais `pcpu0_offset`/`rq0`; `init_uts_ns` e `task_comm_offset` são derivados estaticamente — `init_nsproxy+4` + assinatura Linux, `__set_task_comm`/`__get_task_comm` ou fallback `init_task.comm swapper` no 3.0 — e ficam `TODO`/fail-closed se faltarem). Alvos derivados incluem `unvalidated:true`/`root_chain.unvalidated:true` e `verified:[]`; em v3 o helper é obrigatoriamente `roku161_root_orch3_v3.arm`/`root_orch3_v3` e `v_rq` pode ser `0x0` (dinâmico) |

### 1.1 `offsets`

Todos os valores são hexadecimais de 32 bits (ARMv7). Endereços absolutos são
do espaço do kernel (`0x80000000`+); os demais são offsets de campo.

| Chave | Símbolo / campo | Onde é usado |
|---|---|---|
| `_stext` | início do kernel | sanidade / base |
| `init_cred` | `init_cred` | escrita `task->cred` / `real_cred` |
| `tcp_wmem_data` | campo `data` do sysctl estático `tcp_wmem` | leitura 4+4 via `/proc/sys/net/ipv4/tcp_wmem` |
| `__per_cpu_offset` | `__per_cpu_offset[0]` | achar a `runqueue` da CPU 0 |
| `runqueues` | `runqueues` (link) | base da `rq` |
| `rq_curr` | `rq->curr` | task atual (alvo da escalada) |
| `rq_idle` | `rq->idle` | `init_task`; de onde sai `init_fs` |
| `task_fs` | `task->fs` | escape do chroot (`task->fs = init_fs`) |
| `task_nsproxy` | `task->nsproxy` | validação de `mnt_ns->root` |
| `task_real_cred` | `task->real_cred` | escalada |
| `task_cred` | `task->cred` | escalada |
| `fs_root` | `fs->root` (path: mnt, dentry) | validação do chroot |
| `mnt_namespace_root` | `mnt_namespace->root` | `current_chrooted()` |
| `rb_erase` | `rb_erase` | alvo do primitivo de escrita |
| `current_chrooted` | `current_chrooted` | lógica do escape |
| `page_offset` | `PAGE_OFFSET` | validação de ponteiros |
| `task_size` | `TASK_SIZE` | validação de ponteiros |
| `thread_size` | `THREAD_SIZE` | validação de stack |
| `ghost_buf` | buffer estático de 20 B (`write_CMA_threshold_proc`) | GhostLock v2: fake `rt_mutex`/lock via `/proc/CMA_threshold` |
| `init_task` | `init_task` | GhostLock v2: `task->fs`/`nsproxy` do init (`rq->idle`) |
| `init_fs` | `init_task.fs` | escape do chroot (`task->fs = init_fs`) + `chrooted` |
| `init_nsproxy` | `init_task.nsproxy` | alinhar `task->nsproxy` ao `mnt_ns` init (mount real) |
| `panic_on_oops` | `panic_on_oops` | GhostLock v2: zerar via stamp para não panicar em oops |

### 1.1.1 Split explícito GhostLock v1 legacy x GhostLock v2

- **GhostLock v1 legacy (`ghostlock_version: 1`)** é o caminho validado na
  **H536X 15.0.4.5537** (`4.9.118`/`04E05537A`): usa os binários/`after_root.sh`
  **legacy 1.2.0** (`bin/legacy_h536x/`/`tools/legacy_h536x/`, md5 preservados)
  com `target.env` v1 explícito (`ghostlock_version=1`, 18 offsets clássicos,
  **sem** `ghost_buf`/`init_task`/`init_fs`/`init_nsproxy`/`panic_on_oops`). É
  o único alvo aceito como v1; `target_config.h` recusa `ghostlock_version=2`
  ou qualquer campo v2 no 15.0.4.
- **GhostLock v2 (`ghostlock_version: 2`)** é o caminho validado na **H536X
  15.3.4.2402** (`DDG.34E02402A`): exige os cinco campos adicionais
  `ghost_buf`, `init_task`, `init_fs`, `init_nsproxy` e `panic_on_oops`
  (endereços hex32 na faixa do kernel, `ghost_buf` alinhado a 4) além dos 18
  clássicos, e usa os binários genéricos runtime-config. O `target_config.h`,
  os scripts de persistência, o app, o Studio (`payload.js`/`kernel_engine.js`)
  e o `fallback_kernel.py` **recusam** v2 sem `ghostlock_version=2` ou sem
  qualquer um dos 5 campos, e recusam `ghostlock_version=1` fora do 15.0.4.
  Esses campos são necessários para o fake `rt_mutex` via
  `/proc/CMA_threshold`, escritas de credenciais/namespace e `panic_on_oops=0`
  sem panicar a TV. Evidência da H536X 15.3.4.2402: `ghost_buf=0x8088aa2c`,
  `init_task=0x80823400`, `init_fs=0x80831014`, `init_nsproxy=0x8082a948`,
  `panic_on_oops=0x8087d32c` (derivados pelo `fallback_kernel.py`, `todos=[]`,
  e validados em root+superroot+reboot real nessa build).
- **GhostLock v2 com `stamp_mode` explícito (`v2`/CMA x `classic`/16 B):**
  cada alvo v2 declara `stamp_mode` em `kernels.json`/`target.env`: `v2`
  (padrão histórico, H536X 15.3.4.2402, usa `/proc/CMA_threshold` e
  `ghost_buf` real) ou `classic` (Roku OS 16.0.4.853 / 4.9.185-grsec, sem
  `write_CMA_threshold_proc`, usa stamp clássico de 16 B
  `tree_entry.__rb_parent_color = alvo-4`, `rb_right = valor`, `rb_left = 0`,
  mantendo `waiter->task/lock/prio` do frame real do futex). `stamp_mode`
  ausente em target.env v2 antigo assume `v2`; o código NÃO decide pelo
  `access("/proc/CMA_threshold")`. O modo clássico aceita `stamp_iov=1`
  opcional (iovstack de 6 iovecs em `___sys_sendmsg`) para kernels em que o
  buffer `address` não coincide com o `rt_waiter`; o caminho de 16 B padrão
  fica inalterado (`stamp_iov` ausente). No **3930BR 16.0.4.853 (AEH)** o `address`
  de `___sys_sendmsg` coincide com `rt_waiter.tree_entry`: o alvo declara
  `stamp_shift=0` (default `4` nos demais; só `0`/`4` são aceitos, `!=4`
  proibido no legacy 15.0.4, e `0` exige `stamp_mode=classic` sem `stamp_iov`)
  e o kernel copia 12 B (`parent=target-4`, `right=value`, `left=0`)
  preservando `pi_tree_entry`. `ghost_buf` continua obrigatório no schema como
  placeholder válido no modo clássico (não é escrito).
  No modo clássico o victim pode cair para CPU1 com <3 CPUs online (CPU2/CPU3
  em hot-unplug no Roku OS 16) ou se `pin(2)` falhar; a main fica na CPU0 e a
  espera do `g_stamped` é spin puro em userspace até o stamp (o victim só
  retorna perto do timeout de ~3 s do `FUTEX_WAIT_REQUEUE_PI`), sem
  `usleep`/polling/`SIGKILL` na janela nem em falha. No modo CMA da H536X o
  timing/ordem validados são preservados (`setup_fakelock` após o stamp,
  espera original com `usleep`, victim em CPU2, sem `pin(0)` global da main).
  `srpatch_soft.c` usa a mesma regra para o superroot (`grsec_lock` via
  GhostLock clássico no 3940X2).
- **GhostLock v2 com `dance_mode` opcional (`inline` x `helper`):** campo opcional
  de `kernels.json`/`target.env`, com sentido apenas em `ghostlock_version: 2`:
  ausente ou `inline` (padrão) mantém o comportamento atual e a linha **não é
  emitida** no `target.env`; `helper` executa um processo helper novo e limpo por
  dance do GhostLock (sem herdar o estado da main) e é serializado como
  `dance_mode=helper` logo após `stamp_mode`. Valores desconhecidos são
  rejeitados em todas as camadas (C `target_config.h`, Python
  `build_parsejson_app.py`, JS `kernels.js`/`payload.js` e BrightScript
  `MiragemScene.brs`), e `dance_mode=helper` é proibido no alvo legacy v1
  (H536X 15.0.4.5537) em todas elas — inclusive em `target.env` legado só de
  metadados. O binário helper por dance é implementado neste PR.
- **Seleção/default:** o app casa kernel/arch/OS/build e grava/instala o
  `target.env`/`target.json` **do alvo escolhido** antes do GhostLock (inclusive
  no 15.0.4 legacy); `bin/target.env`/`bin/target.json` do ZIP e o
  `default_target` priorizam o latest **15.3.4.2402 v2**, e
  `data/targets/<id>.env|json` mantém os dois alvos para a persistência PC/TV
  escolher pelo kernel/build real (nunca mistura v1/v2).

### 1.2 `superroot`

**Obrigatório** para um port/alvo válido junto com os offsets do root (veja o
gate em `docs/SUPERROOT.md` §1.1: o gerenciador devolve `ok:false` /
`mode:"blocked"` se o alvo não tiver `superroot`, se build/kernel não conferir
ou se `grsec_lock` divergir). Descreve como desligar as travas do
**grsecurity** nessa build; os offsets de `flags` são **relativos a
`grsec_block`** (o bloco de flags escrito no boot por `grsecurity_init`).

```json
"superroot": {
  "method": "ghostlock-u32-write",
  "grsec_block": "0x8091e518",
  "grsec_lock": "0x8091e574",
  "apply": ["chroot_caps", "chroot_deny_mount", "chroot_deny_sysctl", "..."],
  "flags": { "chroot_findtask": "0x18", "chroot_deny_mount": "0x20", "...": "..." },
  "left_enabled": ["chroot_deny_fchdir", "chroot_deny_pivot", "tpe", "grsec_lock"],
  "verified": ["mount", "proc", "dmesg", "chmod", "mknod", "chroot", "unix", "shmat"],
  "lock_optional": true,
  "note": "escrever 0 (u32) em grsec_block+offset, uma variavel por corrida"
}
```

| Campo | Uso |
|---|---|
| `method` | como aplicar (`ghostlock-u32-write`) |
| `grsec_block` | base do bloco de flags (`.data`) |
| `grsec_lock` | endereço de `grsec_lock` (fica ligado; bloqueia sysctl) |
| `apply` | lista de flags desligadas pelo `srpatch` |
| `flags` | nome → offset relativo à base |
| `left_enabled` | o que fica ligado de propósito |
| `verified` | o que já foi medido funcionando |
| `lock_optional` | `true` **somente** se a escrita de `grsec_lock=0` via GhostLock + sysctl (modo rápido lock/apply) foi validada na TV; ausente/false usa `apply/races` |

Regras de teste (aprendidas na prática): **uma flag por corrida**, escrever
**0**, validar pelo **sysctl** e pelo efeito (`mount`, `dmesg`, `/proc`) — não
use a leitura pela primitiva, porque ela escreve **duas** palavras
(`*(alvo)=valor` e `*(valor)=alvo-4`) e corrompe o vizinho. Veja
[`SUPERROOT.md`](SUPERROOT.md).

## 1.3 `brightscript_targets.json` (ParseJSON UAF) e descoberta em runtime

Além de `kernels.json` (GhostLock/kernel + superroot), o método **ParseJSON
UAF** tinha uma tabela própria: **`brightscript_targets.json`** (copiada para o
app como `pkg:/targets.json`), que registra por build o layout do
`libBrightScript.so`/libc (`base`, classes `roString`/`roByteArray`, GOT
`strtod`/índices, `fake_buf_base`, md5/build-id, `system_minus_strtod`) e o
grooming N=256. **Atualização 2026-12-21:** a tabela virou **opcional/fallback**.
O app executa primeiro a **descoberta dinâmica em runtime** (sem tabela):
`discovery_class.json` (p11b sem `"a":""` final + lote de 64 `roByteArray`
para ler `classHigh3`), `discovery_split.json` (N=1024 + bigkey único -> fake
`roString` reutilizável), varredura da página de classes (`roString` ->
`roByteArray`), base ELF do `libBrightScript` descendo do ponteiro de nome,
fake `roByteArray` full-overwrite (`discovery_fake_lib.json`/
`discovery_fake_libc.json`), parse ELF32/ARM (`PT_DYNAMIC`, `DT_JMPREL`/`DT_REL`,
`dynsym`/`dynstr`) para achar a GOT de `strtod`, base da libc + `DT_GNU_HASH`
para `system`, `SetEntry` na GOT + `Val(cmd)` + restauração. Na TV H536X
15.0.4.5537 isso foi validado no boot frio (`dyn leak=...`, `dyn ok ...
libc=... system=...`, `after_root DONE`, `manager status ... root=true`) e no
teste com `targets.json={}` (`bsTargets=0`, `target=runtime-dynamic`, fallback
uid501/2223). Se a descoberta falhar e houver entrada de tabela, o app tenta o
payload de tabela; sem alvo/validação bloqueia antes de escrever. Premissas e
limitações (layout do parser/classes/fake, JSON sem NUL, janela ~16 MB,
`GNU_HASH`; kernel/GhostLock ainda por kernel em `kernels.json`) estão em
`brightscript-re/MIRAGEM-PORT-CONT.md` §8 e `docs/PORTING.md` §0.

Depois do shell uid 501, o app confere o **kernel** separadamente contra
`kernels.json`:

- `VERSION` (`/proc/version`) e `UNAME` (`uname -a`): precisa conter
  `kernel` (`4.9.118`) e `arch` (`armv7`);
- `BUILD` (`/etc/build-info`): precisa conter o sufixo depois do ponto do
  `build` do alvo (`G1G.04E05537A` → `04E05537A`); `/etc/BUILD_PLID` (`DD`)
  não é versão de OS e não é usado como tal;
- `os` do alvo (`15.0.4.5537`) contra `roDeviceInfo`/ECP (`15.0.4` +
  build `5537`).

Qualquer divergência loga os valores crus e o motivo no console 8085
(`MIRAGEM: target ... osOk=... buildOk=...`, `MIRAGEM: kernel target ...
kernelOk=...`) e **não** executa o GhostLock: abre o fallback uid 501 (porta
2223) para `tools/fallback_kernel.py` (ver `docs/PORTING.md` §0). Em loopback
o `GET 127.0.0.1:8060/query/device-info` retorna 404 neste firmware; o app
loga o motivo e segue com `roDeviceInfo.GetOSVersion()` (que na TV retorna
`build="5537"`, `major="15"`, `minor="0"`, `revision="4"`).

## 2. Estado atual (honesto)

- **Roku Express 3930BR (3930X), OS 16.0.4.853 (build `AEH.04E00853A`),
  kernel `4.9.185-grsec`, armv7, sem KASLR (base `0xc0208000`/`_stext=0xc02081c0`),
  alvo `3930br-16.0.4.853` — VALIDADO (`verified:
  ["read","root","chroot-escape","superroot"]`, `superroot.verified:
  ["mount","proc","dmesg","chmod","mknod","unix","shmat","sysctl"]`,
  `lock_optional:true`):** 23 offsets + bloco `superroot` derivados de
  `/proc/kallsyms` + vmlinux AEH pelo `tools/fallback_kernel.py`
  (`init_cred=0xc0771cd8`, `tcp_wmem_data=0xc0799950`,
  `__per_cpu_offset=0xc07652f0`, `runqueues=0xc0757e80`, `rq_curr=0x4a8`,
  `rq_idle=0x4ac`, `task_fs=0x468`, `task_nsproxy=0x470`,
  `task_real_cred=0x4e8`, `task_cred=0x578`, `rb_erase=0xc0386734`,
  `current_chrooted=0xc02d4cf2`, `ghost_buf=0xc0771cd0` placeholder
  (`init_cred-8`, não escrito), `init_task=0xc076b4c0`, `init_fs=0xc07780d4`,
  `init_nsproxy=0xc0771c24`, `panic_on_oops=0xc079f76c`; superroot
  `grsec_block=0xc0765514`, `grsec_lock=0xc0765564` em `flags=0x50`,
  `left_enabled` sem `tpe`/`tpe_gid`/`tpe_restrict_all`, `lock_optional:true`).
  **Stamp:** sem `/proc/CMA_threshold`, declara `stamp_mode=classic` +
  `stamp_shift=0` (sem `stamp_iov`): `address` de `___sys_sendmsg` coincide com
  `rt_waiter.tree_entry` e o stamp copia 12 B (`parent=target-4`, `right=value`,
  `left=0`) preservando `pi_tree_entry`. **Validação TV (2026-12-25):** read
  (`srpatch` musl com `.bss`/`CFG`/`FEATS` via `mmap` executou `r 0xc07652f0` →
  `1f3d6000 1f3e4000`); root/chroot-escape (`gx_bind_soft` staged +
  `after_root`: `self_root=/`, `p1_root=/`, `root_ls`); superroot com
  `srpatch step grsec_lock --no-prim --allow-lock` (1→0) + `sroot_tool` 12
  flags (`bad=0`) + efeitos reais `mount(tmpfs)`, `mount(proc)`, `dmesg/klogctl`,
  `chmod`, `mknod`, socket `AF_UNIX` bind/connect e `shmget`/`shmat`; manager
  `restore` → `apply/lock/0xc0765564` revalidado; **fluxo padrão do app 1.2.12**
  (ZIP final via portal → descoberta dinâmica → GhostLock → `after_root` →
  manager 8090/SSH 22/bindsh 2222; `/api/status` `root=true`,
  `/api/superroot` `active=true findtask=0 lock=0`); **persistência V2
  `MODE=experimental`** com bundle de 31 arquivos/MANIFEST OK/hook
  `/nvram/SharedObjectNumPages`/`attempts=0` em **2 reboots controlados**
  (root/superroot/manager/SSH subiram em ~79 s, `attempts=0`, hook restaurado),
  depois desativada via manager (hook original ausente restaurado, `HAD_PRE=0`,
  `ENABLED` removido, bundle re-stageado).
  **Cuidado/reboots:** `AEH` e `E4H` compartilham `build_suffix=04E00853A`;
  apenas o build completo desambigua `3930br-16.0.4.853` x
  `3940x2-16.0.4.853` (corrigido em `root_persist*.sh`/Studio). Nesta
  validação houve 2 reboots não planejados: (1) teste malformado
  `srpatch w 0xc0765560 1` (escrita de valor 1 pelo GhostLock não é segura;
  usar `restore`/sysctl — causou reboot); (2) fluxo padrão do app antes do fix
  `quietTicks` (polling `Val/system` a cada 0,8 s durante o GhostLock staged
  perturbava o timing e causava reboot). Corrigido: `srpatch` isola cada dança
  em filho (`stamp_shift=0`), `restore` repõe `chroot_deny_sysctl` antes do
  lock, e o app mantém janela quieta `quietTicks=100` (~40 s) antes de voltar
  a consultar `after.log`; depois disso o fluxo padrão fechou sem reboot. O SO
  permaneceu AEH 16.0.4.853 e não houve flash/MTD/U-Boot/update/FOTA emitido.
- **Roku Express 4K 3940X2 / 3940BR2 (alias de modelo `3940RW2`), OS 16.0.4.853
  (build `E4H.04E00853A`, kernel `4.9.185-grsec`, armv7, sem KASLR, base `0xc0208000`/`_stext=0xc0300000`):**
  validado em read (`0xc0a102b4` → `a=2fe60000 b=2fe6e000`), root e escape de
  chroot (`uid=0`, `task->fs=init_fs`, `task->nsproxy=init_nsproxy`, filho
  escapado) com o `gx_bind_soft` genérico v2; superroot (`grsec_lock=0` via
  GhostLock + 12 flags por sysctl; `mount`/`/proc`/`dmesg`/`chmod` reais) e
  root+superroot persistentes no boot validados com o worker dedicado do port
  em 3 reboots reais seguidos (hook `/nvram/SharedObjectNumPages` → worker →
  `gx_bind_soft esc`; prova em `/nvram/miragem_root_proof.txt`). O kernel
  **não tem `/proc/CMA_threshold`**: o `gx_bind_soft` usa o fallback
  clássico de 16 B descrito em §1.1.1; `ghost_buf=0xc0a1b84c` é placeholder
  (não é escrito). O `fallback_kernel.py` não derivou o kallsyms embutido
  nesta imagem (endereços `0xc0...` fora da faixa `0x80000000` que o parser
  espera), então os offsets foram derivados de `/proc/kallsyms` + disassembly
  e validados na TV. `3940RW2 / Roku Express 4K` (issue #16) reportou a mesma
  build `E4H.04E00853A`/OS/kernel e os mesmos símbolos `_stext=0xc0300000`,
  `rb_erase=0xc047b2d4` e `current_chrooted=0xc03ca75e`; o alias foi adicionado
  em `model_ids`/`model_numbers` do mesmo alvo `3940x2-16.0.4.853` (não foi
  validado separadamente nesse número de modelo). `lock_optional: true` (escrita de `grsec_lock=0` via
  GhostLock clássico + 12 flags por sysctl validada no port). Observação:
  esse kernel tem `futex_wait_requeue_pi` com o `rt_waiter` no mesmo layout de
  stack do H536X (o stamp de 16 B casa); no teste do `esc` genérico original o
  `rootagent_clean` parou em `copy_local_file` (`ETXTBSY`, pois o rootagent do
  boot já rodava de `/tmp/rootx/ra6`). A revisão local adicionou `stamp_mode`
  explícito, fallback clássico também no `srpatch` e, após reteste do
  contribuidor no 3940X2, spin clássico puro em userspace (sem polling/`usleep`
  nem `SIGKILL` em falha), com o caminho CMA/v2 da H536X preservado.
  **Correção do `srpatch` clássico (musl static, reteste 3940X2):** o
  `srpatch` estático glibc (`70db2c12...`, e variações glibc/raw-svc testadas
  pelo contribuidor) retornava `[ghost] chain trigger=0 e=0`/`ghost rc=0` mas
  **não escrevia** no alvo clássico (`step chroot_findtask/grsec_lock` ->
  `FALHOU: ... continua 1`), enquanto o `gx_bind_soft` e o mesmo `srpatch`
  recompilado em **musl static** funcionavam no mesmo boot/target.env.
  `exploit/parsejson/sched_attr_compat.h` fornece `struct sched_attr`/syscalls
  para libc sem `linux/sched/types.h` (incluído por `srpatch_soft.c` quando
  `!__GLIBC__`); `srpatch` agora é compilado com
  `zig cc -target arm-linux-musleabi -O2 -static -no-pie` ->
  `srpatch 8d1afcfafc3124bc6c216388e617d906` (1.474.464 B), com
  `gx_bind_soft 97f24d72e1a3b050cc46ef97ac4c666b` inalterado (rev
  `2026-12-24-classic-spin+diag1` com `version`/`--version`, self-md5 no log,
  uid/euid/cpus/classic, pin fallback e `timespec` de 32 bits no clássico; o
  caminho CMA/v2 da H536X mantém timeout/ordem originais). ZIP do app/Studio
  `f49d9892a82e8e613ab3f73a166ee7f9` (3.934.828 B) contém o `srpatch` musl.
  `tools/build_parsejson_app.py` compila `srpatch` com `zig`/`MUSL_CC` (ou
  preserva o `srpatch` musl pré-compilado se ausentes) e nunca o substitui
  pelo build glibc, que quebra o `stamp_mode=classic` no 3940X2. Validado no
  3940X2: `srpatch version` -> `bin_md5=8d1afcf...`; `step chroot_findtask
  --no-prim` OK (1->0) e `step grsec_lock --no-prim --allow-lock` OK em boot
  limpo (1->0), com uma falha não determinística observada em outro boot
  (janela de timing do GhostLock clássico) que passou na repetição em boot
  limpo. O caminho CMA/v2 da H536X 15.3.4.2402 foi validado em TV real com o
  `srpatch` musl (`step chroot_findtask --no-prim`, 1->0, `rc=0`, `classic=0`,
  `cpus=4`) e `gx_bind_soft` (`read 0x8081d2e0` -> `a=1a344000 b=1a351000`,
  `rc=0`), preservando root/superroot, config Privacy/autostart e rootpersist
  (`attempts=0`), sem reboot; legacy `bin/legacy_h536x` permanece inalterado
  (`gx 99f5bbc5...`, `srpatch 68fb42c4...`). Em reteste, conferir `md5sum` de
  todos os caminhos executáveis (`pkg:/bin/srpatch`, `/tmp/appx/srpatch`,
  `/tmp/miragem/srpatch`, `/nvram/miragem/srpatch`) e o `bin_md5` no log.
- **Roku Ultra 4850X / 4850R, OS 16.0.4.853 (build `G6H.04E00853A`,
  kernel `4.9.185-grsec`, armv7, sem KASLR, base `0xc0208000`/`_stext=0xc0300000`) —
  EXPERIMENTAL / fora do catálogo normal (`experimental: true`):**
  validado apenas em read e root com o modo clássico via processo helper
  (`dance_mode=helper`, `stamp_mode=classic`): `read 0xc0a0c2b8` (stamp 16 B)
  e `real_cred/cred=init_cred` → `uid=0`; a escrita `task->fs=init_fs` foi
  validada pelo exit status do helper. **Um GhostLock dance por processo**:
  neste kernel o segundo dance no mesmo processo trava (o caminho absoluto do
  próprio binário é resolvido antes de trocar `task->fs`; cada escrita roda
  em um helper novo, serializado e com status checado). `dance_mode=helper` é obrigatório neste
  alvo (`lock_optional: false`); no modo inline o alvo fica inutilizável.
  `nsproxy`, escape de chroot, superroot (`grsec_lock` + 12 flags) e
  persistência **não validados** (helper[4] nsproxy falhou com st=32512);
  `superroot.verified` vazio e `verified: ["read","root"]`. Os 23 offsets e
  o bloco `superroot` foram derivados estaticamente pelo
  `tools/fallback_kernel.py` e conferidos contra os símbolos do kallsyms do
  dispositivo; nenhum firmware, identificador de dispositivo ou chave. O alvo
  marcado `experimental: true` fica fora do catálogo normal do instalador,
  landing e `/api/targets` até completar a validação de chroot/nsproxy/superroot/
  persistência; não reivindicar superroot.
- **Roku Express 3930BR/3930X, OS 16.1.4.1227 (build `AEH.14E01227A`), kernel
  `4.9.185-grsec`, armv7 sem KASLR — EXPERIMENTAL/OCULTO/NÃO OFICIAL
  (`3930br-16.1.4.1227`, fora do catálogo normal):** o **ParseJSON UAF está
  corrigido** no 16.1 (a tabela de interning passou a incrementar o refcount
  do `roString` antes de guardar o ponteiro; o ponteiro stale não é mais
  devolvido). O método validado usa o **portal de desenvolvimento** (DCL
  `InstallLib_...` + `Convert to squash`, uid 33, saída em `/pkgs/out`),
  transfere o helper estático **`root_orch3`** e executa o **GhostLock 16.1**
  (`stamp_mode=classic`, `stamp_shift=0`; 23 offsets iguais ao 3930BR 16.0.4
  exceto `rb_erase=0xc0386774` `+0x40`; `task_comm=0x3b8` em
  `root_chain`) para `real_cred/cred=init_cred`, `task->fs=init_fs` e shell
  root em RAM na porta 23230 (helper com `__per_cpu_offset[0]` lido dinamicamente via GhostLock+uname; MD5 `fa50f5fdcf99160c1f18ea7dc2ad7b42`). Validado `read`/`root`/`chroot-escape` na
  Express 16.1.4 do proprietário; **superroot em RAM validado em 2026-12-31**
  (`superroot.verified: [mount, proc, dmesg, chmod, mknod, unix, shmat, sysctl]`;
  12 flags zerados via `srpatch step --no-prim`, `grsec_lock` permaneceu 1;
  `sroot_tool` via sysctl dá EPERM) e **handoff manager 8090/SSH 22
  validado em RAM** (`root_chain.handoff_verified: [manager-8090, ssh-22]`);
  **persistência pós-boot validada no 16.1 via hook NVRAM**
  (`/nvram/SharedObjectNumPages` → `root_persist/boot.sh` uid 501 →
  `root_orch3` direto → superroot → handoff; sem portal/senha/UAF) e o
  mesmo hook continua roteando ParseJSON UAF pré-16.1 via `gx_bind_soft`.
  Requer dev
  mode + senha do portal + mesma LAN; fail closed em qualquer outro
  modelo/build/kernel; sem flash/MTD/bootloader/update; a persistência opcional grava apenas o hook NVRAM reversível (`disable`/`purge` removem/restauram) e o reboot é manual para validar. O app Roku detecta o
  alvo patched, bloqueia o caminho ParseJSON/GhostLock antigo e orienta o uso
  do Studio; o Studio/CLI implementam a cadeia em `core/portal_dcl.js` /
  **Derivação automática/genérica:** o Studio/CLI (`core/firmware.js`) obtém o firmware oficial pelo `build-number` do ECP (`http://firmware.roku.com/<build>`, DoH/HTTP, SHA/formatos validados), analisa com o parser AImage/FIT/uImage/update.roku existente e deriva o alvo candidato do aparelho conectado; `init_uts_ns` e `task_comm_offset` são derivados estaticamente do kernel (sem valores fixos) e a derivação de `AEH.14E01227A` reproduz exatamente os offsets do alvo validado. Alvos derivados são **não validados** (`unvalidated:true`, `verified:[]`, `TODO` explícito quando faltar campo) e não passam no gate estrito; root só com opt-in explícito e confirmação, enquanto sonda/diagnóstico uid 33 funciona em qualquer TV dev-mode. `root_orch3` aceita 15 args (além do modo antigo 6/9) parametrizando todos os offsets/endereços/porta.
  `tools/roku161_portal.mjs`. Atribuição: técnica de portal DCL encontrada em
  `RebeccaSkittles/Telinux` (sem README/licença) e reimplementada de forma
  independente; nenhum binário/asset do Telinux é redistribuído; CVE-2017-11176
  não se aplica ao 4.9.185 e não é usado. Detalhes em
  [`DEV-PORTAL-DCL.md`](DEV-PORTAL-DCL.md).
- **Roku Express 4K+ 3941X (Marlin), OS 16.0.4.853 (build `CRH.04E00853A`,
  kernel `4.9.185-grsec`, armv7 THUMB2, sem KASLR, base `0xc0208000`/
  `_stext=0xc02081c0`) — VALIDADO em dispositivo (2026-12-28), suporte
  normal (sem `experimental`):** o fluxo do app 1.2.12 via portal (com
  `autoApplyRoot`) chega a
  read, root, chroot-escape reais (`uid=0`, `pwd=/`, `/proc/1/root -> /`) e
  superroot; a correção de colisão de sufixo no BrightScript permite percorrer
  todos os alvos de `kernels.json`, e o helper agora grava
  `task->nsproxy=init_nsproxy` antes de `task->fs=init_fs` (namespace de mount
  igual ao `/proc/1`). `dance_mode=helper` continua obrigatório (um GhostLock
  dance por processo; o segundo dance in-process retorna leituras stale). Os 23
  offsets e o bloco `superroot` (`grsec_block=0xc07b84d4`,
  `grsec_lock=0xc07b8530`, `ghost_buf=0xc07c3b90` placeholder) foram derivados
  pelo `tools/fallback_kernel.py` do kernel `CRH.04E00853A`. Superroot
  validado com `grsec_lock=0` + 12 flags (`bad=0`) e efeitos reais
  `mount(tmpfs)`, `mount(proc)`, `dmesg/klogctl`, `chmod`, `mknod`, `unix
  bind/connect`, `shmget/shmat` e `sysctl`; manager `restore` + `apply/races`
  revalidados (`lock_optional: false`). Persistência V2 `MODE=experimental`
  validada em 2 reboots controlados (hook `/nvram/SharedObjectNumPages`,
  `attempts=0`, root/superroot/manager/SSH sobem automaticamente; o gate de
  persistência aceita `/nvram` ext4 além de yaffs). `verified:
  ["read","root","chroot-escape","superroot"]` e `superroot.verified:
  ["mount","proc","dmesg","chmod","mknod","unix","shmat","sysctl"]`. Nenhum
  firmware, identificador de dispositivo ou chave no PR.

- **H536X 15.3.4.2402 (build `DDG.34E02402A`):** validado em root,
  superroot, escape de chroot e root persistente V2 runtime-config em reboot
  real (manager 8090/SSH 22/2222, `attempts=0`, hook restaurado/desativado);
  `kernels.json` traz os 23 offsets e o bloco `superroot` derivados pelo
  `fallback_kernel.py`.
- `kernels.json` é a **fonte de verdade** para novas builds; o bloco
  `superroot` (base do grsec + `grsec_lock` + flags + `lock_optional`) é
  **obrigatório** junto com os offsets do root.
- O app Roku 1.2.12 seleciona o alvo por kernel/build e **sempre** grava/instala
  `target.env`/`target.json` do alvo escolhido: na H536X 15.0.4.5537 usa o v1
  legacy (`ghostlock_version=1`, sem campos v2) + binários/`after_root.sh`
  legacy 1.2.0; na H536X 15.3.4.2402 gera o v2 (`ghostlock_version=2` + os 5
  campos) e usa os binários genéricos (`bin/gx_bind_soft`, `bin/srpatch`,
  `bin/sroot_tool`, `bin/after_root.sh`). O default/latest do ZIP é 15.3.4 v2;
  a persistência escolhe `data/targets/<id>.env|json` coerente com o
  kernel/build real (15.0.4 -> `MODE=validated`; 15.3.4 -> `MODE=experimental`).
- `exploit/gx.c` e `exploit/gx_bind.c` ainda compilam os offsets como `#define`
  (`K_INIT_CRED`, `K_TCPWMEM_DATA`, ...). Trocar a tabela exige recompilar o
  RLD; ainda **não** existe um passo de build que leia `kernels.json`
  automaticamente para gerar o binário.
- **App Roku `Miragem 1.2.12` (ParseJSON UAF):** depois do shell uid 501, o app
  confere kernel/build/OS na TV contra `kernels.json` (veja §1.3) e, em
  mismatch, **não roda o GhostLock**; sobe `u501sh` 2223 para o PC coletar/port
  com `tools/fallback_kernel.py`.
- **Instalador Ginga (`app/installer.html`):** a página não lê o kernel da TV.
  Ela pergunta ao host (`GET http://HOST:PORT/status`), que deve responder
  `{"uid500":true,"os":"15.0.4.5537","kernel":"4.9.118","supported":true}`.
  Sem endpoint, o instalador mostra "não foi possível confirmar o kernel" e
  abre a lista de alvos (`/api/targets`/`__TARGETS__`); com `supported:false`,
  bloqueia o GhostLock e pede o port. Esse endpoint no host continua **não
  implementado** (`tools/auto_root.py`/`miragemd` reportando OS/build/kernel);
  a lista de alvos em `/installer` cobre o caso. Contrato em `docs/SITE.md` §5.

## 2.1 Autoport estático (`tools/fallback_kernel.py`)

`tools/fallback_kernel.py` automatiza a coleta e a derivação de um alvo novo
sem root (uid 501) e sem gravar `kernels.json`:

- **Na TV (uid 501, somente leitura):** `--scan-mtd Firmware` lê via
  `READCHUNK /dev/mtdblock_Firmware` apenas os cabeçalhos AImage e a seção
  `kind=0x18` (uImage), valida CRC32 de cabeçalho e dados, descomprime
  (gzip/lzma) e analisa o vmlinux; no H536X 15.0.4.5537 foram 4,36 MB em
  ~7,2 s, com match exato contra `kernels.json`. `--dump-mtd` continua
  disponível para dump completo read-only (com `--chunk-size`/`--max-bytes` e
  progresso) e `--analyze-dump` analisa o dump. Boot/Rescue não são o kernel
  principal (Boot tem falsos `uImage`; Rescue é alternativo).
- **Offline:** `--update-roku` detecta/decripta o container externo
  AES-128-CBC (IV zero, PKCS7, chave pública Unixtract), lê o TAR →
  `manifest` → AImage → uImage (CRC) → vmlinux; `--kernel` aceita
  ELF/vmlinux/uImage/zImage/gzip/lzma/AImage/dump. A análise usa kallsyms
  embutido (fallback `/proc/kallsyms` apenas para o kernel principal/Firmware),
  disassembly Thumb-2 com **Capstone** e `ctl_table` para `tcp_wmem` e grsec.
- **Saídas:** `collect.json`, `kernels.draft.json` (compat), e quando há kernel
  `kernels.generated.json` + `port-report.json` (hashes, evidências e TODOs).
  Requisito opcional: `capstone` no PC; sem ele o script roda, avisa e deixa os
  offsets como `TODO`. O alvo gerado nasce `_draft`/`verified: []` — offsets
  são estáticos e precisam de validação na TV antes do PR. Testes leves das
  peças: `python3 tools/test_fallback_kernel.py` (uImage CRC/header+data,
  AImage/blob, manifest/TAR, roles, AES→TAR se `cryptography` existir).
- **Semp S42R (`update.roku.tcl.roku`):** análise offline derivou main/rescue
  (main `MLG.14E38300A` / build-info `DDG.14E38300A`, 4.9.118, uImage gzip
  `0x4771100`; rescue `MLG.14R38300A`, LZMA `0xd4b100`) e todos os 18 offsets
  + superroot do main e do rescue; **OS semântico/modelo/KASLR ficam TODO, o
  alvo nasce `_draft`/`verified: []`/`lock_optional: false` e não foi validado
  em TV**. Ver `brightscript-re/KERNEL-AUTOPORT-CONT.md` e
  `brightscript-re/fallback/semp-s42r-update/` (sem firmware no repo).

## 2.1.1 Validação na TV (obrigatória antes do PR)

- H536X/Firmware validado: `python3 tools/fallback_kernel.py --host <tv>
  --port 2223 --scan-mtd Firmware --out DIR` (somente leitura via
  `READCHUNK`; 4,36 MB em ~7,2 s; match exato 18 offsets + superroot).
- Dump completo opcional: `--dump-mtd <Nome> --chunk-size <1..8> --max-bytes`
  e análise offline com `--analyze-dump`/`--kernel`.
- `--verified read,root,chroot-escape` e `--superroot-verified
  mount,proc,dmesg,...` documentam o que passou na TV; `--lock-optional` só se
  o modo rápido `apply/lock` foi validado.
- `--emit-json` grava cópia do JSON gerado; o script nunca edita
  `kernels.json` sozinho.

## 2.2 `srpatch` musl estático e o fix de `.bss` (`CFG`/`FEATS` via `mmap`)

No alvo AEH `stamp_mode=classic`/`stamp_shift=0`, o `srpatch` musl estático
com `CFG` (~8,3 KB) e `FEATS` (~5,4 KB) em `.bss` estático quebrava a corrida
GhostLock em silêncio (o layout grande de BSS deslocava TLS/libc no binário
musl). `exploit/parsejson/srpatch_soft.c` agora aloca `CFG` e `FEATS` com
`mmap(MAP_PRIVATE|MAP_ANONYMOUS)` no início do `main` (`static tcfg_t *CFGp;
#define CFG (*CFGp)`), antes de `tcfg_load`/`init_feats`. Com isso o `srpatch`
musl (`zig cc -target arm-linux-musleabi -O2 -static -no-pie`) voltou a ler e
escrever no AEH; binário atual md5 `797de4f9c46861589001ef0be583af57`
(150.836 B), validado na TV em `r 0xc07652f0` → `1f3d6000 1f3e4000`
(`tcp_wmem.data` repontado). **Dança isolada no AEH:** no `stamp_shift=0`,
`kread2`/`kwrite` rodam cada dança em processo filho (`ghost_dance_one`), pois
duas danças sequenciais na mesma task falham silenciosamente nesse kernel
(ex.: `step` = pré-primitiva `kread2` + `kwrite`); isso tornou
`step grsec_lock --no-prim --allow-lock` confiável. **Restore:** `srpatch
restore` agora repõe `chroot_deny_sysctl=1` por último (antes do
`grsec_lock=1`), corrigindo o bug que deixava esse flag em 0; validado na TV
(flags 1, `grsec_lock=1`; manager `apply/lock` reaplicou 0). O `gx_bind_soft`
glibc staged (`a4eddbe1588da0664505cb1062ed05d8`) continua sendo o fluxo de
root/escape; o `sroot_tool` idem build. O app Roku 1.2.12 aplica janela quieta
`quietTicks=100` para alvos `stamp_shift=0`: durante ~40 s após lançar o
`gx_bind_soft esc` ele não executa `Val()/system()` de polling (cada poll
gerava forks/execs que perturbavam o timing do GhostLock staged no AEH e
causaram reboot); outros alvos mantêm o polling original. **Regra:**
`srpatch` nunca deve ser recompilado com glibc (o caminho clássico 3940X2/AEH
depende do musl estático); o build `tools/build_parsejson_app.py` preserva o
`srpatch` musl pré-compilado se `MUSL_CC`/`zig` não estiverem presentes.

### 4200X / 16.0.4.853 (`04H.04E00853A`) — Linux 3.0.82-grsec, GhostLock v3 (experimental, NÃO validado em TV)

O issue #11 trouxe o kernel **3.0.82-grsec** (ARMv7, `_stext=0xc0008000`,
raw 5.356.676 B SHA-256 `651832e2ed19874fff0860a7717c2cc7d8f8959981fff70519216a546616015d`).
O alvo `4200x-16.0.4.853` em `kernels.json`/`data/targets/` é **experimental e
não validado em hardware** (`verified: []`, `superroot.verified: []`,
`lock_optional: false`), derivado estaticamente pelo `fallback_kernel.py` e
pelo Studio (`kernel_engine.js`):

- `ghostlock_version: 3` (rtmutex com **plist** no Linux 3.0; caminho separado
  de v1/v2, sem `stamp_mode`/`dance_mode`/`ghost_buf`/`panic_on_oops`);
- layout de stack derivado da disassembly: `plist_iov=7`, `plist_addr_off=8`,
  `plist_namelen=32` (sendmmsg/verify_iovec não tocam `waiter->task`/`lock`);
- offsets v3: `init_cred=0xc0509038`, `tcp_wmem_data=0xc0522328`,
  `tcp_wmem_orig=0xc04f3f30`, `__per_cpu_offset=0xc04f2b18`,
  `runqueues=0xc002cc20`, `rq_curr=0x464`, `rq_idle=0x468`, `task_fs=0x298`,
  `task_cred=0x29c`, `task_nsproxy=0x2a4`, `task_real_cred=0x31c`,
  `init_task=0xc04f4fb8`, `init_fs=0xc050b1c0`, `init_nsproxy=0xc0508e98`,
  `page_offset=0xc0000000`, `task_size=0xbf000000`, `thread_size=0x2000`;
- superroot grsec 2.2.2 (ctl_table com handler `proc_dointvec`/minmax):
  `grsec_block=0xc05b64e8`, `grsec_lock=0xc05b6568` (`flag.grsec_lock=0x80`,
  `apply` com 11 flags, sem `chroot_deny_bad_rename`). O `srpatch` v3 usa
  `clone(CLONE_FS)+unshare(CLONE_FS)` para recalcular `task+0x3cd`
  (`gr_chrooted`) e zera flags via `tcp_wmem.data` + `write("0")` restaurado
  em seguida; `sroot_tool` limpa o resto por sysctl.

Validação estática: `fallback_kernel.py`/`kernel_engine.js` empatam exatamente
com o alvo 4200X (18 offsets + plist + superroot/flags). O primitivo plist/zero
write foi validado só em QEMU vanilla 3.0.82 (não no grsec/4200X); persistência,
root e superroot **não foram testados em TV**. O alvo é aceito apenas com
modelo `4200X` + kernel/build/OS exatos e `target.env` v3 completo (campos
plist/tcp_wmem_orig obrigatórios; qualquer TODO/offset inválido bloqueia).


### 4200X / 16.1.4.1227 (`04H.14E01227A`) — Linux 3.0.82-grsec, GhostLock v3 + Portal DCL (experimental, NÃO validado em TV)

Análise do firmware oficial `http://firmware.roku.com/04H.14E01227A` (49.201.664 B, HTTP 200, S3 `Last-Modified` 2026-12-30, SHA-1 metadata `7a1e2aba036808c1423764f4261a8a334e040395`, SHA-256 `b8fd1bc8f9f95f7606c9637f4ab145cf457494943cd82646597fbf676879114e`): bundle **AImage com padding 0x00/0xff** entre blocos (parser Python/JS aceita padding); kernel em `section3 kind=0x18` uImage **self-extracting LZMA**, **3.0.82-grsec** ARMv7 (modo ARM, sem KASLR, base `0xc0008000`), build line `#1 SMP PREEMPT Tue Apr 5 23:00:00 UTC 2011`, raw kernel 5.400.164 B SHA-256 `7658c7bca798b51cfe62e3398ff9fa767adba311ce190fc92fe65e213ae3fba4`. Comparado ao 16.0.4 do issue #11 (mesma versão `3.0.82-grsec`), **os offsets mudam**: `init_cred=0xc05130f8`, `tcp_wmem_data=0xc052cd08`, `tcp_wmem_orig=0xc04fdfd8`, `__per_cpu_offset=0xc04fcb18`, `runqueues=0xc002cc40`, `init_task=0xc04ff058`, `init_fs=0xc0515ba0`, `init_nsproxy=0xc0512f58`, `rb_erase=0xc01b8d98`; structs iguais: `rq_curr=0x464`, `rq_idle=0x468`, `task_fs=0x298`, `task_nsproxy=0x2a4`, `task_real_cred=0x31c`, `task_cred=0x29c`, `task_size=0xbf000000`, `thread_size=0x2000`; plist `7/8/32`; superroot `grsec_block=0xc05c20c8`, `grsec_lock=0xc05c2148`, `flag.grsec_lock=0x80`, `flag.romount_protect=0xb0`, `apply` 11 flags (sem `chroot_deny_bad_rename`); portal `init_uts_ns=0xc04ffcac`, `task_comm_offset=0x1f0` (fallback `init_task.comm swapper`), `v_rq=0x0` (dinâmico). Alvo `4200x-16.1.4.1227` em `kernels.json` com `ghostlock_version:3`, `root_method:dev-portal-dcl-ghostlock`, `parsejson_uaf:patched`, `hidden/experimental/unofficial:true`, **`verified:[]` e `superroot.verified:[]`** (não validado em hardware). Root somente via Portal dev DCL/`root_orch3_v3` com opt-in explícito; superroot v3 via `srpatch` tcp_wmem+gr_chrooted (sem zero literal no plist). O ParseJSON/test-ZIP do app não se aplica ao 16.1. O analisador Python/JS derivou os mesmos offsets/plist/superroot/portal (paridade) e o alvo derivado do firmware casa exatamente com `4200x-16.1.4.1227`.

## 3. Regra de seleção (para instalador e exploit)

1. Leia a build reportada pelo aparelho (ex.: `/etc/BUILD_PLID`,
   `/etc/build-info`, versão do OS no ECP). **Não** confie em
   `SoftwareUpdate/CurrVersion` no LinkDB: é só um valor gravado e não muda a
   versão real.
2. Procure em `kernels.json` a entrada cujo `os` (e `build`, quando existir)
   casa com o reportado. `model` sozinho **não** basta: o mesmo modelo pode
   receber builds diferentes.
3. Se o kernel extraído do update estiver disponível, confirme `kernel`,
   `build` e `arch` antes de usar.
4. Sem entrada que case: **não rode o GhostLock**. Mostre
   "kernel não suportado - veja docs/PORTING.md e envie o update.roku para
   portar". Um offset errado escreve em memória arbitrária e pode dar panic
   ou corromper a TV.
5. Uma build nova entra via PR: offsets preenchidos, leitura/escrita testadas,
   modelo/OS informados. Veja `.github/PULL_REQUEST_TEMPLATE.md`.

## 4. Adicionar uma build

O passo a passo (com o prompt para um agente) está em **`docs/PORTING.md`**.
Resumo:

1. Obtenha o `update.roku` da própria TV (https://tvupdate.roku.com/).
2. Extraia o kernel e rode `python3 tools/fallback_kernel.py --update-roku update.roku --out DIR` (ou `--host <tv> --port 2223 --scan-mtd Firmware --out DIR` via uid501 read-only); revise `port-report.json` e `kernels.generated.json` (TODO explícitos não são chutes).
3. Porte o gatilho e valide `read`, `root`, o escape do chroot e o `superroot` na TV.
4. Preencha a entrada em `kernels.json` e abra o PR.

Nada de firmware, `.pkg`/`.jwt`, chaves ou dumps no repositório. O PR leva só a
tabela e o log de teste.
