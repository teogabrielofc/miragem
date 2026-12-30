# Fix `apps.sh` / `pluglist` / `all.attr` (Roku OS 15.3.4)

## Causa raiz

1. O `pluglist` antigo (fora do repo, em `roku/analysis/plugin-poc`) lia sempre
   o vetor de plugins no endereço absoluto da build 15.0.4.5537:
   `0x41d1b188 + 0x40 = 0x41d1b1c8` (`std::vector<shared_ptr<Plugin>>`).
   Ele calculava `count = (vec[1] - vec[0]) / 8` sem validar endereços,
   alinhamento ou limite e iterava o resultado. Em 15.3.4.2402 o layout/
   endereço do `Application`/`libUILib` mudou; os três words lidos no endereço
   antigo viram lixo, `count` fica gigante e o loop de `pread` em
   `/proc/<pid>/mem` nunca termina (o `apps.sh` fica preso em `live_plugins`).
2. O `apps.sh` assumia `/tmp/ipc/plugins/*.attr` (um JSON por plugin) e
   `/tmp/ipc/plugins/repository.data`. Em 15.3.4 só existe
   `/tmp/ipc/plugins/all.attr`, um blob binário com os atributos concatenados;
   `attr_file_of`, `cmd_list_slots_fixed`, `auto_slot`, o watcher NDK e os
   scripts `zipapp`/`dlna`/`ndk apply` não achavam mais os plugins.
3. `write_patched_attr_json` gravava o attr de volta no arquivo por plugin;
   sem `*.attr`, não havia destino e o backup/restore de attr JSON ficava
   inoperante. `repository.data` também não existe mais para resolver
   `_install_path`.

Não havia amostra local de `all.attr` nem binário `Application`/`libUILib`
15.3.4 nos artefatos disponíveis (busca limitada em `/home/teogabriel/roku-2`
e `/tmp/opencode`; só há material 15.0.4 e targets `.env/.json`). Por isso o
parser e a descoberta foram feitos para não depender de offsets mágicos
novos, e o formato de `all.attr` é tratado de forma tolerante (ver abaixo).

## O que mudou

- **`tools/pluglist.c` + `tools/pluglist.arm` (novo no repo)**
  - Descoberta dinâmica via `/proc/<pid>/maps` + `/proc/<pid>/mem`:
    1. tenta endereço explícito (validado);
    2. tenta o endereço fixo 15.0.4 (validado);
    3. tenta `base(libUILib) + 0x1d1b1c8` (cobre ASLR/base diferente);
    4. varre mappings `rw` por um `std::vector` cujos `Plugin+0xfc` apontem
       para `PluginAttributes` válidos (árvore de chaves + `_id` em +0x164);
    5. fallback: varre `PluginAttributes` diretamente (para o caso de o layout
       de `Plugin` ter mudado e só os attrs continuarem no formato antigo).
  - Validação de bounds em todas as leituras, limite de regiões/entradas/
    nós da árvore, `alarm(6s)` e saída sem imprimir resultado parcial.
  - Modo diagnóstico `--diag <pid>` (mostra regiões/candidatos/endereço
    escolhido sem dump de valores).
  - Parser de `all.attr` (`--attrs-list/get/field/split/diag`): extrai
    objetos JSON balanceados com `_id` de um stream binário concatenado
    (aceita JSON colado, newline/NUL, length-prefix LE/BE, array, pretty e
    lixo binário entre registros), normaliza para uma linha por plugin e
    grava `outdir/<id>.attr`. `--attrs-diag` mostra só tamanho/offsets/IDs
    (não vaza valores dos atributos).
- **`tools/apps.sh` (e cópia em `apps/miragem-roku/bin/apps.sh`)**
  - `attr_mode`/`attr_sync_all`/`attr_files_list`: em 15.3.4 sincroniza
    `all.attr` para cache de sessão `/tmp/miragem/apps/attrs/<id>.attr` via
    `pluglist --attrs-split` (chaveado por md5 do `all.attr`); em 15.0.4
    continua usando `/tmp/ipc/plugins/*.attr` sem conversão.
  - `attr_file_of`, `plugin_ids_sorted`, `auto_slot`, `cmd_list_slots_fixed`
    passam a usar `attr_files_list`; `write_patched_attr_json`/remove usam o
    mesmo caminho (cache no layout novo), mantendo `original.attr.json` e o
    restore.
  - `copy_tool` agora atualiza `/tmp/<helper>` se a cópia persistente mudou
    (antes um `/tmp/pluglist` antigo ficava para sempre).
  - Watcher NDK sincroniza `all.attr` em cache separado e procura
    `_install_path` nele além dos `*.attr`.
  - Sync PC prefere `tools/pluglist.arm` a `$MIRAGEM_PLUGIN_POC/pluglist`.
- **`tools/zipapp_apply.sh`, `tools/dlna_apply.sh`, `tools/zipapp.sh`,
  `apps/miragem-ndk/apply.sh`, `apps/doom-ndk/apply.sh`**
  - `slot_dir` cai para `pluglist --attrs-field all.attr <id> _install_path`
    quando `repository.data` não existe; loops antigos ignoram `all.attr`.
- **`tools/install_manager.sh`, `tools/miragem_bootstrap.sh`,
  `tools/start_servers.sh`**
  - enviam `tools/pluglist.arm` como `pluglist` (fallback para o externo);
  - cópias duplicadas em `apps/miragem-roku/bin/` sincronizadas.
- **Testes** `tools/test_apps1534.py` (também no workflow `check.yml`):
  parser em 7 enquadramentos, record extraction/diag, fixture de processo
  (vetor válido, attr direto, endereço antigo com lixo = sem loop), integração
  `apps.sh list-slots` antigo vs novo, `write_patched_attr_json` no cache,
  `sh -n`/`bash -n`, cópias sincronizadas e `pluglist.arm` via `qemu-arm`.

## Limitações / evidência que falta

- O layout interno do `PluginAttributes` (`+0x10` raiz da árvore, `+0x164`
  id, `+0xac` pkg path) e do `Plugin` (`+0xfc` attr) ainda é o observado em
  15.0.4; se a 15.3.4 mudou esses offsets, a descoberta dinâmica não acha o
  attr e o `pluglist --diag` reporta isso (não há dados locais de 15.3.4 para
  confirmar). O mesmo vale para `patchtool`/`attrdump` e para os endereços
  fixos de NDK/vtable/GOT no `apps.sh` (fora do escopo deste fix).
- O `all.attr` real da TV não está no repo/artefatos locais; o parser cobre
  os enquadramentos mais prováveis (JSON concatenado com qualquer framing
  binário), mas se o arquivo não contiver JSON texto (ex.: formato binário
  proprietário) `--attrs-split` falha com log claro e `list-slots` fica sem
  slots (sem travar).
- O `write_patched_attr_json` em 15.3.4 atualiza o cache de sessão usado pelo
  `apps.sh`/manager; ele **não** reescreve o `all.attr` original da Roku
  (formato não confirmado). O retag principal continua sendo em memória via
  `patchtool`.
- Validação ao vivo na TV 15.3.4 não foi feita (TV intocada).

## Comandos read-only para coletar a evidência mínima (sem alterar a TV)

Rodar na TV como root (ou via SSH), apenas leitura:

```sh
ls -la /tmp/ipc/plugins
wc -c /tmp/ipc/plugins/all.attr 2>/dev/null
md5sum /tmp/ipc/plugins/all.attr 2>/dev/null
# formato sem despejar valores sensíveis (só offsets/tamanhos/IDs):
/tmp/pluglist --attrs-diag /tmp/ipc/plugins/all.attr
/tmp/pluglist --attrs-list /tmp/ipc/plugins/all.attr
# se o parser não reconhecer nada, guardar só o cabeçalho (sem valores):
head -c 256 /tmp/ipc/plugins/all.attr | od -An -tx1 -v
# descoberta em memória (não escreve no processo):
pid=$(for p in /proc/[0-9]*; do [ "$(cat $p/comm 2>/dev/null)" = Application ] && echo ${p#/proc/}; done | sort -n | tail -1)
/tmp/pluglist --diag "$pid"
```

Se `--diag` não achar candidato, anexar apenas:
- saída de `grep -E 'libUILib|Application' /proc/$pid/maps` (endereços bases);
- saída de `/tmp/pluglist --diag "$pid"`;
- se possível `sha256sum /bin/Application /usr/lib/libUILib.so` (ou caminho real
  do `libUILib` no mapa) e a versão/build exata; não é necessário dump de
  memória nem de credenciais.

Se `--attrs-diag` mostrar `records=0`, anexar `head -c 256 ... | od` acima e
o tamanho total; isso basta para identificar o enquadramento sem enviar o
arquivo inteiro com IDs/hashes de dispositivo.
