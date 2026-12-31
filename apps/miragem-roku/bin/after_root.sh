#!/bin/sh
# after_root.sh - executado como root (uid=0, root real) pelo rootagent_clean
# depois do ParseJSON UAF -> GhostLock, sem depender do PC.
#
# 1. staging do gerenciador/SSH a partir de /tmp/appx (copia do pkg do app);
# 2. superroot: H536X/GhostLock usa srpatch + sroot_tool; AOC 8300X e' detectado
#    por build-info/PLID/kernel/modelo (nunca H536X), usa only sysctl (sem srpatch);
# 3. sobe miragemd (8090) e Dropbear SSH (22); rootagent ja sobe o bindsh 2222;
# 4. grava /tmp/appx/after.log e /tmp/appx/install.done para o app acompanhar
#    somente se o superroot confirmar findtask=0 E grsec_lock=0 (e flags base 0).
APPX=/tmp/appx
LOG=$APPX/after.log
DONE=$APPX/install.done
BIN=/bin/busybox
SR_OK=0
MIRROR=""
for _b in /tmp/plugin/*/tmp:/miragem_bridge.txt /tmp/plugin/*/tmp/miragem_bridge.txt; do
    [ -f "$_b" ] || continue
    MIRROR="${_b%/miragem_bridge.txt}/after.log"
    break
done

: > "$LOG" 2>/dev/null || true
chmod 644 "$LOG" 2>/dev/null || true
rm -f "$DONE" 2>/dev/null || true
if [ -n "$MIRROR" ]; then : > "$MIRROR" 2>/dev/null || true; chmod 644 "$MIRROR" 2>/dev/null || true; fi

mirror_sync() {
    if [ -n "$MIRROR" ] && [ -f "$LOG" ]; then
        cat "$LOG" > "$MIRROR" 2>/dev/null || true
    fi
}

log() {
    _line="[$(date '+%H:%M:%S' 2>/dev/null || echo '?')] $*"
    printf '%s\n' "$_line" >> "$LOG" 2>/dev/null || true
    if [ -n "$MIRROR" ]; then printf '%s\n' "$_line" >> "$MIRROR" 2>/dev/null || true; fi
}

finish() {
    rc=$?
    if [ "$SR_OK" = "1" ] && [ "$rc" = "0" ]; then
        log "END rc=0"
        printf 'DONE\n' >> "$LOG" 2>/dev/null || true
        if [ -n "$MIRROR" ]; then printf 'DONE\n' >> "$MIRROR" 2>/dev/null || true; fi
        chmod 644 "$LOG" 2>/dev/null || true
        : > "$DONE" 2>/dev/null || true
        chmod 644 "$DONE" 2>/dev/null || true
    else
        [ "$rc" = "0" ] && rc=1
        log "END rc=$rc superroot_fail=1"
        printf 'FAIL\n' >> "$LOG" 2>/dev/null || true
        if [ -n "$MIRROR" ]; then printf 'FAIL\n' >> "$MIRROR" 2>/dev/null || true; fi
        chmod 644 "$LOG" 2>/dev/null || true
        rm -f "$DONE" 2>/dev/null || true
    fi
    exit "$rc"
}
trap finish EXIT

# --- alvo AOC 8300X (dev-system-spi, SEM GhostLock) --------------------------
# Detecta pelo build-info/BUILD_PLID/kernel/modelo reais (pcedit), confere
# contra aoc_targets.json quando presente e grava target.env AOC em
# /tmp/appx + /tmp/miragem. Em AOC nunca usa H536X/GhostLock/srpatch.
TARGET_KIND="ghost"
AOC_ID=""; AOC_BUILD=""; AOC_BUILD_SUFFIX=""; AOC_OS=""; AOC_MODEL=""
AOC_MODEL_NUM=""; AOC_MODEL_NAME=""; AOC_KERNEL="3.10.108-grsec-rt122"
AOC_KERNEL_BUILD=""; AOC_MODPROBE="0xc03f7f3c"; AOC_LOCK="0xc043d240"
AOC_WHY=""; AOC_JSON=""
AOC_APPLY_FLAGS="chroot_caps chroot_deny_mount chroot_deny_sysctl chroot_deny_chmod chroot_deny_chroot chroot_deny_mknod chroot_deny_unix chroot_deny_shmat chroot_enforce_chdir chroot_restrict_nice chroot_findtask chroot_deny_bad_rename"

aoc_find_json() {
    AOC_JSON=""
    for _j in ${AOC_TARGETS_JSON:-} /tmp/appx/aoc_targets.json /tmp/miragem/aoc_targets.json /nvram/miragem/aoc_targets.json /nvram/miragem/rootpersist/appx/aoc_targets.json; do
        [ -n "$_j" ] && [ -r "$_j" ] && { AOC_JSON="$_j"; break; }
    done
}

aoc_check_json() {
    _jc="$1"
    [ -n "$_jc" ] && [ -r "$_jc" ] || return 0
    _chunk=$(awk -v id="$AOC_ID" '
        /"id"[[:space:]]*:/ {
            if (index($0, "\"" id "\"")) inb=1; else inb=0
        }
        inb { print }
    ' "$_jc" 2>/dev/null)
    if [ -z "$_chunk" ]; then
        AOC_WHY="${AOC_WHY:+$AOC_WHY; }id $AOC_ID ausente em aoc_targets.json"
        return 0
    fi
    for _v in "$AOC_BUILD" "$AOC_MODEL_NUM" "$AOC_MODEL_NAME" "$AOC_KERNEL" "$AOC_KERNEL_BUILD" "$AOC_MODPROBE" "$AOC_LOCK"; do
        printf '%s' "$_chunk" | grep -Fq "$_v" || AOC_WHY="${AOC_WHY:+$AOC_WHY; }aoc_targets.json nao contem '$_v' para $AOC_ID"
    done
}

aoc_try_detect() {
    _bi=$(cat /etc/build-info 2>/dev/null | tr -d '\r\n')
    _plid=$(cat /etc/BUILD_PLID 2>/dev/null | tr -d '\r\n ')
    _ver=$(cat /proc/version 2>/dev/null | tr -d '\r\n')
    _uname=$(uname -r 2>/dev/null)
    _base=${_bi%%_@*}
    _base=${_base%%_*}
    case "$_base" in
        AGG.34E02402A)
            AOC_ID="aoc8309x-15.3.4.2402"; AOC_BUILD="AGG.34E02402A"; AOC_BUILD_SUFFIX="34E02402A"
            AOC_OS="15.3.4.2402"; AOC_MODEL="AOC 43S5195 / 8309X"; AOC_MODEL_NUM="8309X"; AOC_MODEL_NAME="43S5195"
            AOC_KERNEL_BUILD="Thu Jun 25 21:06:41 UTC 2026" ;;
        AGH.04E00853A)
            AOC_ID="aoc8308x-16.0.4.853"; AOC_BUILD="AGH.04E00853A"; AOC_BUILD_SUFFIX="04E00853A"
            AOC_OS="16.0.4.853"; AOC_MODEL="AOC 32S5195 / 8308X"; AOC_MODEL_NUM="8308X"; AOC_MODEL_NAME="32S5195"
            AOC_KERNEL_BUILD="Sun Oct 25 05:12:40 UTC 2026" ;;
        *)
            _fam=0
            [ "$_plid" = "AG" ] && _fam=1
            case "$_base" in AGG.*|AGH.*) _fam=1 ;; esac
            case "$_ver$_uname" in *3.10.108-grsec-rt122*) _fam=1 ;; esac
            if [ "$_fam" = "1" ]; then
                AOC_KIND="aoc_fail"
                AOC_ID="aoc-unknown"
                AOC_BUILD="${_base:-?}"
                AOC_OS="?"
                AOC_MODEL="AOC desconhecido"
                AOC_MODEL_NUM="?"; AOC_MODEL_NAME="?"
                AOC_WHY="build AOC desconhecida '${_base:-?}' (modelo=${_plid:-?})"
                return 0
            fi
            return 1 ;;
    esac
    AOC_KIND="aoc"
    AOC_WHY=""
    _models=$(pcedit -q rokumodel odmmodel 2>/dev/null)
    set -- $_models
    _mn="${1:-}"; _md="${2:-}"
    if [ "$_plid" != "AG" ]; then
        AOC_WHY="PLID='${_plid:-?}' (esperado AG)"
    fi
    case "$_ver" in
        *"$AOC_KERNEL"*"$AOC_KERNEL_BUILD"*) : ;;
        *) AOC_WHY="${AOC_WHY:+$AOC_WHY; }kernel/data divergente (esperado $AOC_KERNEL + $AOC_KERNEL_BUILD)" ;;
    esac
    if [ "$_mn" != "$AOC_MODEL_NUM" ] || [ "$_md" != "$AOC_MODEL_NAME" ]; then
        AOC_WHY="${AOC_WHY:+$AOC_WHY; }modelo ${_mn:-?}/${_md:-?} != $AOC_MODEL_NUM/$AOC_MODEL_NAME"
    fi
    aoc_find_json
    aoc_check_json "$AOC_JSON"
    if [ -n "$AOC_WHY" ]; then
        AOC_KIND="aoc_fail"
        return 0
    fi
    return 0
}

aoc_write_target_env() {
    mkdir -p "$APPX" /tmp/miragem 2>/dev/null || true
    _sup="0"
    [ "$AOC_KIND" = "aoc" ] && _sup="1"
    _apply=""
    for _f in $AOC_APPLY_FLAGS; do
        _apply="${_apply:+$_apply,}$_f"
    done
    _txt="format=1
id=$AOC_ID
exploit_method=dev-system-spi
exploit=dev-system-spi
experimental=1
hidden=1
unofficial=1
hardware_validated_by_miragem=0
model=$AOC_MODEL
model_ids=$AOC_MODEL_NUM,$AOC_MODEL_NAME
model_numbers=$AOC_MODEL_NUM
model_names=$AOC_MODEL_NAME
os=$AOC_OS
build=$AOC_BUILD
build_suffix=$AOC_BUILD_SUFFIX
plid=AG
kernel=$AOC_KERNEL
kernel_build=$AOC_KERNEL_BUILD
arch=armv7
supported=$_sup
lock_optional=0
superroot=sysctl
lock=$AOC_LOCK
grsec_lock=$AOC_LOCK
modprobe_path=$AOC_MODPROBE
apply=$_apply"
    _tmp="$APPX/.target.env.aoc.$$"
    printf '%s\n' "$_txt" > "$_tmp" 2>/dev/null || { rm -f "$_tmp"; return 1; }
    chmod 644 "$_tmp" 2>/dev/null || true
    mv -f "$_tmp" "$APPX/target.env" 2>/dev/null || { rm -f "$_tmp"; return 1; }
    cp -f "$APPX/target.env" /tmp/miragem/target.env 2>/dev/null || true
    chmod 644 /tmp/miragem/target.env 2>/dev/null || true
    _json="{\"id\":\"$AOC_ID\",\"exploit_method\":\"dev-system-spi\",\"build\":\"$AOC_BUILD\",\"kernel\":\"$AOC_KERNEL\",\"os\":\"$AOC_OS\",\"model\":\"$AOC_MODEL\",\"supported\":$_sup,\"offsets\":{\"modprobe_path\":\"$AOC_MODPROBE\",\"grsec_lock\":\"$AOC_LOCK\"}}"
    printf '%s\n' "$_json" > "$APPX/target.json" 2>/dev/null || true
    chmod 644 "$APPX/target.json" 2>/dev/null || true
    cp -f "$APPX/target.json" /tmp/miragem/target.json 2>/dev/null || true
    chmod 644 /tmp/miragem/target.json 2>/dev/null || true
    return 0
}

log "START uid=$(id -u 2>/dev/null) pid=$$ kernel=$(uname -r 2>/dev/null)"
log "BUILD $(cat /etc/build-info 2>/dev/null | tr -d '\r\n ') PLID=$(cat /etc/BUILD_PLID 2>/dev/null | tr -d '\r\n ')"
if aoc_try_detect; then
    TARGET_KIND="$AOC_KIND"
    if aoc_write_target_env; then
        log "TARGET_ENV AOC id=$AOC_ID build=$AOC_BUILD supported=$([ "$AOC_KIND" = "aoc" ] && echo 1 || echo 0) json=${AOC_JSON:-embedded}"
    else
        log "TARGET_ENV AOC falhou (id=$AOC_ID)"
    fi
    if [ "$AOC_KIND" = "aoc" ]; then
        log "TARGET id=$AOC_ID os=$AOC_OS build=$AOC_BUILD kernel=$AOC_KERNEL exploit_method=dev-system-spi model=$AOC_MODEL_NUM/$AOC_MODEL_NAME modprobe_path=$AOC_MODPROBE grsec_lock=$AOC_LOCK"
    else
        log "TARGET FAIL AOC: ${AOC_WHY:-gate falhou} (GhostLock/srpatch bloqueado)"
    fi
else
    TARGET_KIND="ghost"
    log "TARGET $(grep -E '^(id|build|kernel|os|grsec_block|grsec_lock)=' "$APPX/target.env" 2>/dev/null | tr '\n' ' ')"
fi

# --- diretorios e staging do manager -----------------------------------------
mkdir -p /tmp/miragem/www /tmp/miragem/ssh/bin /tmp/miragem/ssh/home \
         /tmp/miragem/store/packages /tmp/miragem/apps /tmp/miragem/bin \
         /tmp/miragem/zipapp/backup /tmp/miragem/dlna \
         /nvram/miragem /nvram/miragem/ssh /nvram/miragem/store/packages \
         /nvram/miragem/apps/packages /nvram/miragem/apps/backups /nvram/miragem/bin 2>/dev/null

for f in miragemd mqfd ecp fbserve zipapp_apply.sh dlna_apply.sh apps.sh miragem_bootstrap.sh; do
    [ -f "$APPX/$f" ] && cp -f "$APPX/$f" "/tmp/miragem/$f"
done
if [ -f "$APPX/apps.sh" ]; then
    cp -f "$APPX/apps.sh" /nvram/miragem/apps.sh 2>/dev/null || true
    chmod 755 /tmp/miragem/apps.sh /nvram/miragem/apps.sh 2>/dev/null || true
fi
[ -f "$APPX/manager.html" ] && cp -f "$APPX/manager.html" /tmp/miragem/www/index.html
[ -f "$APPX/kernels.json" ] && cp -f "$APPX/kernels.json" /tmp/miragem/kernels.json
[ -f "$APPX/target.env" ] && cp -f "$APPX/target.env" /tmp/miragem/target.env
[ -f "$APPX/store-index.json" ] && { mkdir -p /tmp/miragem/store; cp -f "$APPX/store-index.json" /tmp/miragem/store/index.json; }
if [ -f "$APPX/srpatch" ]; then
    cp -f "$APPX/srpatch" /tmp/srpatch
    cp -f "$APPX/srpatch" /tmp/miragem/srpatch
    mkdir -p /nvram/miragem
    cp -f "$APPX/srpatch" /nvram/miragem/srpatch 2>/dev/null || true
fi
chmod 755 /tmp/miragem/miragemd /tmp/miragem/mqfd /tmp/miragem/ecp \
          /tmp/miragem/fbserve /tmp/miragem/zipapp_apply.sh \
          /tmp/miragem/dlna_apply.sh /tmp/miragem/apps.sh \
          /tmp/miragem/miragem_bootstrap.sh /tmp/srpatch /tmp/miragem/srpatch 2>/dev/null
chmod 644 /tmp/miragem/www/index.html /tmp/miragem/kernels.json \
          /tmp/miragem/target.env /tmp/miragem/store/index.json 2>/dev/null
chmod 755 /nvram/miragem/srpatch 2>/dev/null || true

# SSH: binarios/script em /nvram/miragem/ssh (persistem entre sessoes)
for b in dropbear dropbearkey sftp-server scp cryptpw; do
    if [ -f "$APPX/ssh_$b" ]; then
        cp -f "$APPX/ssh_$b" "/nvram/miragem/ssh/$b" 2>/dev/null || true
        chmod 755 "/nvram/miragem/ssh/$b" 2>/dev/null || true
        chown 0:0 "/nvram/miragem/ssh/$b" 2>/dev/null || true
    fi
done
[ -f "$APPX/ssh_start.sh" ] && {
    cp -f "$APPX/ssh_start.sh" /nvram/miragem/ssh/start.sh 2>/dev/null || true
    chmod 755 /nvram/miragem/ssh/start.sh 2>/dev/null || true
    chown 0:0 /nvram/miragem/ssh/start.sh 2>/dev/null || true
}
[ -f "$APPX/ssh_neofetch.sh" ] && {
    cp -f "$APPX/ssh_neofetch.sh" /nvram/miragem/ssh/neofetch 2>/dev/null || true
    chmod 755 /nvram/miragem/ssh/neofetch 2>/dev/null || true
}
# senha root default 'miragem' somente se ainda nao houver shadow persistido
if [ ! -s /nvram/miragem/ssh/shadow ] && [ -f "$APPX/ssh_shadow" ]; then
    cp -f "$APPX/ssh_shadow" /nvram/miragem/ssh/shadow 2>/dev/null || true
fi
chown 0:0 /nvram/miragem/ssh/shadow 2>/dev/null || true
chmod 600 /nvram/miragem/ssh/shadow 2>/dev/null || true
if [ -f /nvram/miragem/ssh/authorized_keys ]; then
    chown 0:0 /nvram/miragem/ssh/authorized_keys 2>/dev/null || true
    chmod 600 /nvram/miragem/ssh/authorized_keys 2>/dev/null || true
fi
chown 0:0 /nvram/miragem /nvram/miragem/ssh 2>/dev/null || true
chmod 755 /nvram/miragem /nvram/miragem/ssh 2>/dev/null || true
log "STAGE manager=ok ssh=ok"

# --- superroot (root + grsec off por boot) -----------------------------------
# AOC 8300X: root/grsec_lock=0 ja vieram do aocroot (dev-system-spi). NAO rodar
# srpatch/sroot_tool H536X (offsets/tunables de outro kernel): zera apenas as
# tunables existentes em /proc/sys/kernel/grsecurity (tunable ausente, como
# chroot_deny_bad_rename no 3.10, e' ignorada).
SR_METHOD="ghostlock"
lockv=$(cat /proc/sys/kernel/grsecurity/grsec_lock 2>/dev/null)
log "SUPERROOT before lock=${lockv:-?}"
if [ "$TARGET_KIND" = "aoc" ]; then
    SR_METHOD="aoc-sysctl"
    log "SUPERROOT method=aoc-sysctl (AOC dev-system-spi; GhostLock/srpatch NAO aplicavel)"
    if [ "$lockv" != "0" ]; then
        log "SUPERROOT FAIL AOC grsec_lock=${lockv:-?} (esperado 0 via aocroot; srpatch GhostLock proibido)"
    else
        aoc_bad=0
        for _f in $AOC_APPLY_FLAGS; do
            _p="/proc/sys/kernel/grsecurity/$_f"
            if [ ! -e "$_p" ]; then
                log "SROOT_AOC skip $_f (ausente neste kernel)"
                continue
            fi
            _b=$(cat "$_p" 2>/dev/null)
            if [ "$_b" != "0" ]; then
                printf '0\n' > "$_p" 2>/dev/null || true
            fi
            _a=$(cat "$_p" 2>/dev/null)
            log "SROOT_AOC $_f before=${_b:-?} after=${_a:-?}"
            [ "$_a" = "0" ] || aoc_bad=$((aoc_bad + 1))
        done
        log "SROOT_TOOL skip (AOC dev-system-spi; sysctl direto, sem srpatch/sroot_tool H536X)"
        if [ "$aoc_bad" = "0" ]; then
            log "SROOT_TOOL rc=0"
        else
            log "SROOT_TOOL rc=3 (bad=$aoc_bad)"
        fi
    fi
elif [ "$TARGET_KIND" = "aoc_fail" ]; then
    SR_METHOD="aoc-sysctl"
    log "SUPERROOT skip (AOC gate falhou: ${AOC_WHY:-desconhecido}; sem srpatch/GhostLock)"
else
    if [ -x "$APPX/srpatch" ]; then
        i=0
        while [ "$i" -lt 2 ]; do
            lockv=$(cat /proc/sys/kernel/grsecurity/grsec_lock 2>/dev/null)
            [ "$lockv" = "0" ] && break
            log "SRPATCH step grsec_lock try=$((i+1))"
            "$APPX/srpatch" step grsec_lock --no-prim --allow-lock >> "$LOG" 2>&1
            _src=$?
            log "SRPATCH step grsec_lock try=$((i+1)) rc=$_src logtail=$(tail -n 2 "$LOG" 2>/dev/null | tr '\n' ' ')"
            mirror_sync
            i=$((i + 1))
        done
    else
        log "SRPATCH ausente"
    fi
    lockv=$(cat /proc/sys/kernel/grsecurity/grsec_lock 2>/dev/null)
    log "SUPERROOT lock=${lockv:-?}"
    if [ -x "$APPX/sroot_tool" ]; then
        log "SROOT_TOOL start"
        "$APPX/sroot_tool" >> "$LOG" 2>&1
        log "SROOT_TOOL rc=$?"
    else
        log "SROOT_TOOL ausente"
    fi
fi
ft=$(cat /proc/sys/kernel/grsecurity/chroot_findtask 2>/dev/null)
lk=$(cat /proc/sys/kernel/grsecurity/grsec_lock 2>/dev/null)
cm=$(cat /proc/sys/kernel/grsecurity/chroot_deny_mount 2>/dev/null)
cc=$(cat /proc/sys/kernel/grsecurity/chroot_caps 2>/dev/null)
cs=$(cat /proc/sys/kernel/grsecurity/chroot_deny_sysctl 2>/dev/null)
log "SUPERROOT status findtask=${ft:-?} lock=${lk:-?} deny_mount=${cm:-?} caps=${cc:-?} deny_sysctl=${cs:-?} method=$SR_METHOD"
if [ "$ft" = "0" ] && [ "$lk" = "0" ] && [ "$cm" = "0" ] && [ "$cc" = "0" ] && [ "$cs" = "0" ]; then
    SR_OK=1
    log "SUPERROOT ok method=$SR_METHOD"
else
    SR_OK=0
    log "SUPERROOT FAIL findtask=${ft:-?} lock=${lk:-?} deny_mount=${cm:-?} caps=${cc:-?} deny_sysctl=${cs:-?}"
fi

# --- gerenciador 8090 --------------------------------------------------------
if ! $BIN pidof miragemd >/dev/null 2>&1; then
    log "MANAGER start"
    ( cd /tmp/miragem && exec $BIN setsid /tmp/miragem/miragemd -a 0.0.0.0 -p 8090 -d /tmp/miragem/www >>/tmp/miragem/miragemd.log 2>&1 </dev/null ) &
    sleep 1
fi
mpid=$($BIN pidof miragemd 2>/dev/null)
log "MANAGER pid=${mpid:-none}"

# --- SSH 22 ------------------------------------------------------------------
if [ -f /nvram/miragem/ssh/start.sh ]; then
    sh /nvram/miragem/ssh/start.sh >> "$LOG" 2>&1
    log "SSH start rc=$?"
else
    log "SSH start.sh ausente"
fi
spid=$($BIN pidof dropbear 2>/dev/null)
log "SSH pid=${spid:-none}"

# --- reaplica apps do registro (retag/overlay em sessao) ----------------------
if [ -x /tmp/miragem/apps.sh ]; then
    # patchtool/pluglist sao helpers privados da Loja: nao vao no ZIP publico
    # nem sao instalados pelo app; install_manager.sh so' os envia se existirem
    # no diretorio local privado. Sem eles o apps.sh reapply retorna rc=1
    # ("helpers ausentes") mesmo em AOC. Preflight evita falha/ruido enganosos.
    _miss=""
    for _n in patchtool pluglist; do
        if [ -x "/tmp/$_n" ] || [ -f "/nvram/miragem/bin/$_n" ] || [ -f "/tmp/miragem/bin/$_n" ]; then
            :
        else
            _miss="$_miss $_n"
        fi
    done
    if [ -n "$_miss" ]; then
        log "APPS reapply skip helpers ausentes:$_miss (helpers privados da Loja fora do ZIP; instale via tools/install_manager.sh se necessario)"
    else
        log "APPS reapply start"
        # Em builds/OS novos o helper pluglist pode nao casar com o Application e
        # entrar em varredura longa; limita a janela para nao atrasar o DONE/hook.
        ( cd /tmp/miragem && exec /bin/busybox setsid sh /tmp/miragem/apps.sh reapply ) > /tmp/miragem/apps-reapply.out 2>&1 &
        _rp=$!
        ( sleep 20; kill -9 -$_rp 2>/dev/null || true ) >/dev/null 2>&1 &
        _rwd=$!
        wait $_rp
        arc=$?
        kill $_rwd 2>/dev/null || true
        [ "$arc" = "0" ] || /bin/busybox killall -9 pluglist 2>/dev/null || true
        log "APPS reapply rc=$arc $(tail -c 220 /tmp/miragem/apps-reapply.out 2>/dev/null | tr '\n' ' ')"
    fi
fi

# --- Miragem Privacy ELF (autostart allowlist + migracao legado) -----------
# Executa o ELF como root
# depois de root+superroot confirmados; falha do Privacy nunca derruba o DONE.
privacy_log() { log "PRIVACY $*"; }

privacy_elf_magic_ok() { # $1=arquivo: ELF32 little-endian ARM ET_EXEC
    [ -f "$1" ] || return 1
    [ ! -L "$1" ] || return 1
    _m=$(dd if="$1" bs=1 count=5 2>/dev/null | od -An -tx1 2>/dev/null | tr -d ' \n')
    case "$_m" in 7f454c4601) ;; *) return 1 ;; esac
    _t=$(dd if="$1" bs=1 skip=16 count=4 2>/dev/null | od -An -tx1 2>/dev/null | tr -d ' \n')
    [ "$_t" = "02002800" ] || return 1
    return 0
}

privacy_bin_valid() { # $1=path root:root 0755 ELF ARM + md5 sidecar (se existir)
    _f="$1"
    [ -f "$_f" ] && [ ! -L "$_f" ] || return 1
    [ "$(stat -c '%u:%g:%a' "$_f" 2>/dev/null)" = "0:0:755" ] || return 1
    privacy_elf_magic_ok "$_f" || return 1
    _sz=$(wc -c < "$_f" 2>/dev/null | tr -d ' ')
    [ -n "$_sz" ] && [ "$_sz" -ge 52 ] && [ "$_sz" -le 16777216 ] || return 1
    _md5f="$_f.md5"
    if [ -f "$_md5f" ] && [ ! -L "$_md5f" ]; then
        _exp=$(tr -d ' \r\n' < "$_md5f" 2>/dev/null)
        _got=$(md5sum "$_f" 2>/dev/null | awk '{print $1}')
        if [ -n "$_exp" ] && [ "$_exp" != "$_got" ]; then return 1; fi
    fi
    return 0
}

privacy_write_md5_sidecar() { # $1=bin
    _m=$(md5sum "$1" 2>/dev/null | awk '{print $1}')
    [ -n "$_m" ] || return 0
    _sf="$1.md5"
    _cur=$(tr -d ' \r\n' < "$_sf" 2>/dev/null || true)
    if [ "$_cur" != "$_m" ]; then
        printf '%s\n' "$_m" > "$_sf.tmp.$$" 2>/dev/null || { rm -f "$_sf.tmp.$$"; return 0; }
        chown 0:0 "$_sf.tmp.$$" 2>/dev/null || true
        chmod 644 "$_sf.tmp.$$" 2>/dev/null || true
        mv -f "$_sf.tmp.$$" "$_sf" 2>/dev/null || rm -f "$_sf.tmp.$$"
    fi
}

privacy_prepare_exec_copy() {
    # /nvram e' montado noexec na TV: o binario confiavel (root:root 755 em
    # /nvram/miragem/bin) e copiado atomicamente para /tmp/miragem e executado
    # de la. Valida origem, copia e destino (dono/modo/ELF/limites).
    _src=/nvram/miragem/bin/miragem-privacy
    _dir=/tmp/miragem
    _dst=/tmp/miragem/miragem-privacy
    privacy_bin_valid "$_src" || return 1
    mkdir -p "$_dir" 2>/dev/null || return 1
    chown 0:0 "$_dir" 2>/dev/null || true
    chmod 755 "$_dir" 2>/dev/null || true
    if [ -f "$_dst" ] && [ ! -L "$_dst" ] && \
       [ "$(stat -c '%u:%g:%a' "$_dst" 2>/dev/null)" = "0:0:755" ] && \
       [ "$(md5sum "$_src" 2>/dev/null | awk '{print $1}')" = "$(md5sum "$_dst" 2>/dev/null | awk '{print $1}')" ] && \
       privacy_elf_magic_ok "$_dst"; then
        return 0
    fi
    _tmp="$_dst.tmp.$$"
    rm -f "$_tmp" 2>/dev/null || true
    cp -f "$_src" "$_tmp" 2>/dev/null || { rm -f "$_tmp"; return 1; }
    chown 0:0 "$_tmp" 2>/dev/null || { rm -f "$_tmp"; return 1; }
    chmod 755 "$_tmp" 2>/dev/null || { rm -f "$_tmp"; return 1; }
    privacy_elf_magic_ok "$_tmp" || { rm -f "$_tmp"; return 1; }
    [ "$(stat -c '%u:%g:%a' "$_tmp" 2>/dev/null)" = "0:0:755" ] || { rm -f "$_tmp"; return 1; }
    mv -f "$_tmp" "$_dst" 2>/dev/null || { rm -f "$_tmp"; return 1; }
    return 0
}

privacy_stage_bin() {
    _src="$APPX/miragem-privacy"
    _dst=/nvram/miragem/bin/miragem-privacy
    [ -f "$_src" ] || return 0
    if [ -L "$_src" ] || ! privacy_elf_magic_ok "$_src"; then
        privacy_log "stage skip: $_src nao e ELF ARM valido"
        return 1
    fi
    mkdir -p /nvram/miragem/bin 2>/dev/null || return 1
    chown 0:0 /nvram/miragem /nvram/miragem/bin 2>/dev/null || true
    chmod 755 /nvram/miragem /nvram/miragem/bin 2>/dev/null || true
    if [ -f "$_dst" ] && [ ! -L "$_dst" ] && \
       [ "$(md5sum "$_src" 2>/dev/null | awk '{print $1}')" = "$(md5sum "$_dst" 2>/dev/null | awk '{print $1}')" ]; then
        chown 0:0 "$_dst" 2>/dev/null || true
        chmod 755 "$_dst" 2>/dev/null || true
        privacy_write_md5_sidecar "$_dst"
        privacy_prepare_exec_copy || true
        return 0
    fi
    _tmp="$_dst.tmp.$$"
    rm -f "$_tmp" 2>/dev/null || true
    cp -f "$_src" "$_tmp" 2>/dev/null || { rm -f "$_tmp"; return 1; }
    chown 0:0 "$_tmp" 2>/dev/null || { rm -f "$_tmp"; return 1; }
    chmod 755 "$_tmp" 2>/dev/null || { rm -f "$_tmp"; return 1; }
    if ! privacy_elf_magic_ok "$_tmp"; then rm -f "$_tmp"; return 1; fi
    mv -f "$_tmp" "$_dst" 2>/dev/null || { rm -f "$_tmp"; return 1; }
    privacy_write_md5_sidecar "$_dst"
    privacy_prepare_exec_copy || true
    sync 2>/dev/null || true
    privacy_log "staged bin md5=$(md5sum "$_dst" 2>/dev/null | awk '{print $1}')"
    return 0
}

privacy_normalize_config_owner() {
    # Nesta TV (yaffs /nvram) o owner de arquivos volta para app:app apos o
    # reboot; como ja somos root+superroot, normalizamos apenas owner/gid para
    # root:root ANTES da validacao estrita. Nao altera conteudo nem modo: modo
    # errado, symlink ou linha invalida continuam fail-closed.
    _f=/nvram/miragem/autostart.conf
    [ -e "$_f" ] || [ -L "$_f" ] || return 0
    [ -f "$_f" ] && [ ! -L "$_f" ] || return 0
    _cur=$(stat -c '%u:%g' "$_f" 2>/dev/null || true)
    if [ "$_cur" != "0:0" ]; then
        chown 0:0 "$_f" 2>/dev/null || true
        sync 2>/dev/null || true
    fi
    return 0
}

privacy_config_state() { # absent|enabled|disabled|invalid
    _f=/nvram/miragem/autostart.conf
    if [ ! -e "$_f" ] && [ ! -L "$_f" ]; then printf 'absent'; return 0; fi
    if [ ! -f "$_f" ] || [ -L "$_f" ]; then printf 'invalid'; return 0; fi
    [ "$(stat -c '%u:%g:%a' "$_f" 2>/dev/null)" = "0:0:644" ] || { printf 'invalid'; return 0; }
    _sz=$(wc -c < "$_f" 2>/dev/null | tr -d ' ')
    [ -n "$_sz" ] && [ "$_sz" -le 512 ] || { printf 'invalid'; return 0; }
    _act=0; _bad=0
    while IFS= read -r _line || [ -n "$_line" ]; do
        _line=$(printf '%s' "$_line" | tr -d '\r' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
        [ -z "$_line" ] && continue
        case "$_line" in \#*) continue ;; esac
        if [ "$_line" = "miragemprivacy:/nvram/miragem/bin/miragem-privacy" ]; then
            _act=$((_act + 1))
        else
            _bad=1; break
        fi
    done < "$_f"
    [ "$_act" -gt 1 ] && _bad=1
    if [ "$_bad" = 1 ]; then printf 'invalid'
    elif [ "$_act" = 1 ]; then printf 'enabled'
    else printf 'disabled'; fi
}

privacy_legacy_state() {
    _meta=/nvram/miragem/apps/privacy.meta
    [ -f "$_meta" ] || return 1
    _men=$(sed -n 's/^enabled=//p' "$_meta" 2>/dev/null | tr -d ' \r\n' | head -n 1)
    [ "$_men" = "0" ] && return 1
    _pref=/nvram/miragem/privacy/enabled
    if [ -f "$_pref" ]; then
        _pv=$(tr -d ' \r\n' < "$_pref" 2>/dev/null || true)
        [ "$_pv" = "0" ] && return 1
    fi
    return 0
}

privacy_run_elf() { # $1=mode (config|legacy)
    _bin=/tmp/miragem/miragem-privacy
    [ "$(id -u 2>/dev/null)" = "0" ] || { privacy_log "sem root; apply nao executado"; return 1; }
    if ! privacy_prepare_exec_copy; then
        privacy_log "falha ao preparar copia exec em /tmp/miragem/miragem-privacy"
        return 1
    fi
    mkdir -p /tmp/miragem/privacy 2>/dev/null || true
    _outf="/tmp/miragem/privacy-boot-$$.out"
    ( cd / && env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin "$_bin" apply ) > "$_outf" 2>&1 &
    _p=$!
    _i=0
    while [ "$_i" -lt 20 ] && kill -0 "$_p" 2>/dev/null; do sleep 1; _i=$((_i + 1)); done
    if kill -0 "$_p" 2>/dev/null; then
        kill -9 "$_p" 2>/dev/null || true
        wait "$_p" 2>/dev/null || true
        _rc=124
        privacy_log "timeout 20s no apply (modo $1)"
    else
        wait "$_p"; _rc=$?
    fi
    _out=$(cat "$_outf" 2>/dev/null || true)
    rm -f "$_outf" 2>/dev/null || true
    {
        printf '[%s] privacy-boot apply mode=%s rc=%s\n' "$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo '?')" "$1" "$_rc"
        printf '%s\n' "$_out"
    } >> /tmp/miragem/privacy-boot.log 2>/dev/null || true
    privacy_log "elf rc=$_rc mode=$1 $(printf '%s' "$_out" | tail -c 220 | tr '\n' ' ')"
    return 0
}

privacy_boot_autostart() {
    if [ "${SR_OK:-0}" != "1" ]; then
        privacy_log "skip (root/superroot nao confirmados)"
        return 0
    fi
    privacy_stage_bin || privacy_log "aviso: stage bin falhou"
    privacy_normalize_config_owner
    _bin=/nvram/miragem/bin/miragem-privacy
    if ! privacy_bin_valid "$_bin"; then
        privacy_log "skip (binario invalido/ausente em $_bin)"
        return 0
    fi
    _st=$(privacy_config_state)
    _mode=""
    case "$_st" in
        enabled) _mode=config ;;
        invalid) privacy_log "skip (autostart.conf invalido; fail-closed)"; return 0 ;;
        disabled) privacy_log "skip (desabilitado em autostart.conf)"; return 0 ;;
        absent)
            if privacy_legacy_state; then _mode=legacy
            else privacy_log "skip (config ausente e legado nao habilitado)"; return 0
            fi ;;
        *) privacy_log "skip (estado config inesperado: $_st)"; return 0 ;;
    esac
    privacy_run_elf "$_mode" || true
    return 0
}
privacy_boot_autostart || true


# move tambem eventuais helpers srpatch para memory:/ (herdaram memory:/ do rootagent,
# mas garante caso o binario tenha mudado de cgroup)
for p in /proc/[0-9]*; do
    pid=${p#/proc/}
    comm=$($BIN cat "$p/comm" 2>/dev/null)
    case "$comm" in
        gx_bind_soft|srpatch|ra6)
            printf '%s\n' "$pid" > /dev/cgroup/memory/tasks 2>/dev/null || true
            ;;
    esac
done
if [ "$SR_OK" = "1" ]; then srword=ok; else srword=FAIL; fi
log "STATUS uid=$(id -u 2>/dev/null) findtask=${ft:-?} lock=${lk:-?} superroot=$srword manager=${mpid:-none} ssh=${spid:-none} method=$SR_METHOD target_kind=$TARGET_KIND"
exit 0
