#!/bin/sh
# boot.sh - hook de boot da familia AOC 8300X (8308X/8309X) (roda como app/uid501 via
# /etc/init.d/S20nvram_sharedobject -> /nvram/SharedObjectNumPages).
# Valida build/kernel/modelo antes de qualquer acao, preserva backup do hook
# original (/nvram/SharedObjectNumPages) e restaura o backup se o alvo mudar
# (ex.: update de firmware). So depois destaca o worker, copia o bundle e
# executa aocroot.
PATH=/bin:/sbin:/usr/bin:/usr/sbin
BASE=/nvram/miragem/rootpersist
LOG=/tmp/aggpersist-boot.log
HOOK=/nvram/SharedObjectNumPages
BACKUP=$BASE/SharedObjectNumPages.orig
ABSENT=$BASE/SharedObjectNumPages.absent
say() { printf '[%s] %s\n' "$(date '+%H:%M:%S' 2>/dev/null || echo '?')" "$*" >> "$LOG" 2>/dev/null; }

TARGET_ID=""
TARGET_BUILD=""
TARGET_MODEL_NUM=""
TARGET_MODEL_NAME=""
TARGET_KERNEL="3.10.108-grsec-rt122"
TARGET_KERNEL_BUILD=""

target_detect() {
    bi=$(cat /etc/build-info 2>/dev/null | tr -d '\r\n')
    ver=$(cat /proc/version 2>/dev/null | tr -d '\r\n')
    set -- $(pcedit -q rokumodel odmmodel 2>/dev/null | tr -d '\r')
    mn="${1:-}"
    md="${2:-}"
    case "$bi" in
        AGG.34E02402A|AGG.34E02402A_*)
            TARGET_ID="aoc8309x-15.3.4.2402"
            TARGET_BUILD="AGG.34E02402A"
            TARGET_MODEL_NUM="8309X"
            TARGET_MODEL_NAME="43S5195"
            TARGET_KERNEL_BUILD="Thu Jun 25 21:06:41 UTC 2026"
            ;;
        AGH.04E00853A|AGH.04E00853A_*)
            TARGET_ID="aoc8308x-16.0.4.853"
            TARGET_BUILD="AGH.04E00853A"
            TARGET_MODEL_NUM="8308X"
            TARGET_MODEL_NAME="32S5195"
            TARGET_KERNEL_BUILD="Sun Oct 25 05:12:40 UTC 2026"
            ;;
        *)
            say "target fail: build desconhecida '${bi:-ausente}' (modelo=${mn:-?}/${md:-?})"
            return 1
            ;;
    esac
    case "$ver" in
        *"$TARGET_KERNEL"*"$TARGET_KERNEL_BUILD"*) : ;;
        *)
            say "target fail: kernel divergente para $TARGET_BUILD (esperado '$TARGET_KERNEL' + '$TARGET_KERNEL_BUILD')"
            return 1
            ;;
    esac
    if [ "$mn" != "$TARGET_MODEL_NUM" ] || [ "$md" != "$TARGET_MODEL_NAME" ]; then
        say "target fail: modelo divergente para $TARGET_BUILD (esperado $TARGET_MODEL_NUM/$TARGET_MODEL_NAME, lido ${mn:-?}/${md:-?})"
        return 1
    fi
    say "target ok id=$TARGET_ID build=$TARGET_BUILD model=$TARGET_MODEL_NUM/$TARGET_MODEL_NAME kernel=$TARGET_KERNEL"
    return 0
}

backup_hook_once() {
    if [ ! -f "$HOOK" ]; then
        [ -f "$ABSENT" ] || : > "$ABSENT" 2>/dev/null
        [ -f "$BACKUP" ] || say "backup: $HOOK ausente (marcador criado)"
        return 0
    fi
    if [ -f "$BACKUP" ]; then return 0; fi
    if grep -q 'rootpersist/boot.sh' "$HOOK" 2>/dev/null; then
        say "backup: hook atual ja e o nosso; sem backup original conhecido"
        return 0
    fi
    if cp -p "$HOOK" "$BACKUP" 2>/dev/null; then
        chmod 644 "$BACKUP" 2>/dev/null || true
        say "backup: $HOOK -> $BACKUP"
    else
        say "backup: falha ao copiar $HOOK -> $BACKUP"
        return 1
    fi
    return 0
}

restore_hook_backup() {
    if [ -f "$BACKUP" ]; then
        if cat "$BACKUP" > "$HOOK" 2>/dev/null; then
            chmod 644 "$HOOK" 2>/dev/null || true
            sync
            say "rollback: $HOOK restaurado do backup $BACKUP"
            return 0
        fi
        say "rollback: falha restaurando backup $BACKUP"
    elif [ -f "$ABSENT" ]; then
        rm -f "$HOOK" && sync
        say "rollback: $HOOK removido (original ausente)"
        return 0
    fi
    say "rollback: sem backup original; hook nao alterado"
    return 1
}

do_worker() {
    say "worker start uid=$(id -u) pid=$$"
    if ! target_detect; then
        say "worker abortado: alvo invalido/desconhecido; nenhuma escrita no kernel"
        restore_hook_backup
        exit 0
    fi
    sleep 20
    i=0
    while [ ! -c /dev/system ] && [ "$i" -lt 60 ]; do sleep 1; i=$((i+1)); done
    say "dev/system after ${i}s present=$([ -c /dev/system ] && echo yes || echo no)"
    [ -c /dev/system ] || { say "no /dev/system; abort"; exit 1; }
    rm -rf /tmp/appx
    mkdir -p /tmp/appx || { say "mkdir /tmp/appx failed"; exit 1; }
    chmod 755 /tmp/appx
    cp -f "$BASE"/appx/* /tmp/appx/ 2>/dev/null
    chmod 755 /tmp/appx/* 2>/dev/null
    cp -f "$BASE"/x.sh /tmp/x || { say "copy x.sh failed"; exit 1; }
    chmod 755 /tmp/x
    [ -x /tmp/appx/aocroot ] || { say "aocroot missing"; exit 1; }
    say "running aocroot uptime=$(cut -d' ' -f1 /proc/uptime 2>/dev/null)"
    /tmp/appx/aocroot >> "$LOG" 2>&1
    rc=$?
    say "aocroot rc=$rc"
    if [ "$rc" -ne 0 ]; then
        say "aocroot falhou (rc=$rc); hook mantido para diagnostico/rollback manual"
    fi
    i=0
    while [ "$i" -lt 120 ]; do
        [ -f /tmp/appx/install.done ] && break
        sleep 1; i=$((i+1))
    done
    say "wait install.done=${i}s present=$([ -f /tmp/appx/install.done ] && echo yes || echo no)"
    exit 0
}

case "$1" in
    --worker) do_worker ;;
    *)
        umask 022
        : > "$LOG" 2>/dev/null || true
        say "boot hook invoked uid=$(id -u) pid=$$"
        if ! target_detect; then
            say "boot hook abortado antes de executar exploit (alvo invalido/desconhecido)"
            restore_hook_backup
            exit 0
        fi
        backup_hook_once || true
        /bin/busybox setsid /bin/sh "$0" --worker </dev/null >/dev/null 2>&1 &
        say "worker detached"
        exit 0 ;;
esac
