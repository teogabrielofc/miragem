#!/bin/sh
# root_persist_after_portal.sh - executado como root pelo root_orch3 (target
# child, creds/fs de root) no boot persistente 16.1. Aplica superroot via
# srpatch step <flag> --no-prim (sem pre-primitiva/--dry/sroot_tool), verifica
# probes reais, restaura flags em falha e sobe manager/SSH via handoff.sh.
# Uso: root_persist_after_portal.sh [appx_dir]
APPX="${1:-/tmp/appx}"
BASE="${MIRAGEM_RP_BASE:-/nvram/miragem/rootpersist}"
LOG="$APPX/rootpersist-after.log"
DONE="$APPX/rootpersist.done"
: > "$LOG" 2>/dev/null || true
chmod 644 "$LOG" 2>/dev/null || true
rm -f "$DONE" 2>/dev/null || true

log() { printf '[%s] %s\n' "$(date '+%H:%M:%S' 2>/dev/null || echo '?')" "$*" >> "$LOG" 2>/dev/null; }
hexadd() {
    awk -v a="$1" -v b="$2" 'function hv(s, i,c,n,t){t=tolower(s);sub(/^0x/,"",t);n=0;for(i=1;i<=length(t);i++){c=index("0123456789abcdef",substr(t,i,1))-1;if(c<0)return -1;n=n*16+c}return n} BEGIN{printf "0x%x", hv(a)+hv(b)}'
}
finish_fail() {
    msg="$1"
    log "FAIL $msg"
    printf 'STATUS uid=%s superroot=fail handoff=fail msg=%s\n' "$(id -u 2>/dev/null)" "$msg" > "$DONE" 2>/dev/null || true
    chmod 644 "$DONE" 2>/dev/null || true
    exit 1
}
rollback() {
    log "ROLLBACK seguro via srpatch restore/sysctl (sem srpatch w 1: side-effect GhostLock)"
    "$APPX/srpatch" restore >> "$LOG" 2>&1 || true
    ffailed=""
    for f in $APPLIED; do
        v=$(cat "/proc/sys/kernel/grsecurity/$f" 2>/dev/null)
        if [ "$v" = "1" ]; then log "ROLLBACK $f ok"; else ffailed="$ffailed $f"; fi
    done
    if [ -n "$ffailed" ]; then log "ROLLBACK incompleto (reboot limpa):$ffailed"; fi
}

log "START uid=$(id -u 2>/dev/null) euid=$(id -euid 2>/dev/null || echo '?') kernel=$(uname -r 2>/dev/null) appx=$APPX"
TENV="$APPX/target.env"
[ -f "$TENV" ] || finish_fail "target.env ausente"
grep -q '^root_method=dev-portal-dcl-ghostlock' "$TENV" || finish_fail "target.env nao e portal/16.1"
APPLY_RAW=$(sed -n 's/^apply=//p' "$TENV" 2>/dev/null | head -n 1 | tr ',' ' ')
[ -n "$APPLY_RAW" ] || finish_fail "apply vazio"
APPLY=""
APPLY_TAIL=""
for f in $APPLY_RAW; do
    case "$f" in
        chroot_caps|chroot_deny_sysctl) APPLY_TAIL="$APPLY_TAIL $f" ;;
        *) APPLY="$APPLY $f" ;;
    esac
done
APPLY="$APPLY$APPLY_TAIL"
BLOCK=$(sed -n 's/^grsec_block=//p' "$TENV" 2>/dev/null | head -n 1)
LOCK=$(sed -n 's/^grsec_lock=//p' "$TENV" 2>/dev/null | head -n 1)
[ -x "$APPX/srpatch" ] || finish_fail "srpatch ausente/nao exec"
[ -f "$TENV" ] && cp -f "$TENV" /tmp/miragem/target.env 2>/dev/null || true
mkdir -p /tmp/miragem 2>/dev/null || true
[ -f "$TENV" ] && cp -f "$TENV" /tmp/miragem/target.env 2>/dev/null || true

APPLIED=""
log "SUPERROOT apply=$(echo $APPLY | wc -w | tr -d ' ') flags lock=$LOCK"
for f in $APPLY; do
    rc=9; ok=0; n=0
    while [ "$n" -lt 3 ] && [ "$ok" != "1" ]; do
        n=$((n + 1))
        if [ -x "$APPX/srpatch" ]; then
            "$APPX/srpatch" step "$f" --no-prim >> "$LOG" 2>&1
            rc=$?
        else
            rc=9
        fi
        v=$(cat "/proc/sys/kernel/grsecurity/$f" 2>/dev/null)
        if [ "$rc" = "0" ] && [ "$v" = "0" ]; then ok=1; fi
    done
    if [ "$ok" != "1" ]; then
        rollback
        finish_fail "superroot flag $f rc=$rc val=$v"
    fi
    APPLIED="$f $APPLIED"
    log "FLAG $f OK (tentativa $n)"
done

# probes finais (srpatch probe + shell probes)
"$APPX/srpatch" probe >> "$LOG" 2>&1
P=$(mktemp /tmp/rp-probe.XXXXXX 2>/dev/null || echo /tmp/rp-probe.txt)
{
    touch /tmp/probe_chmod; chmod 600 /tmp/probe_chmod; chmod 777 /tmp/probe_chmod; echo PROBE_CHMOD_RC=$?; rm -f /tmp/probe_chmod
    rm -f /tmp/probe_node; mknod /tmp/probe_node c 1 3; echo PROBE_MKNOD_RC=$?; rm -f /tmp/probe_node
    v=$(cat /proc/sys/kernel/printk 2>/dev/null); echo "$v" > /proc/sys/kernel/printk; echo PROBE_SYSCTL_RC=$?
    dmesg >/dev/null 2>&1; echo PROBE_DMESG_RC=$?
    mkdir -p /tmp/probe_mnt; mount -t tmpfs -o size=1m tmpfs /tmp/probe_mnt; a=$?; [ $a -eq 0 ] && umount /tmp/probe_mnt; echo PROBE_MOUNT_RC=$a
    mkdir -p /tmp/probe_proc; mount -t proc proc /tmp/probe_proc; a=$?; [ $a -eq 0 ] && umount /tmp/probe_proc; echo PROBE_PROC_RC=$a
} >> "$LOG" 2>&1
# valida probes no log desta execucao
POK=1
for pat in 'mount\(tmpfs\).*= 0 \(ok\)' 'mount\(proc\).*= 0 \(ok\)' 'klogctl\(READ_ALL\).*\(ok\)' 'PROBE_CHMOD_RC=0' 'PROBE_MKNOD_RC=0' 'PROBE_SYSCTL_RC=0' 'PROBE_MOUNT_RC=0' 'PROBE_PROC_RC=0' 'unix bind.*= 0 \(ok\)' 'unix connect.*= 0 \(ok\)' 'shmget.*\(ok\)' 'shmat.*= ok'; do
    if ! grep -Eq "$pat" "$LOG"; then log "PROBE FAIL pattern=$pat"; POK=0; fi
done
for f in $APPLY; do
    v=$(cat "/proc/sys/kernel/grsecurity/$f" 2>/dev/null)
    [ "$v" = "0" ] || { log "SYSCTL FAIL $f=$v"; POK=0; }
done
lv=$(cat /proc/sys/kernel/grsecurity/grsec_lock 2>/dev/null)
[ "$lv" = "1" ] || { log "LOCK FAIL grsec_lock=$lv"; POK=0; }
if [ "$POK" != "1" ]; then
    rollback
    finish_fail "probes/sysctl falharam"
fi
log "SUPERROOT OK flags=$(echo $APPLY | wc -w | tr -d ' ') lock=$lv probes=ok"

# manager + SSH automatico (handoff.sh usa os arquivos em $APPX)
if [ -f "$APPX/handoff.sh" ] && [ -f "$APPX/handoff.marker" ] && [ -f "$APPX/miragemd" ]; then
    /bin/sh "$APPX/handoff.sh" "$APPX" >> "$LOG" 2>&1
    hrc=$?
else
    hrc=127; log "handoff.sh/marker/miragemd ausente"
fi
sleep 1
MOK=no; SOK=no
if grep -q 'manager pid=' "$LOG" 2>/dev/null && ! grep -q 'manager pid=none' "$LOG" 2>/dev/null; then MOK=yes; fi
if grep -q 'ssh ativo' "$LOG" 2>/dev/null || grep -q 'ssh rc=0' "$LOG" 2>/dev/null; then SOK=yes; fi
# fallback: portas em LISTEN no /proc/net/tcp (8090=1F9A, 22=0016)
grep -Eq ':[0-9A-Fa-f]*1F9A[[:space:]]+[0-9A-Fa-f]+:0000[[:space:]]+0A' /proc/net/tcp 2>/dev/null && MOK=yes
grep -Eq ':[0-9A-Fa-f]*0016[[:space:]]+[0-9A-Fa-f]+:0000[[:space:]]+0A' /proc/net/tcp 2>/dev/null && SOK=yes
if [ "$MOK" = "yes" ] && [ "$SOK" = "yes" ]; then
    log "HANDOFF OK manager=ok ssh=ok rc=$hrc"
    printf 'STATUS uid=%s superroot=ok handoff=ok manager=ok ssh=ok lock=%s probes=ok\n' "$(id -u 2>/dev/null)" "$lv" > "$DONE" 2>/dev/null || true
    chmod 644 "$DONE" 2>/dev/null || true
    log "DONE"
    exit 0
fi
finish_fail "handoff manager=$MOK ssh=$SOK rc=$hrc"
