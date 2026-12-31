#!/bin/sh
# handoff.sh - best-effort root-side staging for the Roku 16.1 dev-portal flow.
# Runs as root from the root_orch3 shell (port 23230, host rootfs after
# task->fs=init_fs). The uploaded manager bundle is extracted by uid 33 into
# the dev-portal jail (/incoming/m); from the host rootfs its jail root is
# reachable through /proc/<pid>/root. Nothing here flashes/writes MTD/NVRAM
# root hooks or reboots the TV. Logs: /tmp/miragem/roku161-handoff.log
set -u
BB=/bin/busybox
[ -x "$BB" ] || BB=""

rm_bb() { if [ -n "$BB" ]; then "$BB" "$@"; else "$@"; fi; }

LOG=/tmp/miragem/roku161-handoff.log
rm_bb mkdir -p /tmp/miragem /tmp/miragem/www /tmp/miragem/ssh/bin /tmp/miragem/ssh/home 2>/dev/null || true
rm_bb mkdir -p /nvram/miragem /nvram/miragem/ssh /nvram/miragem/store/packages \
    /nvram/miragem/apps/packages /nvram/miragem/apps/backups /nvram/miragem/bin 2>/dev/null || true
: > "$LOG" 2>/dev/null || true
log() { printf '[%s] %s\n' "$(date '+%H:%M:%S' 2>/dev/null || echo '?')" "$*" >> "$LOG" 2>/dev/null || true; }

SRC="${1:-}"
if [ -z "$SRC" ] || [ ! -f "$SRC/handoff.marker" ] || [ ! -f "$SRC/miragemd" ]; then
    SRC=""
    for p in /proc/[0-9]*/root/incoming/m; do
        if [ -f "$p/handoff.marker" ] && [ -f "$p/miragemd" ]; then
            SRC="$p"
            break
        fi
    done
fi
if [ -z "$SRC" ]; then
    log "FAIL source bundle not found (jail /incoming/m via /proc/*/root)"
    echo "FAIL"
    exit 2
fi
log "SRC $SRC"

copy_opt() { # $1=name $2=dst
    [ -f "$SRC/$1" ] || return 0
    rm_bb cp -f "$SRC/$1" "$2" 2>/dev/null || return 1
    return 0
}

for f in miragemd miragem-privacy mqfd ecp fbserve zipapp_apply.sh dlna_apply.sh \
         apps.sh miragem_bootstrap.sh manager.html kernels.json store-index.json \
         target.env target.json; do
    copy_opt "$f" "/tmp/miragem/$f" || log "WARN copy $f failed"
done
rm_bb chmod 755 /tmp/miragem/miragemd /tmp/miragem/miragem-privacy /tmp/miragem/mqfd \
    /tmp/miragem/ecp /tmp/miragem/fbserve /tmp/miragem/zipapp_apply.sh \
    /tmp/miragem/dlna_apply.sh /tmp/miragem/apps.sh /tmp/miragem/miragem_bootstrap.sh 2>/dev/null || true
rm_bb chmod 644 /tmp/miragem/manager.html /tmp/miragem/kernels.json \
    /tmp/miragem/store-index.json /tmp/miragem/target.env /tmp/miragem/target.json 2>/dev/null || true
if [ -f /tmp/miragem/manager.html ]; then
    rm_bb mkdir -p /tmp/miragem/www 2>/dev/null || true
    rm_bb cp -f /tmp/miragem/manager.html /tmp/miragem/www/index.html 2>/dev/null || true
    rm_bb chmod 644 /tmp/miragem/www/index.html 2>/dev/null || true
fi
if [ -f /tmp/miragem/target.env ]; then
    rm_bb mkdir -p /tmp/appx 2>/dev/null || true
    rm_bb cp -f /tmp/miragem/target.env /tmp/appx/target.env 2>/dev/null || true
    [ -f /tmp/miragem/target.json ] && rm_bb cp -f /tmp/miragem/target.json /tmp/appx/target.json 2>/dev/null || true
    rm_bb chmod 644 /tmp/appx/target.env /tmp/appx/target.json 2>/dev/null || true
fi
log "manager staged"

# SSH binaries/scripts (RAM only; /nvram staging mirrors install_manager.sh)
copy_opt ssh_dropbear /nvram/miragem/ssh/dropbear || true
copy_opt ssh_dropbearkey /nvram/miragem/ssh/dropbearkey || true
copy_opt ssh_sftp-server /nvram/miragem/ssh/sftp-server || true
copy_opt ssh_scp /nvram/miragem/ssh/scp || true
copy_opt ssh_cryptpw /nvram/miragem/ssh/cryptpw || true
copy_opt ssh_start.sh /nvram/miragem/ssh/start.sh || true
copy_opt ssh_neofetch.sh /nvram/miragem/ssh/neofetch || true
copy_opt ssh_shadow /nvram/miragem/ssh/shadow || true
if [ -f "$SRC/ssh_shadow" ] && [ ! -s /nvram/miragem/ssh/shadow ]; then
    rm_bb cp -f "$SRC/ssh_shadow" /nvram/miragem/ssh/shadow 2>/dev/null || true
fi
rm_bb chmod 755 /nvram/miragem/ssh/dropbear /nvram/miragem/ssh/dropbearkey \
    /nvram/miragem/ssh/sftp-server /nvram/miragem/ssh/scp /nvram/miragem/ssh/cryptpw \
    /nvram/miragem/ssh/start.sh /nvram/miragem/ssh/neofetch 2>/dev/null || true
rm_bb chmod 600 /nvram/miragem/ssh/shadow 2>/dev/null || true
rm_bb chown 0:0 /nvram/miragem/ssh/* /nvram/miragem 2>/dev/null || true

# Manager (8090)
if [ -x /tmp/miragem/miragemd ] && [ -f /tmp/miragem/www/index.html ]; then
    if ! (rm_bb pidof miragemd >/dev/null 2>&1); then
        ( cd /tmp/miragem && $BB setsid /tmp/miragem/miragemd -a 0.0.0.0 -p 8090 -d /tmp/miragem/www >>/tmp/miragem/miragemd.log 2>&1 </dev/null ) &
        rm_bb sleep 1 2>/dev/null || sleep 1
    fi
    log "manager pid=$(rm_bb pidof miragemd 2>/dev/null || echo none)"
else
    log "FAIL manager binary/www missing"
fi

# SSH (22)
if [ -f /nvram/miragem/ssh/start.sh ]; then
    sh /nvram/miragem/ssh/start.sh >> "$LOG" 2>&1
    log "ssh rc=$?"
else
    log "SSH start.sh ausente"
fi

log "DONE"
echo "DONE"
exit 0
