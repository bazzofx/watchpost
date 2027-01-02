#!/usr/bin/env bash
# Watchpost Verbose Agent installer for Debian and Ubuntu: the standard agent plus an eBPF sensor.
#
#   sudo ./install.sh -auth -audit -execve -docker
#
# Takes every option of the standard installer (standard-install.sh). It always loads the auditd rules in
# 99-watchpost.rules, as -audit does (-audit-rules PATH picks another file), and installs the sensor, which records
# what auditd and the Docker collector do not see: proxy and GLIBC_TUNABLES variables of started programs, and inside
# containers program starts, new executables, packet sockets and network connections.
#
#   -k8s-audit PATH  also send the Kubernetes API audit log (the apiserver's --audit-log-path)
#   -rollback        remove the sensor. With standard options it then installs the standard agent:
#                    sudo ./install.sh -rollback -auth -audit
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SENSOR_BIN=/usr/local/sbin/watchpost-sensor
SENSOR_UNIT=/etc/systemd/system/watchpost-sensor.service
SENSOR_LOGS=/var/log/watchpost-sensor
PYTHON=/usr/bin/python3   # the system Python, which is where python3-bpfcc installs BCC

log() { printf '==> %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

ROLLBACK=0 K8S_LOG=""
PASS=()
while [ $# -gt 0 ]; do
    case "$1" in
        -rollback|--rollback) ROLLBACK=1 ;;
        -k8s-audit|--k8s-audit) [ $# -ge 2 ] || die "$1 needs the path of the audit log"; K8S_LOG="$2"; shift ;;
        -h|-help|--help) sed -n '2,14p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
                         echo; exec bash "$SRC/standard-install.sh" --help ;;
        *) PASS+=("$1") ;;
    esac
    shift
done

[ "$(id -u)" -eq 0 ] || die "run it with sudo"
command -v systemctl >/dev/null || die "this installer needs systemd"
[ -f "$SRC/standard-install.sh" ] || die "standard-install.sh is not next to install.sh; extract the whole bundle"

if [ "$ROLLBACK" -eq 1 ]; then
    if [ -e "$SENSOR_UNIT" ]; then
        systemctl disable --now watchpost-sensor || true
        rm -f "$SENSOR_UNIT" "$SENSOR_BIN"
        systemctl daemon-reload
        log "the sensor is removed; its log stays in $SENSOR_LOGS"
    else
        log "the sensor is not installed"
    fi
    if [ ${#PASS[@]} -gt 0 ]; then exec bash "$SRC/standard-install.sh" "${PASS[@]}"; fi
    log "the shipper is unchanged; run this again with your standard options to stop it watching the sensor's log"
    exit 0
fi

[ -f "$SRC/verbose_sensor.py" ] || die "verbose_sensor.py is not next to install.sh; extract the whole bundle"
if [ -n "$K8S_LOG" ]; then
    [[ "$K8S_LOG" =~ ^/[A-Za-z0-9_./-]+$ ]] || die "-k8s-audit needs a full path without spaces"
    [ -f "$K8S_LOG" ] || die "no file at $K8S_LOG; turn on audit logging on the Kubernetes API server first"
fi

# Step 1: the normal installation, with the sensor's log in the list of files to send. The empty log is made first so
# that the shipper can be checked against it.
HOST="$(hostname -s | tr -c 'A-Za-z0-9_\n-' '-' | cut -c1-40)"
PASS+=(-audit -file "$SENSOR_LOGS/sensor.log:docker:$HOST-sensor")
if [ -n "$K8S_LOG" ]; then
    # The shipper is in group adm; the apiserver usually writes its log for root only.
    command -v setfacl >/dev/null && setfacl -m g:adm:r "$K8S_LOG" && setfacl -m g:adm:x "$(dirname "$K8S_LOG")" ||
        printf 'warning: let group adm read %s, also after it rotates\n' "$K8S_LOG" >&2
    PASS+=(-file "$K8S_LOG:kubeaudit:$HOST-k8s")
fi
install -d -m 0750 -g adm "$SENSOR_LOGS"   # the shipper reads it as a member of adm
[ -e "$SENSOR_LOGS/sensor.log" ] || install -m 0640 -g adm /dev/null "$SENSOR_LOGS/sensor.log"
log "step 1 of 2: the normal agent"
bash "$SRC/standard-install.sh" "${PASS[@]}"

# Step 2: the sensor. A failure from here on leaves the agent of step 1 running.
log "step 2 of 2: the eBPF sensor"
KEPT="the normal agent is installed and running; only the sensor is missing"
if ! "$PYTHON" -c 'import bcc' 2>/dev/null; then
    command -v apt-get >/dev/null || die "install BCC for Python first; this system has no apt-get. $KEPT"
    log "installing BCC and the kernel headers"
    apt-get update -q || printf 'warning: apt-get update reported errors; trying to install anyway\n' >&2
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q python3-bpfcc "linux-headers-$(uname -r)" ||
        die "could not install python3-bpfcc and linux-headers-$(uname -r). $KEPT"
fi
# The sensor is not installed unless this kernel accepts the probes.
"$PYTHON" "$SRC/verbose_sensor.py" --check || die "the sensor does not work on this server. $KEPT"

install -m 0755 "$SRC/verbose_sensor.py" "$SENSOR_BIN"
cat > "$SENSOR_UNIT" <<EOF
[Unit]
Description=Watchpost Verbose Agent sensor (eBPF)
After=network.target

[Service]
Group=adm
UMask=0027
ExecStart=$PYTHON $SENSOR_BIN --log $SENSOR_LOGS/sensor.log --host $HOST
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable watchpost-sensor
systemctl restart watchpost-sensor || die "the sensor does not start; see: journalctl -u watchpost-sensor -n 30"
log "the sensor is running"

