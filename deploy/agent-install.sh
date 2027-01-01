#!/usr/bin/env bash
# Watchpost agent installer for Debian and Ubuntu. Safe to run again, for example to change the logs.
#
#   sudo ./install.sh -auth -web -firewall -kernel -egress -audit
#
#   -auth        logins, SSH, sudo (/var/log/auth.log)
#   -web         access logs of nginx, Apache, Traefik and lighttpd
#   -firewall    UFW and iptables
#   -kernel      kernel messages; includes the firewall lines, which are then sent only once
#   -egress      log new outbound connections to public IPv4 addresses, and send them
#   -audit       load the auditd rules in 99-watchpost.rules (edit it first), and send audit.log
#   -audit-rules PATH  like -audit, with another rules file
#   -execve      like -audit, also recording every command that is run (very noisy)
#   -extended    like -audit, also watching program folders, start-up files, links and setuid bits
#   -reads       like -audit, also recording reads of password and key files
#   -network     like -audit, also recording which program connects where (very noisy)
#   -docker      record what Docker containers do, and send it
#   -file SPEC   any other log, as PATH:FORMAT[:SOURCE]; can be repeated
#   -from-start  also send what is already in the logs (default: only new lines)
#
# Installs and starts rsyslog when it is needed: it writes auth.log and kern.log.
# Asks for the API key (Admin > API tokens). It installs shipper.py as the service watchpost-shipper,
# which sends to the server below over TLS and trusts only the CA in ca.pem.
# deploy/agent-install.sh is the template; the Admin page fills in the three values.
set -euo pipefail

SERVER_NAME="@@SERVER_NAME@@"
SERVER_PORT="@@SERVER_PORT@@"
SERVER_IP="@@SERVER_IP@@"

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVICE_USER=watchpost-shipper
BIN=/usr/local/bin/watchpost-shipper
CONF=/etc/watchpost-shipper
STATE=/var/lib/watchpost-shipper
UNIT=/etc/systemd/system/watchpost-shipper.service
EGRESS_BIN=/usr/local/sbin/watchpost-egress
EGRESS_UNIT=/etc/systemd/system/watchpost-egress.service
JOURNALD=/etc/systemd/journald.conf.d
LOGS=/var/log
AUDIT_DIR=/etc/audit/rules.d
HOMES=/home
FSROOT=""   # put before watched paths when checking that they exist (tests)
NGINX=/etc/nginx
APACHE=/etc/apache2

AUTH=0 WEB=0 FIREWALL=0 KERNEL=0 EGRESS=0 AUDIT=0 EXECVE=0 DOCKER=0 FROM_START=""
SETS=" "   # optional audit rule sets that were asked for
AUDIT_RULES=""
EXTRA=()
FILES=()

log() { printf '==> %s\n' "$*"; }
warn() { printf 'warning: %s\n' "$*" >&2; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }
usage() { sed -n '2,19p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

while [ $# -gt 0 ]; do
    case "$1" in
        -auth|--auth) AUTH=1 ;;
        -web|--web) WEB=1 ;;
        -firewall|--firewall) FIREWALL=1 ;;
        -kernel|--kernel) KERNEL=1 ;;
        -egress|--egress) EGRESS=1 ;;
        -audit|--audit) AUDIT=1 ;;
        -audit-rules|--audit-rules) [ $# -ge 2 ] || die "$1 needs a file"; AUDIT=1; AUDIT_RULES="$2"; shift ;;
        -execve|--execve) AUDIT=1 EXECVE=1 ;;
        -extended|--extended) AUDIT=1; SETS+="wp_extended wp_syscall " ;;
        -reads|--reads) AUDIT=1; SETS+="wp_reads " ;;
        -network|--network) AUDIT=1; SETS+="wp_network " ;;
        -docker|--docker) DOCKER=1 ;;
        -from-start|--from-start) FROM_START=" --from-start" ;;
        -file|--file) [ $# -ge 2 ] || die "$1 needs PATH:FORMAT[:SOURCE]"; EXTRA+=("$2"); shift ;;
        -h|-help|--help) usage; exit 0 ;;
        *) usage >&2; die "unknown option: $1" ;;
    esac
    shift
done
if [ $((AUTH + WEB + FIREWALL + KERNEL + EGRESS + AUDIT + DOCKER + ${#EXTRA[@]})) -eq 0 ]; then
    usage >&2
    die "choose at least one log type"
fi

[ "$(id -u)" -eq 0 ] || die "run it with sudo"
command -v systemctl >/dev/null || die "this installer needs systemd"
command -v python3 >/dev/null || die "python3 is missing: apt-get install -y python3"
python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' || die "Python 3.10 or newer is required"

# --- The certificate authority -----------------------------------------------------------
[ -f "$SRC/shipper.py" ] || die "shipper.py is not next to install.sh; extract the whole bundle"
[ -f "$SRC/ca.pem" ] || die "ca.pem is not next to install.sh; extract the whole bundle"
python3 -c 'import ssl, sys; ssl.create_default_context(cafile=sys.argv[1])' "$SRC/ca.pem" 2>/dev/null ||
    die "ca.pem is not a valid certificate; download the bundle again"
log "certificate authority found"
if [ "$AUDIT" -eq 1 ]; then
    AUDIT_RULES="${AUDIT_RULES:-$SRC/99-watchpost.rules}"
    [ -f "$AUDIT_RULES" ] || die "no rules file at $AUDIT_RULES; extract the whole bundle"
    [ ! -e "$AUDIT_DIR/99-watchpost-test.rules" ] ||
        die "$AUDIT_DIR/99-watchpost-test.rules has the same rules, which cannot be loaded twice; remove it and run this again"
fi

# --- Which logs --------------------------------------------------------------------------
HOST="$(hostname -s | tr -c 'A-Za-z0-9_\n-' '-' | cut -c1-40)"

add() {  # PATH FORMAT SOURCE
    [[ "$1" =~ ^/[A-Za-z0-9_./-]+$ ]] || { warn "skipping $1: unsupported characters in its name"; return; }
    FILES+=("$1:$2:$3")
}

[ "$AUTH" -eq 0 ] || add "$LOGS/auth.log" authlog "$HOST-auth"
# Egress lines are kernel messages, so -egress sends kern.log too.
KERN=""
if [ "$KERNEL" -eq 1 ]; then KERN="$HOST-kernel"; elif [ "$EGRESS" -eq 1 ]; then KERN="$HOST-egress"; fi
[ -z "$KERN" ] || add "$LOGS/kern.log" authlog "$KERN"
if [ "$FIREWALL" -eq 1 ]; then
    # rsyslog writes firewall lines to kern.log, and UFW's also to ufw.log unless "& stop" is turned on.
    ufw_only=0
    if grep -qsE '^[[:space:]]*&[[:space:]]*(stop|~)' /etc/rsyslog.d/20-ufw.conf; then ufw_only=1; fi
    if [ -f "$LOGS/ufw.log" ] && { [ -z "$KERN" ] || [ "$ufw_only" -eq 1 ]; }; then
        add "$LOGS/ufw.log" authlog "$HOST-firewall"
    elif [ -n "$KERN" ]; then
        log "firewall lines are already in kern.log; sending them once, as $KERN"
    else
        log "no ufw.log; reading firewall lines from kern.log (kernel messages come along)"
        add "$LOGS/kern.log" authlog "$HOST-firewall"
    fi
fi
web_logs() {  # Prints NAME PATH: usual file names, plus the logs named in the nginx and Apache configuration.
    local entry path
    shopt -s nullglob
    for entry in nginx apache2:apache httpd:apache traefik lighttpd; do
        for path in "$LOGS/${entry%%:*}/"*access*.log "$LOGS/${entry%%:*}/"*access_log; do
            printf '%s %s\n' "${entry##*:}" "$path"
        done
    done
    shopt -u nullglob
    { grep -RhsE '^[[:space:]]*access_log[[:space:]]+/' "$NGINX/nginx.conf" "$NGINX/conf.d" "$NGINX/sites-enabled" || true; } |
        awk '{ sub(/;.*/, "", $2); print "nginx", $2 }'
    { grep -RhsE '^[[:space:]]*CustomLog[[:space:]]' "$APACHE/apache2.conf" "$APACHE/conf-enabled" "$APACHE/sites-enabled" || true; } |
        awk -v dir="$LOGS/apache2" '{ gsub(/"/, "", $2); sub(/^\$[{]APACHE_LOG_DIR[}]/, dir, $2); if ($2 ~ /^\//) print "apache", $2 }'
}
if [ "$WEB" -eq 1 ]; then
    before=${#FILES[@]}
    while read -r name path; do
        [[ "$path" != /dev/* ]] || continue
        last="$(tail -n 1 "$path" 2>/dev/null || true)"
        # What the server's parser needs: [time] "request" status
        if [ -n "$last" ] && ! [[ "$last" =~ \[[^]]+\]\ \"[^\"]*\"\ [0-9]{3}\  ]]; then
            warn "skipping $path: not in the common/combined access log format that Watchpost reads"
            continue
        fi
        stem="$(basename "$path" .log | tr -c 'A-Za-z0-9_\n-' '-')"
        if [[ "$stem" == access || "$stem" == access_log ]]; then source="$HOST-$name"; else source="$HOST-$name-$stem"; fi
        add "$path" weblog "${source:0:64}"
    done < <(web_logs | awk '!seen[$2]++')
    [ "${#FILES[@]}" -gt "$before" ] ||
        warn "no web access logs found in $LOGS or in the nginx and Apache configuration; use -file PATH:weblog"
fi
for spec in ${EXTRA[@]+"${EXTRA[@]}"}; do
    [[ "$spec" =~ ^/[A-Za-z0-9_./-]+:[a-z]+(:[A-Za-z0-9_.-]+)?$ ]] || die "-file must look like /path/to.log:FORMAT or /path/to.log:FORMAT:SOURCE"
    FILES+=("$spec")
done
[ "$AUDIT" -eq 0 ] || add "$LOGS/audit/audit.log" auditd "$HOST-audit"
if [ "$DOCKER" -eq 1 ]; then
    command -v docker >/dev/null || die "-docker needs Docker on this server"
    [ -f "$SRC/docker_collector.py" ] || die "docker_collector.py is not next to install.sh; extract the whole bundle"
    add "$LOGS/watchpost-docker/docker.log" docker "$HOST-docker"
fi
[ ${#FILES[@]} -gt 0 ] || die "nothing to send"

# --- The server --------------------------------------------------------------------------
if ! getent hosts "$SERVER_NAME" >/dev/null; then
    [ -n "$SERVER_IP" ] ||
        die "$SERVER_NAME does not resolve. Add it to your DNS, or set the server IP on the Admin page and download again"
    log "adding $SERVER_NAME to /etc/hosts"
    printf '%s %s\n' "$SERVER_IP" "$SERVER_NAME" >> /etc/hosts
elif [ -n "$SERVER_IP" ] && ! getent ahosts "$SERVER_NAME" | grep -qF "$SERVER_IP "; then
    warn "$SERVER_NAME resolves to $(getent hosts "$SERVER_NAME" | awk '{print $1; exit}'), not to $SERVER_IP; check /etc/hosts"
fi

ask_server() {  # Empty upload. With no key: proves TLS works. With a key on stdin: 401/403 means it is not accepted.
    python3 -c '
import http.client, ssl, sys
name, port, cafile = sys.argv[1:]
key = sys.stdin.readline().strip()
connection = http.client.HTTPSConnection(name, int(port), timeout=10, context=ssl.create_default_context(cafile=cafile))
try:
    connection.request("POST", "/api/ingest/upload", b"", {"Authorization": "Bearer " + key, "Content-Type": "text/plain"})
    status = connection.getresponse().status
except (OSError, http.client.HTTPException) as exc:
    sys.exit(f"cannot reach {name}:{port} over TLS: {exc}")
if status >= 500:
    sys.exit(f"the server answered HTTP {status}: is Watchpost running?")
sys.exit(3 if key and status in (401, 403) else 0)
' "$SERVER_NAME" "$SERVER_PORT" "$SRC/ca.pem"
}

ask_server </dev/null || die "the agent was not installed; fix the connection and run this again"
log "TLS connection to $SERVER_NAME:$SERVER_PORT works, and the server's certificate is from our CA"

# --- The API key -------------------------------------------------------------------------
KEY=""
for attempt in 1 2 3; do
    if [ -t 0 ]; then
        hint=""
        [ ! -s "$CONF/token" ] || hint=", or Enter to keep the saved one"
        read -rsp "API key (not shown$hint): " KEY; echo
    else
        read -r KEY || true   # sudo ./install.sh -auth < keyfile
    fi
    KEY="${KEY//[[:space:]]/}"
    if [ -z "$KEY" ] && [ -s "$CONF/token" ]; then KEY="$(cat "$CONF/token")"; fi
    if [[ "$KEY" == wp_* ]]; then
        rc=0; ask_server <<<"$KEY" || rc=$?
        [ "$rc" -ne 0 ] || break
        [ "$rc" -eq 3 ] || die "could not check the API key"
        warn "the server does not accept this API key"
    else
        warn "an API key starts with wp_"
    fi
    KEY=""
    [ -t 0 ] || break
done
[ -n "$KEY" ] || die "no valid API key; create one with the ingest capability under Admin > API tokens"
log "API key accepted"

# --- Install -----------------------------------------------------------------------------
id -u "$SERVICE_USER" >/dev/null 2>&1 ||
    useradd --system --no-create-home --shell /usr/sbin/nologin --groups adm "$SERVICE_USER"   # adm can read /var/log
put() {  # put MODE PATH [OWNER]: stdin to PATH. `install ... /dev/stdin PATH` fails over an existing PATH on Ubuntu 26.04.
    local tmp
    tmp="$(mktemp)"
    cat >"$tmp"
    install -m "$1" ${3:+-o "$3"} "$tmp" "$2" || { rm -f "$tmp"; die "could not write $2"; }
    rm -f "$tmp"
}

install -m 0755 "$SRC/shipper.py" "$BIN"
install -d -m 0750 -o "$SERVICE_USER" "$CONF" "$STATE"
install -m 0644 "$SRC/ca.pem" "$CONF/ca.pem"
printf '%s\n' "$KEY" | put 0600 "$CONF/token" "$SERVICE_USER"
unset KEY

install_packages() {  # Installs the Debian packages given. Never asks, so it also works in scripts.
    command -v apt-get >/dev/null || die "install $* first; this system has no apt-get"
    log "installing $*"
    # One dead third-party repository fails the whole update; the lists that did load are usually enough.
    apt-get update -q || warn "apt-get update reported errors (see above); trying to install anyway"
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q "$@" ||
        die "could not install $*; fix apt (sudo apt-get update), then run this again"
}

# --- rsyslog: writes auth.log and kern.log ----------------------------------------------
auth_log_written() {  # Writes a test line and waits until it is in auth.log.
    local marker="watchpost-agent log check $$-$RANDOM" i
    logger -p auth.notice "$marker"
    for i in 1 2 3 4 5 6 7 8; do
        if tail -n 200 "$LOGS/auth.log" 2>/dev/null | grep -F "$marker" >/dev/null; then return 0; fi
        sleep 1
    done
    return 1
}

if [ $((AUTH + FIREWALL + KERNEL + EGRESS)) -gt 0 ]; then
    # Kali, Debian 12 and minimal images log to the journal only. Being installed is not enough: it must run.
    command -v rsyslogd >/dev/null || install_packages rsyslog
    systemctl enable --now rsyslog || true
    systemctl is-active --quiet rsyslog ||
        die "rsyslog does not start, so auth.log and kern.log are not written; see: journalctl -u rsyslog -n 30"
    log "rsyslog is running"
    if [ "$AUTH" -eq 1 ] && ! auth_log_written; then
        log "telling the journal to pass messages on to rsyslog"
        install -d -m 0755 "$JOURNALD"
        printf '[Journal]\nForwardToSyslog=yes\n' > "$JOURNALD/watchpost.conf"
        systemctl restart systemd-journald rsyslog
        auth_log_written ||
            die "rsyslog runs but does not write $LOGS/auth.log; check /etc/rsyslog.conf, or leave out -auth"
    fi
fi

# --- Outbound connections ----------------------------------------------------------------
if [ "$EGRESS" -eq 1 ]; then
    missing=()
    command -v iptables >/dev/null || missing+=(iptables)
    command -v ipset >/dev/null || missing+=(ipset)
    command -v auditctl >/dev/null || missing+=(auditd)
    [ ${#missing[@]} -eq 0 ] || install_packages "${missing[@]}"
    systemctl enable --now auditd || true
    systemctl is-active --quiet auditd || warn "auditd is not running; outbound connections are logged without it"
    put 0755 "$EGRESS_BIN" <<'EOF'
#!/usr/bin/env bash
# Logs new outbound connections to public IPv4 addresses in the kernel log. It blocks nothing.
# Written by the Watchpost agent installer and run by watchpost-egress.service, because iptables and
# ipset rules are lost at a restart.
set -euo pipefail

SET=watchpost_internal
PREFIX="ALLOW WATCHPOST_EGRESS: "
# Not logged: the agent's own uploads. Each would be a new line to upload, without end.
AGENT=watchpost-shipper

TARGET=(-m conntrack --ctstate NEW -m addrtype --dst-type UNICAST -m set ! --match-set "$SET" dst)
LOG=(-j LOG --log-prefix "$PREFIX" --log-level 6)
RULE=("${TARGET[@]}" -m owner ! --uid-owner "$AGENT" "${LOG[@]}")
BY_HAND=("${TARGET[@]}" "${LOG[@]}")   # the same rule as set up by hand before; it would log everything twice

remove() { while iptables -w -D OUTPUT "$@" 2>/dev/null; do :; done; }

case "${1:-}" in
    start)
        ipset create "$SET" hash:net -exist
        # Private, carrier-grade NAT, loopback, link-local and multicast networks
        for net in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 224.0.0.0/4; do
            ipset add "$SET" "$net" -exist
        done
        remove "${BY_HAND[@]}"
        remove "${RULE[@]}"
        iptables -w -I OUTPUT 1 "${RULE[@]}"
        ;;
    stop) remove "${RULE[@]}" ;;
    *) echo "usage: $0 start|stop" >&2; exit 2 ;;
esac
EOF
    cat > "$EGRESS_UNIT" <<EOF
[Unit]
Description=Log new outbound connections for Watchpost
After=network-pre.target ufw.service firewalld.service netfilter-persistent.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$EGRESS_BIN start
ExecStop=$EGRESS_BIN stop

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable watchpost-egress
    systemctl restart watchpost-egress ||
        die "cannot log outbound connections; see: journalctl -u watchpost-egress -n 30, or leave out -egress"
    log "logging new outbound connections, also after a restart"
elif [ -e "$EGRESS_UNIT" ]; then
    log "-egress was not chosen; no longer logging outbound connections"
    systemctl disable --now watchpost-egress || true
    rm -f "$EGRESS_UNIT" "$EGRESS_BIN"
fi

# --- Docker collector -------------------------------------------------------------------
DOCKER_BIN=/usr/local/sbin/watchpost-docker
DOCKER_UNIT=/etc/systemd/system/watchpost-docker.service
if [ "$DOCKER" -eq 1 ]; then
    install -m 0755 "$SRC/docker_collector.py" "$DOCKER_BIN"
    install -d -m 0750 -g adm "$LOGS/watchpost-docker"   # the shipper reads it as a member of adm
    cat > "$DOCKER_UNIT" <<EOF
[Unit]
Description=Record Docker activity for Watchpost
After=docker.service
Requires=docker.service

[Service]
Group=adm
UMask=0027
ExecStart=/usr/bin/python3 $DOCKER_BIN --log $LOGS/watchpost-docker/docker.log --host $HOST
Restart=always
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=$LOGS/watchpost-docker
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable watchpost-docker
    systemctl restart watchpost-docker ||
        die "the Docker collector does not start; see: journalctl -u watchpost-docker -n 30"
    log "recording Docker activity"
elif [ -e "$DOCKER_UNIT" ]; then
    log "-docker was not chosen; no longer recording Docker activity"
    systemctl disable --now watchpost-docker || true
    rm -f "$DOCKER_UNIT" "$DOCKER_BIN"
fi

# --- Auditd rules ------------------------------------------------------------------------
audit_rules() {  # Prints the rules file for this server; what it leaves out goes to stderr.
    local line path user dir found
    while IFS= read -r line || [ -n "$line" ]; do
        line="${line%$'\r'}"
        if [ "$EXECVE" -eq 1 ] && [[ "$line" =~ ^#[[:space:]]*(-a[[:space:]].*-k[[:space:]]+wp_exec)[[:space:]]*$ ]]; then
            line="${BASH_REMATCH[1]}"
        elif [[ "$line" =~ ^#[[:space:]]*(-a[[:space:]].*[[:space:]](-k[[:space:]]+|-F[[:space:]]+key=)(wp_[a-z]+))[[:space:]]*$ ]] &&
             [[ "$SETS" == *" ${BASH_REMATCH[3]} "* ]]; then
            line="${BASH_REMATCH[1]}"
        fi
        if [[ "$line" =~ ^-a[[:space:]].*[[:space:]]-F[[:space:]]+(path|dir)=([^[:space:]]+) ]]; then
            path="${BASH_REMATCH[2]}"
            [ "${BASH_REMATCH[1]}" = path ] || path="${path%/}/"   # the trailing / marks a folder below
        elif [[ "$line" =~ ^-w[[:space:]]+([^[:space:]]+) ]]; then   # the old form, in a rules file of your own
            path="${BASH_REMATCH[1]}"
        else
            printf '%s\n' "$line"
            continue
        fi
        if [[ "$path" == *'<user>'* ]]; then
            found=0
            for dir in "$HOMES"/*/; do
                [ -d "$dir" ] || continue
                user="$(basename "$dir")"
                [[ "$user" =~ ^[A-Za-z0-9._-]+$ ]] || { warn "not watching the home of $user: unsupported name"; continue; }
                [ -e "$FSROOT${path//'<user>'/$user}" ] || continue
                printf '%s\n' "${line//'<user>'/$user}"
                found=1
            done
            [ "$found" -eq 1 ] || warn "not watching $path: no user has it yet"
        # A folder must exist; a file may be missing, to see it being created, but its folder must exist.
        elif { [[ "$path" == */ ]] && [ -d "$FSROOT$path" ]; } ||
             { [[ "$path" != */ ]] && [ -d "$FSROOT$(dirname "$path")" ]; }; then
            printf '%s\n' "$line"
        else
            warn "not watching $path: it does not exist on this server"
        fi
    done < "$AUDIT_RULES"
}
AUDIT_FILE="$AUDIT_DIR/99-watchpost.rules"
if [ "$AUDIT" -eq 1 ]; then
    command -v auditctl >/dev/null || install_packages auditd
    systemctl enable --now auditd || true
    systemctl is-active --quiet auditd || die "auditd does not run; see: journalctl -u auditd -n 30"
    rules="$(audit_rules)"
    install -d -m 0750 "$AUDIT_DIR"
    printf '%s\n' "$rules" | put 0640 "$AUDIT_FILE"
    if auditctl -s 2>/dev/null | grep -qE '^enabled 2'; then
        warn "the audit rules are locked (-e 2): the new rules are used after a restart of the server"
    else
        augenrules --load >/dev/null || warn "augenrules reported a problem; see: sudo augenrules --load"
        # augenrules stops at the first rule the kernel refuses, so some can be loaded and others not.
        wanted="$(grep -cE '^-.*wp_' <<<"$rules" || true)"
        loaded="$(auditctl -l | grep -cF "wp_" || true)"
        [ "$loaded" -gt 0 ] && [ "$loaded" -ge "$wanted" ] ||
            die "the audit rules did not load; see: sudo augenrules --load"
        log "audit rules are loaded"
    fi
    log "a .ssh folder created later is watched after running this installer again"
elif [ -e "$AUDIT_FILE" ]; then
    log "-audit was not chosen; removing the WatchPost audit rules"
    rm -f "$AUDIT_FILE"
    augenrules --load >/dev/null || warn "could not reload the audit rules; they are gone after a restart"
fi

args=""
for spec in "${FILES[@]}"; do
    path="${spec%%:*}"
    if [ ! -e "$path" ]; then
        warn "$path does not exist yet; it is sent as soon as it appears"
    elif ! runuser -u "$SERVICE_USER" -- test -r "$path"; then
        warn "skipping $path: the user $SERVICE_USER cannot read it"
        continue
    fi
    args+=" --file $spec"
    log "sending $path"
done
[ -n "$args" ] || die "none of the logs can be read"

cat > "$UNIT" <<EOF
[Unit]
Description=Watchpost log shipper
After=network-online.target
Wants=network-online.target

[Service]
User=$SERVICE_USER
ExecStart=/usr/bin/python3 $BIN --url https://$SERVER_NAME:$SERVER_PORT --cafile $CONF/ca.pem --token-file $CONF/token --state $STATE/positions.json$FROM_START$args
Restart=always
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=$STATE
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable watchpost-shipper
started="$(date +%s)"
systemctl restart watchpost-shipper
sleep 3
systemctl is-active --quiet watchpost-shipper || die "the service stopped; see: journalctl -u watchpost-shipper -n 30"

if [ -e /etc/rsyslog.d/60-watchpost.conf ]; then
    warn "rsyslog still forwards to Watchpost as well. To avoid sending logs twice:"
    warn "  sudo rm /etc/rsyslog.d/60-watchpost.conf && sudo systemctl restart rsyslog"
fi
if [ "$AUTH" -eq 1 ]; then   # Prove the whole way with a real line. It also makes the endpoint appear at once.
    logger -p auth.notice "watchpost-agent installed"
    sent=0
    for i in 1 2 3 4 5 6 7 8 9 10; do
        if journalctl -u watchpost-shipper --since "@$started" --no-pager 2>/dev/null | grep -F "auth.log: sent" >/dev/null; then
            sent=1
            break
        fi
        sleep 1
    done
    if [ "$sent" -eq 1 ]; then
        log "Watchpost received a test line; $HOST is now on the Endpoints page"
    else
        warn "no log line was sent yet; see: journalctl -u watchpost-shipper -n 30"
    fi
fi
log "done: the agent is running and starts at boot"
log "watch it with: sudo journalctl -u watchpost-shipper -f"
