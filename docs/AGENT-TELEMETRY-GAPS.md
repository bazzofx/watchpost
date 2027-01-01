# Agent telemetry gaps (Linux)

What the Watchpost agent would have to collect, that it does not today, to support more of the
[Falco rules](https://github.com/falcosecurity/rules). Linux only.

Checked on 2027-01-01 against `deploy/agent-install.sh`, `deploy/99-watchpost.rules`, `watchpost/auditd.py` and
`watchpost/runtime_rules.py`. The audit rules and paths below are proposals: none has been loaded or measured on a
server. Rule counts come from reading the Falco rule conditions, not from running them.

> **Update 2027-01-01:** most of this is now built: the watches in section 2 are in `99-watchpost.rules`, sections 3.1
> to 3.4 are the agent options `-extended`, `-reads` and `-network`, and containers are covered by `-docker`. Open at that point:
> environment variables, Kubernetes, and system calls inside containers. **Added 2027-01-01** in the Verbose Agent
> ([how to install](user-guide/operations/linux-agent.md)); its eBPF sensor is not yet tried on a
> real server. The rest of this page describes the state
> before that change. Current limits: [Runtime detection](RUNTIME-DETECTION.md).

## 1. What the agent collects today

| Option | Log on the server | Sent as | Holds |
| --- | --- | --- | --- |
| `-auth` | `/var/log/auth.log` | `authlog` | Logins, SSH, sudo |
| `-web` | nginx, Apache, Traefik, lighttpd access logs under `/var/log/` | `weblog` | Web requests |
| `-firewall` | `/var/log/ufw.log` or `/var/log/kern.log` | `authlog` | UFW and iptables lines |
| `-kernel` | `/var/log/kern.log` | `authlog` | Kernel messages |
| `-egress` | `/var/log/kern.log` | `authlog` | New outbound connections to public IPv4 addresses. No program or process |
| `-audit` | `/var/log/audit/audit.log` | `auditd` | Writes to the watched files, kernel module loads |
| `-execve` | `/var/log/audit/audit.log` | `auditd` | Every command run |

Each auditd event already carries the user, login user, program, command line, PID, parent PID, terminal, session,
working directory and file path.

## 2. Fix first: paths our own rules expect but the agent does not watch

These 15 runtime rules are already built, but cannot see changes to these paths.

| Path | Rule | Audit key |
| --- | --- | --- |
| `/etc/pam.d/`, `/etc/pam.conf` | Authentication configuration change | `wp_security_config` |
| `/usr/lib/systemd/system/`, `/etc/init.d/`, `/etc/rc.local` | systemd persistence | `wp_systemd` |
| `/etc/cron.weekly/`, `/etc/cron.monthly/` | Cron change | `wp_cron` |
| `/var/log/auth.log`, `/var/log/wtmp`, `/var/log/btmp`, `/var/log/lastlog` | Log tampering (file deleted; emptying is seen from commands) | `wp_security_config` |

Add to `99-watchpost.rules` (x86, both architectures):

```text
-a always,exit -F arch=b64 -F dir=/etc/pam.d/ -F perm=wa -F key=wp_security_config
-a always,exit -F arch=b64 -F path=/etc/pam.conf -F perm=wa -F key=wp_security_config
-a always,exit -F arch=b64 -F dir=/usr/lib/systemd/system/ -F perm=wa -F key=wp_systemd
-a always,exit -F arch=b64 -F dir=/etc/init.d/ -F perm=wa -F key=wp_systemd
-a always,exit -F arch=b64 -F path=/etc/rc.local -F perm=wa -F key=wp_systemd
-a always,exit -F arch=b64 -F dir=/etc/cron.weekly/ -F perm=wa -F key=wp_cron
-a always,exit -F arch=b64 -F dir=/etc/cron.monthly/ -F perm=wa -F key=wp_cron
-a always,exit -F arch=b64 -F path=/var/log/auth.log -F perm=wa -F key=wp_security_config
-a always,exit -F arch=b64 -F path=/var/log/wtmp -F perm=wa -F key=wp_security_config
-a always,exit -F arch=b64 -F path=/var/log/btmp -F perm=wa -F key=wp_security_config
-a always,exit -F arch=b64 -F path=/var/log/lastlog -F perm=wa -F key=wp_security_config
# repeat each line with -F arch=b32
```

Package upgrades write to several of these, so expect some noise during updates. Log rotation will touch
`auth.log`.

## 3. Gaps for the Falco rules we do not cover

All audit events below arrive through `/var/log/audit/audit.log`, so the agent needs new audit rules, not a new log
file.

### 3.1 More watched paths (10 rules)

| What to watch | Path | Notes |
| --- | --- | --- |
| Program folders | `/bin/`, `/sbin/`, `/usr/bin/`, `/usr/sbin/`, `/usr/local/bin/` | Noisy during package upgrades |
| Device folder | `/dev/` | Measure before keeping: many normal writes |
| Root of the disk and `/root/` | `/root/` | |
| Shell start-up files | `/etc/profile`, `/etc/profile.d/`, `/etc/bash.bashrc`, `/root/.bashrc`, `/home/<user>/.bashrc`, `/home/<user>/.profile` | |
| Python start-up files | `/usr/lib/python3/dist-packages/*.pth`, `/usr/local/lib/python3.*/` (watch the folder) | |
| Package sources | `/etc/apt/`, `/etc/yum.repos.d/` | |
| Package database | `/var/lib/dpkg/`, `/var/lib/rpm/` | Very noisy during upgrades |
| Shell history (removal) | `/root/.bash_history`, `/home/<user>/.bash_history` | |

### 3.2 File reads (6 rules)

Today every watch is `perm=wa`, so reading a file is never recorded.

| Path | Audit rule |
| --- | --- |
| `/etc/shadow` | `-F path=/etc/shadow -F perm=r` |
| `/root/.ssh/`, `/home/<user>/.ssh/` | `-F dir=... -F perm=r` |
| `/root/.aws/credentials`, `/home/<user>/.aws/credentials` | `-F path=... -F perm=r` |

Noisy: `sshd` and `unix_chkpwd` read these normally, so each rule needs a list of expected programs.

### 3.3 More system calls (10 rules)

| Activity | System calls | Notes |
| --- | --- | --- |
| Process tracing | `ptrace` | |
| Namespace change | `setns`, `unshare` | Containers use these constantly |
| Links over sensitive files | `symlink`, `symlinkat`, `link`, `linkat` | |
| Setuid or setgid bit | `chmod`, `fchmodat` | Check the mode bits on the server side |
| User change | `setuid` | Noisy |
| Kernel programs and memory | `bpf`, `userfaultfd`, `memfd_create` | |

```text
-a always,exit -F arch=b64 -S ptrace,setns,unshare,bpf,userfaultfd,memfd_create -k wp_syscall
```

The server also needs work: `watchpost/auditd.py` does not name most of these calls.

### 3.4 Network connections per process (8 rules)

We have no record of which program opened or received a connection.

```text
-a always,exit -F arch=b64 -S connect,accept,accept4 -F auid!=unset -k wp_connect
```

- `auid!=unset` limits it to logged-in users. That misses services; add `-F uid=33` (web server) and the accounts of
  your database and application services.
- The address is in the `SOCKADDR` record. The server keeps the record but does not read the address from it yet.
- This can be very noisy. Try it on one server first.

### 3.5 Process context (6 rules)

| Missing | Where to get it | New collection? |
| --- | --- | --- |
| Parent program name | Match the parent PID to its earlier `execve` event | No, server work only. Needs `-execve` |
| Terminal | Already in every auditd event (`tty`) | No |
| Environment variables | `/proc/<pid>/environ` | Yes. auditd does not record them, and a short-lived process is gone before it can be read. Needs an eBPF sensor |
| Program run from memory | The program path of the `execve` event may start with `/memfd:` | Probably not; check on a server |

### 3.6 Containers and Kubernetes (35 rules)

The largest gap, and a new data source rather than an audit rule. Only worth it on servers that run containers.

| Data | Location | Gives |
| --- | --- | --- |
| Which container a process is in | `/proc/<pid>/cgroup` | Links auditd events to a container |
| Container settings | `/var/lib/docker/containers/<id>/config.v2.json`, `hostconfig.json` | Image, privileged, mounted folders, capabilities |
| Container start and stop | `docker events` (a command, not a file) | Lifecycle |
| Container output | `/var/lib/docker/containers/<id>/<id>-json.log` | Application logs only, not process activity |
| Docker service log | `journalctl -u docker` (journal in `/var/log/journal/`) | Daemon errors and actions |
| Kubernetes API audit | Set by `--audit-log-path`, often `/var/log/kubernetes/audit/audit.log` | API actions |

The agent runs as `watchpost-shipper` in group `adm`, so it **cannot** read the Docker files or socket. Giving it
`/var/run/docker.sock` is the same as giving it root. A small root service that writes a log file the agent can read is
safer. The server would also need a parser for these records.

### 3.7 Nothing new to collect (8 rules)

Crypto miners (2), searching for private keys or AWS credentials (2), bulk data removal, a network tool on the host,
and two old privilege escalation flaws (sudo, polkit) need only `-execve`.

## 4. Suggested order

| Step | What | Effort | Noise |
| --- | --- | --- | --- |
| 1 | Section 2 watches | Audit rules only | Low |
| 2 | Turn on `-execve` where missing | Installer option | High until routine commands are learned |
| 3 | Parent program name | Server code | None added |
| 4 | Chosen watches from 3.1 | Audit rules | Medium |
| 5 | Containers | New collector and parser | To be measured |
| Later | Reads, system calls, network | Audit rules and parser | High |

## 5. Before adding anything

- Load new rules on one server, then count events per day for a week before rolling out. Retention is off by default,
  so the database keeps everything.
- Check they loaded: `sudo auditctl -l`.
- The installer leaves out watches on paths that do not exist and lists them.
