# Linux host telemetry (auditd)

Words used here are defined in [GLOSSARY.md](../GLOSSARY.md).

## Install

These steps use the **normal agent**. The **Verbose Agent** takes the same options and adds an eBPF sensor for what
auditd does not record: see [Linux agent: normal or verbose](user-guide/operations/linux-agent.md).

Download the agent bundle from the Admin page again, then on the server:

```bash
tar xzf watchpost-agent-linux.tar.gz && cd watchpost-agent
nano 99-watchpost.rules                                    # what to watch
sudo ./install.sh -auth -web -firewall -kernel -egress -audit
```

The options of the last run are the ones in force, so name every log you want each time.

- `-audit` installs auditd if needed, copies the rules to `/etc/audit/rules.d/99-watchpost.rules`, loads them and sends
  `/var/log/audit/audit.log` as `<host>-audit`.
- `<user>` in a watch stands for every user in `/home` who has that folder. A `.ssh` folder created later is watched
  after running the installer again.
- Watches on paths that do not exist are left out and listed.
- A watch is two syscall rules, `-F arch=b64` and `-F arch=b32`, with `-F path=` (a file) or `-F dir=` (a folder) and
  `-F perm=wa`. Write your own watches the same way. The older `-w` form still loads, but it is slow and auditd says
  "Old style watch rules are slower". If it still says so, another file in `/etc/audit/rules.d/` uses that form.
- If you made `/etc/audit/rules.d/99-watchpost-test.rules` by hand, remove it first: the same rules cannot load twice.
- The agent reads `audit.log` as a member of the group `adm`. If the installer says it cannot read the file, set
  `log_group = adm` in `/etc/audit/auditd.conf` and restart auditd.

## Command execution (off by default)

Recording every command is noisy: cron jobs and health checks run commands all the time.

Turn it on with `-execve`:

```bash
sudo ./install.sh -auth -web -firewall -kernel -egress -execve
```

Running again without `-execve` turns it off. To change it by hand instead, edit
`/etc/audit/rules.d/99-watchpost.rules`, remove the `# ` before the two `wp_exec` lines, and reload:

```bash
sudo augenrules --load
sudo auditctl -l | grep wp_exec
```

Routine executions can be learned and, once approved, dropped before they are stored: see
[Process behaviour learning](user-guide/operations/endpoints.md#process-behaviour-learning).

## Runtime and Docker options

`-extended`, `-reads`, `-network` and `-docker` record what the [runtime and Docker rules](user-guide/detection/runtime-detection.md)
need. Like `-execve`, each is off unless named every time you run `install.sh`. Nine further rules need the
[Verbose Agent](user-guide/operations/linux-agent.md).

## What is stored

One audit event becomes one event with format `auditd`. Besides the usual fields it has category, operation, auditd
key, syscall, architecture, uid, euid, auid, effective user, process, executable, command line, PID, PPID, TTY, session,
working directory, file path, related paths, exit code and the raw records. Secrets are redacted first
([ADR 0001](adr/0001-redact-before-storing.md)).

- Severity is `medium` for `wp_identity`, `wp_sudo_policy`, `wp_ssh_keys`, `wp_loader_persistence` and
  `wp_kernel_modules`, otherwise `info`. It raises no alert.
- A failed attempt keeps its operation name and has outcome `failure`.
- An audit source is never reported as silent. Until collector health checks exist, a stopped auditd goes unnoticed.
- Retention is off. Measure events per day and database growth on the first server before deciding.

Search with `category:`, `operation:"File Modified"`, `audit_key:`, `file_path:`, `exe:` and `pid:` in Hunt, or
`category`, `operation`, `audit_key` and `file_path` on `GET /api/events`.

## Sources

| Source | Supported | Active |
| --- | --- | --- |
| `auth.log` (`-auth`) | yes | on servers installed with `-auth` |
| Egress lines in `kern.log` (`-egress`) | yes | on servers installed with `-egress` |
| auditd file watches, rule changes, kernel modules (`-audit`) | yes | not yet: no server has been installed with it |
| auditd commands (`-execve`) | yes | off by default |
| Journald (service lifecycle, auditd status) | not yet | no |
| Host activity page, process clusters, collector health | not yet | no |

## Acceptance tests on a real server

The automated tests use constructed records. None of these has been run on a Linux server yet.

| Test | Command (as a sudo user) | Expected | Result |
| --- | --- | --- | --- |
| Create a user | `sudo useradd wptest` | File Replaced on `/etc/passwd`, `shadow`, `group`, `gshadow`; identity | not run |
| Change a group | `sudo groupadd wpgroup` | File Replaced on `/etc/group`; identity | not run |
| Sudo policy | `sudo touch /etc/sudoers.d/wptest` | File Created; privilege | not run |
| SSH folder | `touch ~/.ssh/wptest` | File Created; SSH | not run |
| Cron | `sudo touch /etc/cron.d/wptest; echo '# wp' \| sudo tee -a /etc/crontab` | File Created, File Modified; scheduled task | not run |
| Systemd | `echo '# wp' \| sudo tee /etc/systemd/system/wptest.service` | File Created; service | not run |
| Audit rule | `sudo auditctl -w /tmp/wptest -k wp_test; sudo auditctl -W /tmp/wptest -k wp_test` | Audit Rule Added, Removed | not run |
| Firewall config | `sudo touch /etc/ufw/wptest` | File Created; firewall | not run |
| Kernel module | `sudo modprobe dummy; sudo modprobe -r dummy` | Kernel Module Loaded, Unloaded | not run |
| Command (after `-execve`) | `curl --version` | Process Executed; process | not run |
| Failed attempt | `echo x >> /etc/shadow` | Failed, permission denied | not run |
| Outbound connection | `curl -sI https://example.com` | Outbound Connection; network | not run |
| Agent restart | `sudo systemctl restart watchpost-shipper` | No event appears twice | not run |

Clean up afterwards: `sudo userdel wptest; sudo groupdel wpgroup; sudo rm -f /etc/sudoers.d/wptest /etc/cron.d/wptest
/etc/systemd/system/wptest.service /etc/ufw/wptest ~/.ssh/wptest`, and remove the `# wp` line from `/etc/crontab`.
