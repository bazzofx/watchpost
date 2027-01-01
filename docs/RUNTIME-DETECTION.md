# Runtime detection (Falco-inspired POC)

Fifteen rules that look for suspicious process and system behaviour in the Linux auditd events Watchpost already
stores. **This is not Falco** and it reads no Falco rule files: Falco watches system calls as they happen with its
own engine, while these rules run in Watchpost's engine on records auditd sent. How to use them:
[user guide](user-guide/detection/runtime-detection.md).

## 1. What was already there

| Component | Reused for |
| --- | --- |
| `auditd.py` (parser, redaction, categories) | All process and file fields. Nothing new is parsed except the unit name of a service record |
| `events` columns `exe`, `cmdline`, `pid`, `ppid`, `auid`, `effective_user`, `file_path`, `operation`, `audit_id` | Rule conditions. No database change |
| `engine.run_detection`, `_apply_finding` | Alerts, repeat counting, asset severity, exceptions, endpoint learning, playbooks, incidents |
| `rules` table, change requests, history, suppressions | Parameters, enable/disable, review, exceptions |
| `rules._filtered`, `_clusters`, `_finding` | Grouping matches into findings |
| `simulate.py`, `improve.evaluate`, Noise Lab | Positive and negative scenarios, verdicts |
| `attack.py` | Technique names, tactics, coverage |
| `deploy/99-watchpost.rules` | What the server records |

**The gap:** no rule read the process or file fields. Existing built-in rules cover logins, sudo from `auth.log`,
account creation, firewall and outbound destinations, and web requests; they are unchanged and not duplicated.

## 2. What was taken from Falco

Sources: [falcosecurity/rules](https://github.com/falcosecurity/rules) (`falco_rules.yaml`,
`falco-incubating_rules.yaml`, `falco-sandbox_rules.yaml`, Apache-2.0) and the
[style guide](https://falco.org/docs/concepts/rules/style-guide/). Rules are written from scratch here; each names the
upstream rule it was modelled on.

| Falco idea | Here |
| --- | --- |
| Filter by event type first | Each rule reads only the operations it can match (`operations`) |
| Macros and lists | Conditions are functions; lists are rule params (`programs`, `watch_paths`, `service_accounts`) |
| Exceptions | `ignore_programs`, `ignore_commands`, `ignore_paths`, `ignore_users`, plus Watchpost's reviewed exceptions |
| Priorities | Watchpost severity |
| Output fields | The alert lists each matched field, value and meaning, and the event number |
| Maturity levels | Test status, and the Noise Lab verdict |

Not possible with the current telemetry:

| Falco detection | Why not |
| --- | --- |
| Parent-name conditions (`proc.pname`) | auditd records a parent PID only, and web server workers never record a program start. The account and the absence of a login session (`auid` unset) stand in |
| Sensitive file **reads** | The shipped watches record writes and attribute changes only |
| Outbound connections of a process | No connect records. `server_egress_new_dest` still covers new destinations, without the process |
| Container rules | No container fields |
| PTRACE, memfd, symlink over sensitive files | Those system calls are not recorded |

## 3. Scope

Only events with an `audit_id`, of type `process_start`, `file_access` or `other`, are read. Web requests, HTTP headers,
web access logs and every non-auditd source never reach these rules.

## 4. Rules

All ids start with `runtime_`. "Commands" needs `install.sh -execve`; "watches" needs `-audit`.

| Rule | Severity | ATT&CK | Needs |
| --- | --- | --- | --- |
| `service_shell` | high | T1059.004 | commands |
| `service_tool` | high | T1059 | commands |
| `service_sudo` | high | T1548.003 | commands |
| `temp_execution` | medium | T1059 | commands |
| `reverse_shell` | critical | T1059.004 | commands |
| `log_tampering` | high | T1685.006, T1070 | commands (file deletions need your own `/var/log` watch) |
| `security_tool_stopped` | high | T1685 | service records or commands |
| `ssh_authorized_keys` | high | T1098.004 | watches |
| `cron_change` | medium | T1053.003 | watches |
| `systemd_persistence` | medium | T1543.002 | watches |
| `sudo_policy_change` | high | T1548.003 | watches |
| `auth_config_change` | high | T1556 | watches (`/etc/pam.d` needs your own watch; `/etc/ssh` is shipped) |
| `identity_file_write` | high | T1098 | watches |
| `loader_preload` | critical | T1574.006 | watches |
| `kernel_module_load` | medium | T1547.006 | module watch |

Mapping rationale: each technique is the behaviour the condition itself observes. Log clearing maps to T1685.006,
the current ATT&CK id for what was T1070.002. An external connection (T1071) is not mapped because no rule sees one.
Techniques used only here are in `attack.EXTRA_TECHNIQUES` and appear on Coverage once the rules exist.

Code: `watchpost/runtime_rules.py` (rules, conditions, stored-event test), scenarios in `watchpost/simulate.py`
(`RUNTIME_SCENARIOS`), tests in `tests/test_runtime_rules.py`.

## 5. Testing

- Each rule has one attack and one look-alike scenario, built from auditd records by the real parser. All 15 detect
  their attack and stay quiet on the look-alike, both in the Noise Lab and through ingestion.
- The tests also check event attribution, severity, mapping, the web exclusion, off and disabled states, exceptions,
  restart handling, hostile command lines and the API.
- A read-only run over 2,295 auditd events stored on the development machine (2026-01-01) matched nothing. That shows
  no noise on that history, not that the rules catch real attacks. The history held no watched-file writes, so the
  file rules have only met synthetic records.

**No rule has been validated against a real attack on a real server.** That is why the status is "Testing".

## 6. Cost

Measured on the development PC (Windows), median detection time for an upload of 100 events, with every stored event
a program start inside the scan window (the worst case):

| Events in the scan window | Off | On |
| --- | --- | --- |
| 2,000 | 0.05 s | 0.15 s |
| 20,000 | 0.30 s | about 1.4 s |

While off there is no cost. While on, the extra columns are loaded in one query and no new worker or dependency is
used. Detection runs during an upload, as for all rules, so a busy server's uploads get slower by the difference.

## 7. Limitations

- An execution removed by an approved [process exclusion](user-guide/operations/endpoints.md#process-behaviour-learning)
  is never stored, so no rule sees it.
- While a server is learning its processes, findings that rest only on ordinary executions go to the learning pool.
- Only native `audit.log` uploads (format `auditd`) are read, not audit lines relayed through syslog.
- `security_tool_stopped` can alert on a restart whose "started" record arrives in a later upload than the "stopped"
  one, and on a reboot that takes longer than `restart_seconds`.
- Audit rules being removed record by record is not alerted, because reloading the rules does the same.
- `reverse_shell` matches command forms. An obfuscated command, or one typed into a running shell, is not seen.
- A parent process is named only if its start is among the scanned events.
