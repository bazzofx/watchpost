# Runtime detection (Falco-inspired POC)

Rules that look for suspicious process and system behaviour in Linux auditd events (61 host rules) and in the records
of the agent's Docker collector and the Verbose Agent's sensor (34 rules). **This is not Falco** and it reads no Falco rule files: Falco watches system calls as they happen with its
own engine, while these rules run in Watchpost's engine on records auditd sent. How to use them:
[user guide](user-guide/detection/runtime-detection.md).

## 1. What was already there

| Component | Reused for |
| --- | --- |
| `auditd.py` (parser, redaction, categories) | All process and file fields. Extended with connect and accept addresses, more system calls and the unit name of a service record |
| `events` columns `exe`, `cmdline`, `pid`, `ppid`, `auid`, `effective_user`, `file_path`, `operation`, `audit_id` | Rule conditions. `dest_ip` and `dest_port` are filled for connections. No database change |
| `engine.run_detection`, `_apply_finding` | Alerts, repeat counting, asset severity, exceptions, endpoint learning, playbooks, incidents |
| `rules` table, change requests, history, suppressions | Parameters, enable/disable, review, exceptions |
| `rules._filtered`, `_clusters`, `_finding` | Grouping matches into findings |
| `simulate.py`, `improve.evaluate`, Noise Lab | Positive and negative scenarios, verdicts |
| `attack.py` | Technique names, tactics, coverage |
| `deploy/99-watchpost.rules` | What the server records |

**The gap:** no rule read the process or file fields, and nothing collected Docker activity. Existing built-in rules are
unchanged and not duplicated.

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

Upstream rules that cannot run (2 of 96). The Runtime and Dockers tabs list each with its reason:

| Why not | Rules |
| --- | --- |
| auditd does not say whether a connection is UDP | 1 |
| Needs the content of network traffic | 1 |

## 3. Scope

Host rules read events with an `audit_id` (the two environment rules read the sensor's instead); Docker rules read
Docker collector and sensor events. Web requests, HTTP
headers, web access logs and other sources never reach them.

## 4. Rules

All ids start with `runtime_`. The full list, with severity, technique and what each needs, is on the Runtime and
Dockers tabs. Host rules by what they need from the agent:

| Needs | Rules |
| --- | --- |
| `-execve` (commands) | 19 |
| `-audit` and `-extended` (file watches) | 18 |
| `-extended` (system calls) | 9 |
| `-network` (connections) | 6 |
| `-reads` (file reads) | 5 |
| Service records, kernel module watch | 2 |
| The Verbose Agent (environment variables) | 2 |

Of the 34 Docker rules, 27 need `-docker` and 7 the
[Verbose Agent](user-guide/operations/linux-agent.md). Noisy rules (16 host, 6 Docker) are
added switched off.

Mapping rationale: each technique is the behaviour the condition itself observes. Log clearing maps to T1685.006,
the current ATT&CK id for what was T1070.002. An external connection (T1071) is not mapped because no rule sees one.
Techniques used only here are in `attack.EXTRA_TECHNIQUES` and appear on Coverage once the rules exist.

Code: `watchpost/runtime_rules.py` (the first 15 rules, conditions, stored-event test), `watchpost/falco_rules.py` (the
rest, and why some upstream rules cannot run), `watchpost/docker_events.py` and `scripts/docker_collector.py` (Docker),
scenarios in `watchpost/simulate.py` (`RUNTIME_SCENARIOS`), tests in `tests/test_runtime_rules.py`.

## 5. Testing

- Each rule has one attack and one look-alike scenario, built from auditd or Docker collector records by the real parser. All 95 detect
  their attack and stay quiet on the look-alike, both in the Noise Lab and through ingestion.
- The tests also check event attribution, severity, mapping, the web exclusion, off and disabled states, exceptions,
  restart handling, hostile command lines and the API.
- The Docker collector has not been run against a real Docker host, and the new audit rules and installer options have
  not been loaded on a real server.

**No rule has been validated against a real attack on a real server.** That is why the status is "Testing".

- The Verbose Agent's eBPF program has not been compiled or loaded on any kernel. Its record handling, the server
  side and the install wrapper are tested.

## 6. Cost

Measured on the development PC (Windows), running all host rules over program-start events (the worst case):

| Events in the scan window | Rule time |
| --- | --- |
| 500 | 0.03 s |
| 2,000 | 0.14 s |
| 20,000 | 1.6 s |

While both collections are off there is no cost. The Noise Lab takes about 2.2 s with both on (1.3 s with them off),
and the Detection rules page waits for it. Detection runs during an upload, as for all rules.

## 7. Limitations

- An execution removed by an approved [process exclusion](user-guide/operations/endpoints.md#process-behaviour-learning)
  is never stored, so no rule sees it.
- While a server is learning its processes, findings that rest only on ordinary executions go to the learning pool.
- Only native `audit.log` uploads (format `auditd`) are read, not audit lines relayed through syslog.
- `security_tool_stopped` can alert on a restart whose "started" record arrives in a later upload than the "stopped"
  one, and on a reboot that takes longer than `restart_seconds`.
- Audit rules being removed record by record is not alerted, because reloading the rules does the same.
- The Docker collector finds processes inside containers by polling, so short-lived ones are missed. `docker exec` is
  always seen. The Verbose Agent's sensor sees each start as it happens.
- The sensor reads at most 64 environment variables and 20 arguments of a program start, and does not see a network
  connection that a child process inherited being pointed at its input or output.
- `reverse_shell` matches command forms. An obfuscated command, or one typed into a running shell, is not seen.
- A parent process is named only if its start was recorded (looked back 7 days).
