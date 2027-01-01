# Runtime detection

**Overview**

Fifteen rules, modelled on the open-source [Falco](https://falco.org/) project, that look for suspicious behaviour on
your Linux servers: a web server starting a shell, a program run from `/tmp`, a new SSH key or cron job, a security
service being stopped. They read only auditd events. Technical details and limits:
[Runtime detection](../../RUNTIME-DETECTION.md).

**Before you start**

Your servers must send auditd data ([Host telemetry](../../HOST-TELEMETRY.md)):

- `install.sh -audit` for the file and kernel module rules.
- `install.sh -execve` as well for the process rules. Without it they see no commands.

## See the rules and turn them on or off

1. Restart Watchpost after updating, then refresh the browser.
2. Open **Detection rules** and the **Runtime** tab. It lists every runtime rule, whether it is applied, its severity
   and how many alerts it has raised.
3. An **admin** clicks **Turn on**. The collection is off until then.

| To | Do this |
| --- | --- |
| Turn one rule off or on | **Turn off** or **Turn on** beside it. An admin gets the approval box at once; turning a rule off asks you to accept what will go undetected. An analyst's click waits under **Changes** for an admin |
| Turn every rule off | **Turn all off** (admin). Turning the collection on again enables all of them, including ones you had switched off singly |
| Change a rule's settings or add an exception | Click the rule name to open it on the **Rules** tab |
| Test a rule on stored events | **Noise Lab**, the **Runtime detection** card |

## Test a rule on your own events

In the **Noise Lab**, open a rule on the **Runtime detection** card and click **Test on stored events** (analyst or admin). It reads the last 1 to 30 days and
shows each matching event with the fields that matched. It raises no alert, and works while the rule is off.

To check for a missed detection, type the numbers of events that should match. Each is reported as **matched** or
**missed**, with the condition that failed. The counts are written to the audit log.

## Try a synthetic attack

The **Scenarios and MITRE ATT&CK** list in the Noise Lab has an attack and a look-alike for each rule once runtime
detection is on. **Smoke test** replays one as synthetic events and raises real alerts in this instance.

## Reading an alert

**Why this fired** names the rule, the first event number, each matched field with its value, the parent process if it
was recorded, why the behaviour matters and the Falco rule it follows. An alert shows behaviour, not that an attack
succeeded.

## Tuning

| Parameter | Effect |
| --- | --- |
| `ignore_programs` | Skip these programs (name or full path) |
| `ignore_commands` | Skip commands containing this text. Keep entries specific |
| `ignore_paths` | Skip paths starting with this text (`temp_execution`) |
| `ignore_users` | Skip these accounts |
| `programs`, `service_accounts`, `watch_paths`, `security_services` | What the rule looks at |

If your services run under other accounts, add them to `service_accounts`.
