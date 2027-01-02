# Runtime detection

**Overview**

Rules modelled on the open-source [Falco](https://falco.org/) project that look for suspicious behaviour on your Linux
servers and Docker hosts. There are two collections, each on its own tab of **Detection rules**:

| Tab | Rules | Reads | Examples |
| --- | --- | --- | --- |
| **Runtime** | 61 (45 on by default) | auditd events from the server | A web server starting a shell, a program run from `/tmp`, a new SSH key, a crypto miner |
| **Dockers** | 34 (28 on by default) | the agent's Docker collector, and the Verbose Agent's sensor | A privileged container, the Docker socket mounted, a shell or download inside a container |

Each tab ends with a **Falco coverage** list: all upstream rules, the rule that stands for each one here, or why it
cannot run (2 of 96 cannot). Technical details and limits: [Runtime detection](../../RUNTIME-DETECTION.md).

## Set up the server

Download the agent again from the **Admin** page after updating Watchpost, and run `install.sh` with the options for
the rules you want. These options are the same in the normal and the Verbose Agent. Each rule shows which one it needs.

| Option | Adds | Volume |
| --- | --- | --- |
| `-audit` | Changes to SSH keys, cron, systemd, sudoers, PAM, account files, login records; kernel modules | Low |
| `-execve` | Every command run. The process rules see nothing without it | High |
| `-extended` | Program folders, start-up files, package sources, links, setuid bits, tracing | Medium, high during upgrades |
| `-reads` | Reads of password, key and shell files | Medium |
| `-network` | Which program connects where | Very high |
| `-docker` | Containers started and stopped, `docker exec`, processes inside containers | Depends on the containers |

Try `-extended`, `-reads` and `-network` on one server first and count its events per day. Nothing here has been
measured on a real server.

```bash
sudo ./install.sh -auth -audit -execve -docker
```

`-docker` installs a small service, `watchpost-docker`, that runs as root because only root may talk to Docker. It only
reads, never writes container environment variables, and writes `/var/log/watchpost-docker/docker.log`, which the agent
sends. It looks for new processes four times a second, so **a command inside a container that finishes in between is
missed**. Commands run with `docker exec` are always recorded.

## The Verbose Agent

Nine rules need the **Verbose Agent**, the second download on the **Admin** page. It is the normal agent plus an eBPF
sensor: 2 rules on the Runtime tab (proxy and `GLIBC_TUNABLES` variables) and 7 on the Dockers tab (3 inside
containers, 4 in Kubernetes pods). With the normal agent they stay silent.

[Linux agent: normal or verbose](../operations/linux-agent.md) compares the two and says how to install, check and
remove the sensor. **The sensor has not been run on a real server.**

## See the rules and turn them on or off

1. Restart Watchpost after updating, then refresh the browser.
2. Open **Detection rules** and the **Runtime** or **Dockers** tab. It lists every rule of that collection, whether it
   is applied, its severity and how many alerts it has raised.
3. An **admin** clicks **Turn on**. The collection is off until then. Rules marked **off by default (noisy)** stay off.

| To | Do this |
| --- | --- |
| Turn one rule off or on | **Turn off** or **Turn on** beside it. An admin gets the approval box at once; turning a rule off asks you to accept what will go undetected. An analyst's click waits under **Changes** for an admin |
| Turn every rule off | **Turn all off** (admin). Turning the collection on again enables every rule that is on by default, including ones you had switched off singly |
| Change a rule's settings | **Propose change…** under the rule |
| Stop alerts for known activity | **Propose exception…** under the rule, with the group key of an alert (see below) |
| Pause a rule for a while | **Schedule suppression…** under the rule |
| See what was changed | **History** under the rule |
| Check that a rule fires | **Smoke test** under the rule (analyst or admin), once the collection is on |
| Test a rule on stored events | **Noise Lab**, the **Runtime detection** or **Docker detection** card |

The page waits for the Noise Lab before it redraws, so a switch can take a few seconds to show.

## Failed operations

A runtime rule needs the record to say the operation succeeded: a refused command, write or module load raises
nothing, and neither does a record with no result. Network rules are different: they report the attempt, because a
connection can be reported as failed and still go through.

## Exceptions

These are the same controls as on the **Rules** tab, and an admin approves each one. An exception covers one group key,
copied from an alert, for 1 to 90 days. For many of these rules the key is the server and program
(`build01|/usr/bin/dash`), or the container and program (`app:sh`), so it hides **everything** that program does there.
To be narrower, use **Propose change…** and add the command text to `ignore_commands`.

An exception that would also hide the rule's own test attack is refused.

## Test a rule on your own events

In the **Noise Lab**, open a rule on the **Runtime detection** or **Docker detection** card and click **Test on stored events** (analyst or admin). It reads the last 1 to 30 days and
shows each matching event with the fields that matched. It raises no alert, and works while the rule is off.

To check for a missed detection, type the numbers of events that should match. Each is reported as **matched** or
**missed**, with the condition that failed. The counts are written to the audit log.

## Try a synthetic attack

The **Scenarios and MITRE ATT&CK** list in the Noise Lab has an attack and a look-alike for each rule once its
collection is on. **Smoke test** replays one as synthetic events and raises real alerts in this instance.

The **Smoke test** button under each rule on the **Runtime** and **Dockers** tabs replays that rule's attack and
look-alike. Other rules may alert on the same events. A rule that is switched off raises nothing, and events already
replayed today are not stored twice, so a second click reports no new alert.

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
| `programs`, `service_accounts`, `watch_paths`, `security_services`, `ports`, `parents`, `capabilities`, `allowed_images`, `api_servers`, `allowed_subnets` | What the rule looks at |

If your services run under other accounts, add them to `service_accounts`.
