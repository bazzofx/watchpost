# Changelog

All bundled data is synthetic. PR numbers refer to https://github.com/talalkashar/watchpost.

## Unreleased: Trained Telemetry Pool

- **Admin → Trained telemetry**: 233 reviewed routine commands shipped with Watchpost, with an Off / Shadow / On
  switch, category and rule switches, match counts and a preview on stored events. It starts **Off**. On means matching
  events are not stored, whoever runs the command. Restart and browser refresh needed.
- `scripts/ttp_add.py` adds rows to `watchpost/trained_pool.json`.

## Unreleased: open counts in the menu

- **Alerts** and **Incidents** in the left menu show how many are not resolved, one badge per colour: red for
  critical and high, yellow for medium, soft blue for low and info. Restart and browser refresh needed.

## Unreleased: Analyze with AI for process log exclusions

- **Endpoints → Process Log Exclusion → Discovered processes** has an **Analyze with AI** button. The local Ollama
  model rates each ticked command from 0 to 100% on whether it can be excluded without losing alert visibility, with
  a reason. Advice only. Restart needed.
- Rows can now be ticked after learning has ended too. Bulk approve and reject are still only there while it runs.

## Unreleased: open an incident from the graph

- **Graph**: clicking an incident at the hub of its web now opens that incident. Other nodes are still selected by a
  click, and on a touch screen a tap still selects. A browser refresh is enough.

## Unreleased: endpoints that stop sending stay listed as offline

- Fixed: a server that stopped sending disappeared from the **Endpoints** page once retention moved its events out of
  the database. It now stays, marked **offline**, until it sends again or an admin removes it.
- Endpoints that had already disappeared are recovered from the retention archives still on disk. Restart needed.

## Unreleased: failed operations no longer count as successful

- Fixed: detection did not read an event's outcome, so a refused command or file write raised runtime alerts as if
  it had worked. Runtime rules now need a recorded success; network rules still report attempts.
- Fixed: a failed VPN login or failed `sudo` no longer counts as a success in the login and escalation rules.
- Fixed: backtesting a runtime rule found nothing. Restart needed.

## Unreleased: open alert count after resolving

- Fixed: **Open alerts** and **Critical** at the top of the page kept counting an alert for up to about 30 seconds
  after you resolved it. They now update as soon as the status changes. Restart needed.

## Unreleased: more logs in the Verbose Agent command

- The Verbose Agent command on **Admin → Agent installers** now includes `-web -firewall -egress`. An agent that is
  already installed gets them by running `install.sh` again with all its options.

## Unreleased: copy the install commands

- **Admin → Agent installers**: click a command box (or press Enter or Space on it) to copy the commands.
  Refresh the browser.

## Unreleased: certificate help

- **Admin → Agent installers → ?**: the commands that create `ca.pem` and the server certificate, and where to save
  them. Restart is not needed; refresh the browser.

## Unreleased: Verbose Agent

- **Admin → Agent installers → Download Verbose Agent**: the standard agent, unchanged, plus an eBPF sensor.
  `install.sh -rollback` removes the sensor.
- The Verbose Agent always loads the auditd rules in `99-watchpost.rules`.
- The Verbose Agent installs the normal agent first, then the sensor; if the sensor fails, the agent stays.
- Fixed: the sensor did not compile on Linux 6.19 and newer kernels.
- Nine more Falco-based rules: 2 for environment variables, 3 for activity inside containers, 4 for Kubernetes pods.
  94 of the 96 upstream rules are now covered.
- New guide, `docs/user-guide/operations/linux-agent.md`: normal and Verbose Agent side by side.
- New upload format `kubeaudit` for the Kubernetes API audit log (`install.sh -k8s-audit PATH`).
- The sensor has not yet been run on a real server.
- Restart Watchpost, refresh the browser, and download the agent again.

## Unreleased: new investigation graph layout

- The Graph page has a new layout: a header with search, fit, expand and shared-connection buttons, the
  map on a grid, a toolbar (**Pause animation**, **Reset**, **Replay capture**) and an inspector with **Filters &
  Legend**, **Shared entities**, the selected evidence and recent alerts.
- The side rail and status strip are unchanged.
- Filter by incident, entity type and severity. **Alert range** moves between the latest and older pages of alerts.
- **Replay capture** animates the newest alert on the map again. It adds no data.
- Refresh the browser.

## Unreleased: Teal colour theme

- **Admin → UI → Colour theme** switches the console between **Jet black** (the default) and **Teal**, which uses
  the Graph page's colours. It applies to every user, and the change is in the audit log.
- Restart Watchpost, then refresh the browser.

## Unreleased: clear logs from the Admin page

- **Admin → System → Clear logs** runs `scripts/clear_logs.py --yes` while Watchpost keeps running. It saves a
  backup of the database first and keeps users, tokens, settings, rules and the audit log.
- Restart Watchpost, then refresh the browser.

## Unreleased: faster first dashboard load

- The Noise Lab result behind ATT&CK coverage is now computed in the background at startup and after a rule or
  exception change. Before, the first dashboard opened after a restart waited seconds for it, and its other calls too.
- API answers of 1 KB or more are gzipped for clients that accept it.
- The Health tile in the status strip keeps its size while it loads, so the page no longer jumps.
- Restart Watchpost, then refresh the browser.

## Unreleased: runtime and Docker detection

- 86 Falco-inspired rules, covering 85 of the 96 upstream rules: 59 on Linux auditd events and 27 on Docker activity.
  The 11 that cannot run are listed with the reason.
- Two new tabs under **Detection rules**: **Runtime** and **Dockers**. Each is off until an admin turns it on, and
  single rules are switched through the usual approval. Noisy rules start off. Each rule has **Propose change**, **Propose exception**, **Schedule suppression**, **History** and **Smoke test** buttons, and
  the **Noise Lab** tests them.
- The agent has new options `-extended`, `-reads`, `-network` and `-docker`, and `-audit` watches more paths (PAM,
  init scripts, weekly and monthly cron, login records). Download the agent again and rerun `install.sh`.
- `GET /api/rules` now returns up to 500 rules (was 100).
- Restart Watchpost, then refresh the browser. See [Runtime detection](docs/RUNTIME-DETECTION.md).

## Unreleased: pause new external host alerts per endpoint

- A globe button next to the bell on each endpoint pauses **Server reached a new external destination** for that
  endpoint. Admins only, and each press is in the audit log.
- Logs are still stored and other rules still alert. A host first reached while paused does not alert after resuming.
- The switch is kept in a new table, `endpoint_egress_mutes`.
- Restart Watchpost, then refresh the browser.

## Unreleased: filter detection rules by ATT&CK tactic

- The **Rules** tab of **Detection rules** has a button for each ATT&CK tactic, with its rule count. It combines with
  the search box.
- Each rule row shows its tactics.
- The tabs are now ordered Coverage, Rules, OWASP CRS, Changes, Exceptions.
- Refresh the browser.

## Unreleased: Noise Lab has its own page

- **Noise Lab** is a menu entry under **Detection**, below **Detection rules**, and opens at `#noise`. It is no longer a
  tab of **Detection rules**. The evaluation history moved with it.
- Old `#matrix/noise` links open the new page.
- Restart Watchpost, then refresh the browser.

## Unreleased: extra rules per paranoia level

- Above paranoia level 1, each OWASP CRS category rule shows a yellow **+number**: the extra CRS rules it runs
  compared with level 1.
- The counts are kept in a new database table, `owasp_paranoia_lookup_difference`.
- Restart Watchpost, then refresh the browser.

## Unreleased: noise lab tests for OWASP CRS

- With OWASP CRS turned on, each of the 11 CRS rules has a labeled attack and a benign look-alike in the noise lab,
  with a **Smoke test** button. They were **Untested** before.
- A CRS rule that matches another category's attack is not counted as a false positive.
- Restart Watchpost, then refresh the browser.

## Unreleased: redesigned Noise lab

- The **Noise lab** tab of **Detection rules** has a summary banner and one collapsible row per rule with recall and
  precision meters.
- Rules can be searched and filtered by **Status** and **Type**.
- The section tabs of **Detection rules** are underlined.
- Restart Watchpost, then refresh the browser.

## Unreleased: suggestion normalization

- **Suggestion normalization** on an endpoint's Connections Whitelist suggests subnets for single addresses, shows
  the extra addresses each would allow, and changes entries only when an admin applies them.
- **Remove the entries being replaced** (ticked) decides whether the old entries are ended.
- `scripts/normalize_ips.py` prints the same suggestion for any list of IPv4 addresses.
- Restart Watchpost, then refresh the browser.

## Unreleased: analysis queue

- Every finding is sent to the model, up to 5 a check, most severe first. The limits on model calls an hour and
  tokens a day are gone, as is **Do not wait at score**.
- The **Findings** tab shows how many findings wait and a countdown to the next run.
- A finding whose events are gone is not sent to the model and reads *cannot be analysed*.
- Restart Watchpost and the agent, then refresh the browser.

## Unreleased: Skip rules tab

- A **Skip rules** tab on the **Agent** page shows what is dropped before the model: a diagram, totals, every rule
  with how often it matched, and the latest skips. Refresh the browser.

## Unreleased: new finding buttons

- Findings have **Dismiss**, **Resolve** (asks for a verdict in a pop-up), **Normal behaviour** (never raised
  again, without the model) and **Reopen**. **Acknowledge** is gone; acknowledged findings are open again.
- Dismiss removes a finding until it happens again. Closing a finding cancels its waiting model question.
- A memory can name a file. A yellow **?** on the **Findings** tab explains the buttons.
- Restart Watchpost and the agent, then refresh the browser.

## Unreleased: Start Ollama button

- **Start Ollama** on the **Agent** page (admin) runs `ollama serve` when Ollama is not answering, even while the
  agent is running. Restart Watchpost.

## Unreleased: 27 more ATT&CK techniques, linked to OWASP CRS

- Coverage tracks 27 more techniques (58 in all). Looser links show which OWASP CRS rules and built-in rules can
  show a sign of them, with a confidence. Links are not put on alerts and never count as covered, so the covered
  share drops. No new detection is added. T1562.001 and T1562.004 are recorded as T1685 and T1686.

## Unreleased: one Detection rules page

- **Detection rules** in the menu replaces **Noise lab** and **Coverage + rules**, with tabs Rules, Coverage, OWASP CRS,
  Changes, Exceptions and Noise lab. Old links still open the right tab. OWASP CRS moved here from Admin; Security
  settings moved to **Admin → Access & audit**, so they are now visible to admins only. Refresh the browser.

## Unreleased: OWASP Core Rule Set detection (off by default)

- **OWASP CRS** checks web requests against CRS 4.32.0 on their URL, User-Agent and Referer (not
  bodies or cookies): 30 request rules in full, 196 partially, 63 not at all. Original CRS IDs, per-server switch,
  paranoia level, per-rule disable through change approval, ATT&CK mapping and a scan of stored events.
- Eleven `crs_*` alert rules, added the first time CRS is turned on. Existing rules and stored events are unchanged.
- New tables `crs_matches` and `crs_counts`, bounded under floods; each upload gets 30 s of checking
  (`SIEM_CRS_SECONDS`) and reports what it skipped. A server restart and a browser refresh are needed.

## Unreleased: web attack rules expand to NoSQL, GraphQL, metadata SSRF, redirects and uploads

- Five new web rules on access logs, each proven by a labeled scenario and a benign look-alike
  in the noise lab: `web_nosql_injection` (NoSQL operators and prototype pollution in a query),
  `web_graphql_introspection` (introspection queries on GraphQL endpoints), `web_metadata_ssrf`
  (requests to fetch cloud-metadata or loopback/private hosts), `web_open_redirect` (an auth
  redirect parameter pointing at an external host or a `javascript:`/`data:` location) and
  `web_upload_webshell` (a POST/PUT filing a server script into an upload folder). Single-request
  attacks from each now survive aggregation, and their list parameters are tunable on the Rules page.
- The web classifier's scanner-path list gains common admin/exploit surfaces (`/h2-console`,
  `/actuator/`, `/swagger`, `/api-docs`, `/phpinfo`, `/jenkins`, …). The dedicated rules keep the
  NoSQL/GraphQL/metadata detection precise instead of blurring them into the generic `web_scan` bucket.
- The scan classification now recognises each new attack's own request as `web_scan` only through
  the dedicated rules; a benign documentation page that merely mentions metadata is still an ordinary
  `web_request`. Backward-compatible: score the new scenarios with `python3 -m watchpost.evaluate`.

## Unreleased: start, pause and stop the agent from the Agent page

- Admins get **Start**, **Pause** / **Resume** and **Stop** on the **Agent** page. Start checks that Ollama is
  installed (and says how to install it), starts it if it is not running, then starts the agent. Stop ends the agent
  and leaves Ollama running. Restart Watchpost, and close an agent that is already running once by hand.

## Unreleased: zoom and pan the root cause graph

- On the alert and incident pages the graph can be zoomed with the wheel or a pinch and dragged to move around; **⟲** resets the view. A browser refresh is enough.

## Unreleased: no second alert for the same thing

- While an alert is unresolved, an identical detection no longer creates another one. The alert counts it (**Times triggered**, **Last triggered** on the alert page). Anything different still raises a new alert. Restart needed; existing duplicates are not merged.

## Unreleased: one admin is enough, and CI is green again

- One admin may propose and approve a change. The documentation and messages no longer ask for a second admin, and a Sigma rule approved by its own importer is no longer treated as unapproved at startup.
- The agent installer can be run again on Ubuntu 26.04. Filtering by batch ID uses an index again. Five built-in rules that had no playbook have one. The TLS gateway no longer resets a connection it is refusing.

## Unreleased: tell the agent something

- **Agent > Memory** takes typed notes (planned work, edge cases). The local model checks each one and keeps it as one line; notes can be removed, not edited. Restart Watchpost and the agent.

## Unreleased: ask the agent why, and dismiss Today items

- Clicking an item on the **Agent** page's **Today** tab opens a panel with why it was raised, the rows that were
  counted, and a chat with the agent about them (local Ollama). Items can be dismissed and restored. Restart needed.

## Unreleased: silent-log alerts off per endpoint

- A bell button on each endpoint (admin) turns **Log source went silent** alerts off for a server that is switched
  off on purpose, and back on. Restart needed.

## Unreleased: agent Health tab

- A **Health** tab (admin only) on the **Agent** page: CPU, RAM and NVIDIA GPU of the machine Watchpost runs on,
  Ollama and its loaded model, and the agent's model calls and tokens (`GET /api/agent/health`). Restart needed.

## Unreleased: Threat Intel tab

- Threat intelligence moved to its own **Threat Intel** tab on the Admin page, which also shows each feed's last
  sync, where the feeds are saved and the space they take. The other tab is now **Assets**. Restart needed.

## Unreleased: agent Powers tab

- The agent's detectors are now called **Powers** and have their own tab on the **Agent** page, with a short
  description of each. They are no longer under **Settings**. Saved choices are kept; a browser refresh is enough.

## Unreleased: the agent learns from verdicts

- True positive, false positive or benign on agent findings, with a reason the agent remembers. New **Today**,
  **Notes**, **Memory** and **Activity** tabs and a detector scorecard on the **Agent** page.
- The agent again skips what already has an alert. Restart Watchpost and the agent.

## Unreleased: agentic SOC

- An **Agent** page with findings and settings for the separate `watchpost-agent` program, the `/api/agent/*`
  routes (docs/API.md) and an `agent` token capability. Read-only: no existing rule, alert or parser changes.
- An animated pixel-art banner at the top of the **Agent** page shows whether the agent is analyzing, paused,
  stopped or in error (Ollama, log processing, other). New route `GET /api/agent/status`.
- **Exceptions** in the agent's settings (addresses, programs, commands), and the agent follows each server's
  Connections Whitelist. Restart Watchpost and the agent.
- Alert investigation is off by default, and findings linked to an alert are then hidden from the Agent page.
- A user guide page for the Agentic SOC: docs/user-guide/operations/agent.md.
- The same status shows in the top bar on every page and links to the **Agent** page (a dot on a phone).
  Restart needed.

## Unreleased: every noise lab scenario is linked to MITRE ATT&CK

- The Noise lab lists all scenarios with their ATT&CK techniques and a **Smoke test** button each.
- A technique panel on the Coverage matrix lists its scenarios and can smoke-test them.
- Two new attack scenarios, `ip_block_scan` (T1595.001) and `web_app_exploit` (T1190), so all 23 techniques are
  validated. The demo dataset is unchanged. Restart needed.
- The catalog grows from 23 to 31 techniques (T1005, T1059.004, T1071.001, T1098.003, T1119, T1499.002, T1552.005,
  T1567.002), each mapped to an existing rule and shown by a scenario. Alerts from those rules now add the Execution
  and Command and Control tactics to incidents, which can raise an incident's severity.

## Unreleased: saved searches are shown above the Hunt results

- The **Saved searches** card was below up to 100 result rows, so a saved search seemed to be missing. It is now
  above the results and scrolls when the list is long. A browser refresh is enough.

## Unreleased: endpoint exceptions can be permanent

- Endpoint exceptions can be added with a blank or 0 expiry, so they never expire, the same as process exceptions.
  Blank is now the default in the forms; up to 90 days can still be set. Existing exceptions keep their date.
  Restart needed.

## Unreleased: web request fields in Hunt

- Access log events now store the status code, method, URL, user agent, referer, HTTP version, and the `CF_IP` / `XFF` proxy addresses when the line has them.
- Each can be searched in Hunt and added as a table column from an event's **View details** (**+**). `bytes` and `dest_port` can be added too.
- Events stored earlier are filled from their original line once, at the next start.

## Unreleased: excluded health checks no longer leak between uploads

- An excluded `pg_isready` health check that the shipper split over two uploads was stored; it is now dropped.
  Restart needed.

## Unreleased: one Coverage page

- Removed the **Coverage** page; **Coverage + rules** shows the same matrix. Old `#coverage` links open it. Restart needed.

## Unreleased: bulk actions on the Alerts page

- Select alerts (or all listed) to investigate, resolve or reopen them together.
- Admins can **Add to exceptions…** for the whole selection, with a preview. Restart needed.

## Unreleased: web attack rules and behaviour aggregation

- Nine new rules on web access logs: directory and ID enumeration, request flood, command/NoSQL/template injection,
  web shell, SSRF, sensitive files served and web login guessing. Their pattern lists are rule parameters.
- `SIEM_AGGREGATE=1` (set in `start_live.ps1`) counts and archives repetitive events instead of storing each one;
  **Traffic** shows the summaries. Restart needed.
- Fixed: a finding of more than 32,766 events made detection fail for every rule.

## Unreleased: globe spin, stars and an Admin UI tab

- The dashboard globe turns once in 72 seconds by default, over a starfield.
- Administration has a **UI** tab: **Seconds per spin** (0 to 1000; 0 holds the globe still), and the HQ location
  and Live Feed UI, moved there from **System**. Restart needed.
- Fixed: the globe did not turn on a device set to reduce motion. The turn now follows **Seconds per spin**;
  other globe animations still stay held.

## Unreleased: agent installers tab

- **Agent installers** has its own tab in Administration. The former **Agents & tokens** tab is now **API tokens**.

## Unreleased: tidier API token card

- A revoked or expired token can be removed from the list in Administration (**Remove**,
  `POST /api/tokens/{id}/remove`). The row and audit log are kept. Restart needed.
- The Capabilities boxes in the token form sit on one line, level with the other fields.

## Unreleased: play back real events

- **Replay** in the dashboard's Live event stream: pick From and To, or the last 1 hour, 12 hours, 24 hours,
  3, 7 or 30 days, beside Pause. Logs, alerts and incidents replay in order in their severity colours, and the
  globe draws the links to each address's country as they happen. An endpoint's Play back button replays that
  endpoint only. Read-only (`GET /api/playback`); synthetic data is left out. Restart needed.
- The storyline card in Administration is marked **Synthetic data** and its button reads **Replay synthetic data**.

## Unreleased

### Changed

- **Removing from learning** (endpoint page): the findings pool can remove several or all undecided entries at once. The Process behaviour card can remove chosen commands, one group, or everything learned for the server. Events and exceptions stay, and approved commands are not removed. Restart Watchpost for the process part.

- **Any process can be excluded.** Keep, Review and Candidate are now advice, shown as three tabs in their colours; Keep is no longer enforced. Excluding a command that is advised against, or one with names that change every run (such as `runc exec`, now matched by its normalised form), asks for confirmation. Events matching a detection rule or a threat list are still stored. Excluded events cannot be recovered. Restart Watchpost for this.

- **Process classification.** Each command now has descriptive tags. Account, sudo-policy and scheduling commands (`gpasswd`, `groupmod`, `visudo`, `chage`, `crontab`, `at` and others) are now Keep. Candidate now needs the program itself and routine arguments, so `find`, `logger`, `date -s` or `mysqladmin ping shutdown` are Review. A PostgreSQL healthcheck (`pg_isready` with its shell and Perl wrapper, run by Docker) is advised as Candidate although shells and Perl are otherwise Keep; the audit log cannot show whether it succeeded or which container ran it. To use it, restart Watchpost and learn processes again.

- **Behaviour groups** (Process behaviour card): learned executions that differ only in generated values, such as the temporary file and PID file of `runc exec`, now count as one group, with the changing values marked in each original command. Grouping never drops or approves anything. Restart Watchpost for this; patterns already learned are grouped at that start.

- **Process behaviour learning** (endpoint page): learns a server's routine process executions from its audit log. Approved ones are dropped before they are stored, and counted. Each is tagged Keep, Review or Candidate as advice. Learning alone drops nothing. See `docs/REFERENCE.md`. Restart Watchpost for this.

- The signed-in Investigation map names real countries, looked up in the local IP-to-country table, in place of the fictional demo cities. A public source is drawn towards HQ; a public destination (for example a new egress destination) is drawn from HQ. Private, documentation and unlisted addresses are not placed, so the bundled demo data draws no routes. The map has a titanium and crimson style. Detection and the signed-out public demo are unchanged.

- The Administration page is split into tabs: **Agents & tokens**, **Assets & threat intel**, **Access & audit** and **System** (live feed, retention, demo data and storyline). The open tab is kept while you work on the page.

- Hunt results can show more columns and be sorted. In an event's details, **+** next to a field adds it to the table and **−** removes it; the choice is kept in the browser. Click a column header to sort all matches by it, again to reverse. `/api/events` and `/api/hunt` take `columns`, `sort` and `dir`. Restart Watchpost for this.

- Hunt and Events are one page, **Hunt**. It opens on the query search; the **Field filters** switch at the top right shows the former Events search and back. `#events` links still open the field filters. The **Events** menu entry is gone.

- The shipped auditd watches use the syscall form (`-F path=` or `-F dir=` with `-F perm=wa`, for b64 and b32) instead of `-w`, which auditd reports as slower. Paths and keys are unchanged. The installer now stops when only part of the rules loads. To get the new rules, download the agent bundle again and run `install.sh`.

### Added

- Linux host telemetry from auditd. The agent bundle now holds `99-watchpost.rules`, to edit before installing; `install.sh -audit` loads it and sends `audit.log`, and `-execve` also records commands. Each audit event becomes one event with an operation name such as `File Replaced`, the login and effective user, process, paths and raw records, with recognised secrets redacted before storage. New fields `category` and `operation`, also on auth and firewall events. No new detection rules. See [Linux host telemetry](docs/HOST-TELEMETRY.md).

- Two detection rules for new local Linux accounts. `local_account_created` (medium) fires when useradd creates an account that is not a service account. `privileged_account_creation` (high) fires when the account was created by a sudo `useradd` or `adduser` command. The two alerts open one incident. New scenarios: `account_creation`, `package_service_account` and `useradd_existing_account`. Both rules are added enabled at the next start.

- **Remove endpoint** on an endpoint's page deletes its events, alerts, learning and exceptions. The endpoint comes back as a new one if it sends logs again. See the reference, [Endpoints and learning mode](docs/REFERENCE.md#endpoints-and-learning-mode).
- Endpoints page with a learning mode. It lists every host that sends logs and what it sends. While an endpoint learns, its findings go to a learning pool instead of creating alerts. Afterwards Watchpost suggests exceptions from the pool and the logs, an admin accepts or adds them, removes what needs none, and marks the endpoint ready. That empties the pool, also of findings without a decision, and keeps the exceptions. Exceptions apply to one endpoint and one rule. See the reference, [Endpoints and learning mode](docs/REFERENCE.md#endpoints-and-learning-mode).

- Agent installers on the Admin page. A Linux bundle holds `shipper.py`, your CA certificate and an `install.sh` that asks for the API key and sets up the service. `-auth`, `-web`, `-firewall`, `-kernel` and `-egress` choose the logs. It installs and starts rsyslog when needed and checks that `auth.log` is written. `-egress` logs new outbound connections to public IPv4 addresses, and keeps doing so after a restart. `scripts/tls_gateway.py` receives agents over TLS.

- Run `./start.sh --demo` for an offline SSH investigation, or choose the Windows or firewall fixture. Source installs now provide `watchpost-demo` and `watchpost-serve`.

- Firewalls over syslog, part of the second item of #8. Syslog lines from pfSense/OPNsense (`filterlog`), FortiGate, Cisco ASA/FTD and Palo Alto (`TRAFFIC`) become `fw_deny` and `fw_allow` events with source, destination and port, and firewall admin and VPN logins become `auth_failure` and `auth_success`. Lines in other formats stay generic `syslog` events. The parsers follow the published log formats and are tested on synthetic lines, not on the devices. New sample: `samples/firewall_syslog.log`.

- Syslog can receive TLS 1.2+ streams with optional client certificates. See [Live ingestion](docs/LIVE_INGEST.md#syslog-over-tls).

- The [investigation graph](docs/screenshots/07-investigation-graph.jpg) connects alerts, incidents, and evidence entities. Open **Graph** to filter by type or severity and follow a node to its case or entity page. The authenticated snapshot is available at `GET /api/graph`.

- A forwarder for the Windows Event Collector service, the other half of agentless Windows collection in #8. `scripts/wec_forwarder.ps1` runs on a server that already collects forwarded events, which is the usual setup in a Windows domain, and posts its *ForwardedEvents* log to the ingest API. It keeps its position, retries without moving it, and reads the token from the environment or a file. **Experimental:** its logic is tested with PowerShell 7 on Linux against a stand-in for the event log; it has not been run on Windows. See [docs/LIVE_INGEST.md](docs/LIVE_INGEST.md#5-forwarder-for-a-windows-event-collector).

- Threat intelligence feeds, the sixth item of #8 (`watchpost/threat_intel.py`). Lists of hostile addresses and networks are imported by an admin or fetched from open feeds turned on by name in `SIEM_THREAT_FEEDS`: Spamhaus DROP, Emerging Threats, CINS Army, blocklist.de, IPsum, abuse.ch Feodo, Tor exits, and AlienVault OTX with the operator's own API key. Events are tagged on arrival and again when a feed changes (`threat` field, hunt `threat:*`), and an alert whose evidence is tagged is raised one severity level. Entries naming internal or over-broad networks are refused. No feed data is bundled and nothing is fetched unless configured; each feed is fetched at most once an hour. The OTX reader is tested against a stand-in, not against OTX. See the reference, [Threat intelligence](docs/REFERENCE.md#threat-intelligence).

- Stronger correlation, the fifth item of #8. Five correlation rules (`correlate.PATTERNS`) recognize multi-stage shapes across alerts: a scan then an attack from one source, a password attack then a suspicious login, a suspicious login then privilege escalation or data leaving, and logging impaired around other activity. They are written over ATT&CK tactics, allow up to 24 hours between stages, and require the same source address or account, never just the same host. Alerts that complete a rule are joined into one incident, which lists the rule and is raised to at least its severity. One behaviour change: an incident that completes a rule can now be more severe than before (a password attack followed by a suspicious login from the same source is critical). The demo dataset's incidents keep their membership; two of them now name a rule.

- Tiered retention, the fourth item of #8 (hot, warm and cold storage). Off by default. With `SIEM_RETENTION_HOT_DAYS` set, events older than that leave the database for one verified gzip file per arrival day (warm, still searchable a day at a time); `SIEM_RETENTION_WARM_DAYS` moves files to a cold directory, and `SIEM_RETENTION_TOTAL_DAYS` deletes them. Rows are deleted only after their file has been written, read back and recorded; alert evidence is never deleted; the hot period never drops below what the enabled rules read. File hashes go into a manifest and the audit log. See the reference, [Tiered retention](docs/REFERENCE.md#tiered-retention-hot-warm-cold).

- Response playbooks, the third item of #8 (orchestration). Every alert gets an ordered list of steps for its kind of alert (`watchpost/playbooks.py`, seven built-in playbooks). Context is gathered automatically, analysts check off the manual steps on the alert page, and response actions (block an address, disable an account, isolate a host) are sent as signed requests to a webhook the operator configures with `SIEM_PLAYBOOK_WEBHOOK_URL`. Watchpost carries out no action itself: nothing is sent without a webhook, synthetic alerts are never sent, a target must come from the alert's evidence, and every request needs an analyst and a reason and is audited. New reviewed setting `playbook_automation`. See the reference, [Response playbooks](docs/REFERENCE.md#response-playbooks).

- Agentless Windows collection, part of the second item of #8. `scripts/wef_collector.py` (standard library only) is a Windows Event Forwarding collector: Windows hosts push their event logs to it over HTTPS with their built-in forwarder, authenticated by certificates in both directions, and it posts them to the ingest API. It keeps a bookmark per host, acknowledges a batch only once Watchpost has stored it, and labels every record with the authenticated sender. **Experimental:** it follows Microsoft's protocol documents and is tested against a simulated sender; it has not been run against a Windows host. See [docs/LIVE_INGEST.md](docs/LIVE_INGEST.md#4-windows-event-forwarding-collector).

- CloudTrail collection with a read-only account, part of the second item of #8. `scripts/cloudtrail_collector.py` (standard library only) reads CloudTrail `LookupEvents` across regions and, through one assumed read-only role per account, across accounts, and posts the events to the ingest API. It needs only `cloudtrail:LookupEvents`, which `SecurityAudit` and `ReadOnlyAccess` include. Request signing matches AWS's published Signature Version 4 examples; the collector is tested against a local stand-in for the AWS APIs, not against an AWS account.

### Fixed

- Dual-stack syslog listeners accept IPv4 senders covered by IPv4 or mapped IPv6 allow-list entries and store the fallback host as dotted IPv4.

- A promoted saved search groups `user` with the ASCII fold the `user:` filter uses. `Alice`, `alice`, and `ALICE` stay one key. `ÉRIN` and `érin` stay two keys and no longer trip a threshold together. The finding key is the folded spelling. A host group stays the stored spelling, so `WEB01` and `web01` stay two groups.

- Viewer masking folds usernames on ASCII letters only. `Alice` and `alice` stay one pseudonym. `ÉRIN` and `érin` stay two, and a viewer named `érin` no longer sees `ÉRIN` in clear. The 10,000-name cap still counts those as two and still fails closed. Public addresses stay visible and internal addresses stay masked.

- With `SIEM_TRUST_PROXY=1`, the rate-limit client IP is the last entry of exactly one `X-Forwarded-For` header on a loopback connection. A second header is not used, so a client-supplied line cannot choose the key. A value that is not an address stays the peer address. One header `192.0.2.1, 203.0.113.7` still uses `203.0.113.7`.

- Asset host matching folds ASCII letters only, the same fold as entity hosts. An asset named `Érin-host` no longer matches events on `érin-host`, so one host does not take the other's criticality. `WEB01` still matches `web01`. Addresses stay the form already stored.

- Alert related timeline also matches the evidence host, case-insensitively for ASCII. An event on `web01` in the window is included when the evidence host is `WEB01`, even with a different user and source IP. `Érin-host` and `érin-host` stay apart. Source IP matches stay exact.

- Event search and hunt match `outcome` case-insensitively (ASCII). `outcome:failure` and `GET /api/events?outcome=Failure` return a row stored as `failure`. A prefix already folded ASCII. Grouping by outcome stays exact. The lookup uses `idx_events_outcome_nocase`.

- Event search and hunt match `source` case-insensitively (ASCII). `source:Demo` and `GET /api/events?source=demo` return a row stored as `demo`. A prefix already folded ASCII. Grouping by source stays exact. The lookup uses `idx_events_source_nocase`.

- A missing static file (404) and a non-GET on a static path (405) send `Cache-Control: no-store`. A static file that exists stays `no-cache`.

- Hunt and event search bind a complete IP in the form ingest stores, so `src_ip:2001:DB8::1` and `GET /api/events?ip=2001:DB8::1` match a row stored as `2001:db8::1`. A trailing `*` stays a text prefix. Anything that is neither a prefix nor one address is 400.

- Alert related timeline matches `user` case-insensitively (ASCII, like event search). Evidence stored as `Alice` includes events stored as `alice`. Source IP matches stay exact.

- Event search and hunt match `host` case-insensitively (ASCII, like the asset inventory). `WEB01` and `web01` are one host in `host=` and `host:`. Grouping by host stays exact. The lookup uses `idx_events_host_nocase`.

- Hunt `timechart` returns `note` when there are no rows or every bucket count is 0, naming the query and the span. The rows stay as they are. A chart with a count above 0 omits `note`.

- Hunt `stats`, `top`, and `timechart` group `user` case-insensitively, and `dc(user)` counts those spellings once. The group label is the lowercase account. Other fields still compare exactly.

- Alert and incident Markdown and PDF reports list each ATT&CK technique with its evidence level. Mapped means a rule names the technique and is not proof; only validated is a labeled scenario.

- Incident case Markdown lists each ATT&CK technique with its evidence level. Mapped means a rule names the technique and is not proof; only validated is a labeled scenario.

- Coverage detail: each mapped-only technique states why it is not validated. With the default rules, T1190 is probed but never exploited, T1595.001 sweeps one host rather than IP blocks, and T1048 is cloud storage reads with no exfiltration channel.

- Dashboard ATT&CK matrix: every catalog technique is drawn, empty tactics stay on the kill chain, and cells are colored by evidence level. A mapped technique is no longer painted as a gap, and Initial Access is no longer clipped at four rows.

- Sigma import: unquoted values with a leading zero, such as the keyboard layout ID `00000429`, stay text instead of becoming the number 429, so `contains` matches the full identifier. Found by comparing the parser with PyYAML on all 3,164 SigmaHQ rules; every rule now parses identically. (#67)

## 5.0.0 (2026-10-08)

PRs #21 to #35. The PR titles used 4.1 to 4.9 for these rounds; none of them was released under its own version.

### Detection content

- Rule backtesting in review: a proposed rule change is replayed over stored events (default 7 days, up to 100k events) and reported as kept / new / lost findings; losing a finding tied to an open alert needs `acknowledge_detection_loss`. Preview at `GET /api/rules/{id}/backtest`. (#21)
- Rule export and import as versioned JSON (tuning only, not detection logic); each imported change becomes a reviewed `rule_update` proposal. (#28)
- Sigma subset import: a stdlib parser and matcher for a subset of Sigma, added disabled through two-person review, and enabled only after a labeled sample passes. (#29)
- Log source health: per (source, host) cadence with learning / healthy / late / silent states, `GET /api/sources/health`, reviewed maintenance windows, and a new built-in rule, `log_source_silent` (T1562.006). (#31)
- Saved searches as detections: a filter-only hunt query promoted to a `search_<slug>` threshold rule, with the same review and labeled-sample gates as Sigma rules. Grouping by `user` is case-insensitive, matching the `user:` filter (fixed during review). (#33)

### Triage

- Triage metrics: `alerts.acknowledged_at` (schema 7), MTTA and MTTR per severity (mean, median, p90), SLA breach counts, and alert assignment (`POST /api/alerts/{id}/assign`). `GET /api/metrics/triage`. (#24)
- Entity risk breakdown shows each alert's base severity and the asset weight that raised it. (#26)

### Security

- TOTP second factor (RFC 6238, stdlib only), opt-in for analysts and admins, and session listing and revocation (schema 8). (#25)
- Viewer data masking, off by default: usernames and internal IPs are replaced with keyed pseudonyms in viewer responses, exports and the stream. (#34)
- Fix (found by automated security review of #21): rule proposals and rule-change approvals each ran a full backtest without a rate limit; they now draw on a per-account backtest quota. (#22)
- Fix (found by automated security review of #22): the shared quota had loosened the preview limit; previews are back to a burst of 6, and proposals and approvals use a separate bucket. (#23)
- Fix (found by automated security review of #25): parallel TOTP guesses could race past the lockout threshold; each attempt now checks and counts in one transaction. Wrong codes on `/api/auth/mfa/disable` now count toward the same lockout budget. (#27)
- Fix (found by automated security review of #29): a Sigma condition that repeated selections could compile a 63 KB rule to 8.2 MB; compiled detections are now capped at 2,000 values and 128 KB. (#30)
- Fix (found by automated security review of #34): masking now fails closed. Error messages, rule-export JSON and live streams opened before masking was turned on are masked for viewers, and past 10,000 distinct usernames a viewer gets a 503 instead of raw names. (#35)

### Hunting

- Hunt aggregations: one `| stats`, `| top` or `| timechart` stage after the filter, on whitelisted fields, with group and bucket caps. (#32)

### Platform

- ECS field mapping for export: `GET /api/events/{id}/ecs`. (#28)
- `__version__` is 5.0.0, so `/api/health` reports 5.0.0.
- `./run_tests.sh`: 569 tests and the 26-step smoke check pass.

## 4.0.0

Released with PR #20, which bumped `__version__` from 0.1.0 to 4.0.0 (the version had not moved through 2.0 to 3.1) and refreshed the README and API docs. Earlier changes, PR #20 and before, are described in the README's "What's new" sections and in the git history.
