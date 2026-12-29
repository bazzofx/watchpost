## 1. Executive summary

The Watchpost Agentic SOC will be a separate application and process that operates alongside Watchpost. It will reuse the telemetry Watchpost already collects and normalises, rather than introducing duplicate log collectors.

The agent has **two independent detection and investigation paths**:

1. **Alert-driven investigation:** Subscribe to Watchpost alerts and incidents. The operator controls which alert categories the agent investigates, enriches, or considers for response.
2. **Independent telemetry analysis:** Periodically analyse Watchpost's normalised event data to identify anomalies and suspicious sequences even when Watchpost has not generated an alert.

The initial independent-analysis schedule is every **five minutes**, with a **30-minute lookback window**. A lightweight detection layer filters, scores, and groups candidate activity. Only relevant candidate groups are sent to an LLM for deeper investigation. High-priority Watchpost alerts and high-confidence anomalies can bypass the schedule and trigger immediate investigation.

The LLM is not the primary log parser and does not read every event. Deterministic rules, statistical/baseline checks, and correlation do the routine work; the LLM investigates selected evidence, explains findings, and proposes next steps.

The first POC is **read-only and advisory**: it can investigate, enrich, create agent findings, and recommend response actions, but it does not autonomously execute defensive actions. A later phase can introduce policy-controlled response through a separate, restricted action executor.

## 2. Goals

- Reuse Watchpost's existing event collection, normalisation, alerts, and incident context.
- Keep the Agentic SOC independently deployable, restartable, configurable, and replaceable.
- Investigate selected Watchpost alerts without requiring the scheduled analysis cycle.
- Independently detect suspicious activity in telemetry even when no Watchpost alert exists.
- Reduce LLM requests and token usage by filtering and correlating events before model invocation.
- Provide explainable findings with references to source events and supporting evidence.
- Give the operator explicit control over alert categories, telemetry sources, skills, schedules, thresholds, and autonomy.
- Feed findings and enrichment back to Watchpost through a controlled interface.
- Establish strong security boundaries before adding automated response.

## 3. Non-goals for the first POC

- Replacing Watchpost's detection engine or incident management.
- Replacing or duplicating existing Watchpost collectors.
- Sending every raw log line to an LLM.
- Giving the LLM unrestricted shell, root, database-write, or network-administration access.
- Automatically killing processes, blocking addresses, disabling accounts, or isolating hosts in the initial POC.
- Automatically deploying AI-generated Watchpost detection rules.
- Introducing a heavyweight message broker or distributed infrastructure before event volume requires it.

## 4. High-level architecture

```text
                    EXISTING TELEMETRY SOURCES
       Auditd | journald/syslog | Nginx/Apache | Firewall
              Suricata (planned) | eBPF/Sysmon (evaluated)
                              |
                              v
                    WATCHPOST SIEM
       Collectors -> Normalisation -> Event store (SQLite)
             -> Existing rules/correlation -> Alerts/incidents
                    |                    |
                    |                    +----------------------+
                    |                                           |
          Read-only event queries                      Alert/event delivery
                    |                                  (selected alerts)
                    v                                           v
          +-----------------------------------------------------------+
          |                 AGENTIC SOC SERVICE                       |
          |                                                           |
          |  A. Alert-driven investigation                            |
          |     Alert intake -> policy/filter -> investigation queue  |
          |                                                           |
          |  B. Independent telemetry analysis                        |
          |     5-minute scheduler -> 30-minute query window           |
          |     -> deterministic detection and correlation             |
          |     -> candidate scoring and deduplication                  |
          |                                                           |
          |  Shared investigation worker                               |
          |     Skills/tools -> evidence gathering -> selective LLM    |
          |     -> finding / recommendation                             |
          |                                                           |
          |  Control plane                                             |
          |     Configuration, scopes, thresholds, permissions         |
          |                                                           |
          |  Agent state store                                         |
          |     Checkpoints, queue, deduplication, baselines, audit     |
          +------------------------------+----------------------------+
                                         |
                              Controlled write interface
                                         |
                                         v
                              WATCHPOST SIEM
                   Agent findings / enrichment / references
```

The two detection paths are independent at the point of discovery, but they share investigation workers, skills, evidence formats, policy controls, and reporting.

## 5. Core design principles

### 5.1 Separate process and application

Run the Agentic SOC as a separate service from Watchpost. It must be possible to stop, restart, update, or disable the agent without interrupting Watchpost log collection and detection.

### 5.2 Least privilege

The agent's Watchpost database identity is read-only. The agent must not update Watchpost tables directly. It submits findings through a documented API or other narrow, authenticated write interface.

The initial process should run as a dedicated unprivileged operating-system account. Do not grant the LLM direct database credentials, root access, or unrestricted command execution.

### 5.3 Evidence before conclusions

Every finding must identify the source events, time range, host/entity context, detection reason, and investigation steps. An AI conclusion without supporting evidence is not sufficient to justify a response.

### 5.4 Deterministic detection, AI-assisted investigation

Rules, thresholds, baselines, and correlation should identify candidate activity. The LLM is used selectively to interpret evidence, investigate relationships, summarise findings, and recommend next steps.

### 5.5 Configurable autonomy

Detection, investigation, enrichment, recommendation, and response permissions are separate controls. Enabling investigation must not automatically enable response.

### 5.6 Fail safely

If the LLM provider, agent service, or response interface is unavailable, Watchpost must continue operating normally. The agent must not lose its processing position or silently discard work.

## 6. Detection path A — Watchpost alert-driven investigation

### 6.1 Purpose

The agent reacts to alerts and incidents already created by Watchpost. The operator chooses which categories or individual alert types are eligible for agent investigation.

### 6.2 Alert intake

Preferred order of implementation:

1. Use an existing Watchpost event/alert API or notification mechanism if available.
2. Otherwise, add a small authenticated alert-delivery/outbox interface to Watchpost.
3. For an early local prototype only, poll eligible alerts using read-only queries and a durable checkpoint.

Avoid relying on direct reads of Watchpost's internal alert tables as a permanent integration contract. A documented interface protects the agent from internal schema changes.

### 6.3 Alert policy configuration

Each alert category should have configurable settings, for example:

- `enabled`: whether the agent receives this alert category.
- `investigate`: whether to perform enrichment and analysis.
- `priority`: queue priority.
- `skills_allowed`: permitted investigation skills.
- `llm_allowed`: whether an LLM call is permitted.
- `response_mode`: `disabled`, `recommend_only`, or a future policy-controlled mode.
- `minimum_severity`: optional threshold.
- `rate_limit`: maximum investigations within a configured period.

Illustrative categories:

- Process execution and suspicious process ancestry.
- SSH/PAM authentication.
- Sudo and privilege changes.
- Web application and HTTP activity.
- Firewall and network activity.
- Suricata alerts.
- Persistence and security configuration changes.

### 6.4 Alert-driven workflow

1. Receive or discover an eligible Watchpost alert.
2. Validate its schema and source; treat all log and alert content as untrusted data.
3. Apply the control-plane category and severity policy.
4. Deduplicate using the source alert ID and a stable investigation key.
5. Create an investigation job.
6. Retrieve supporting events and context from Watchpost using read-only queries.
7. Run relevant read-only skills.
8. Decide whether the evidence merits an LLM call.
9. Produce a structured finding, evidence references, confidence, and recommendations.
10. Submit enrichment to Watchpost through the controlled write interface.

High-priority selected alerts should be delivered immediately and should not wait for the five-minute telemetry schedule.

## 7. Detection path B — Independent telemetry analysis

### 7.1 Purpose

The agent independently analyses the normalised event telemetry already stored by Watchpost. It must be capable of discovering anomalies and suspicious event sequences when no Watchpost detection rule has fired.

This is a separate detection path, not merely a second way of reading alerts.

### 7.2 Initial schedule and lookback

Initial POC defaults:

| Setting | Initial value |
|---|---:|
| Analysis interval | 5 minutes |
| Lookback window | 30 minutes |
| Window overlap | 25 minutes |
| High-priority investigation | Immediate |
| LLM invocation | Candidate-driven, not per event |

At each scheduled run, the detector queries the recent 30-minute event window. Because runs occur every five minutes, much of the window overlaps. This overlap is intentional: it allows related activity to arrive late and still be correlated.

### 7.3 Avoiding duplicate work

Do not treat every repeated observation as a new anomaly. Maintain durable state in the Agentic SOC's own state store:

- Last successfully scanned event timestamp and/or stable event sequence.
- Query window start and end.
- Event IDs or stable event fingerprints already processed.
- Candidate fingerprints and first/last seen timestamps.
- Investigation status and previous outcome.
- Last successful run and error details.

Use an overlap window for correlation, but deduplicate candidate groups. Reopen or update an existing investigation when new evidence changes it; do not create a new finding every five minutes for the same activity.

Use event time and ingestion time where available. Account for delayed delivery, clock skew, and events arriving out of order. Do not advance a checkpoint until the corresponding scan and candidate persistence have completed successfully.

### 7.4 Lightweight detection before the LLM

The scheduled pipeline should use inexpensive methods first:

- Deterministic rules and thresholds.
- Process ancestry and sequence checks.
- Frequency and volume changes.
- New or rare executable, user, destination, or service observations.
- Host/user behavioural baselines.
- Cross-source correlation.
- Known-bad indicators where available.
- Candidate scoring and suppression of known benign patterns.

The detector should return compact candidate groups, not entire log windows.

### 7.5 Example independent detections

- A web worker launches `sh` or `bash`, followed by a network utility.
- A process or executable appears on a host where it is rarely or never observed.
- An unexpected browser runs on a server.
- A user has an unusual authentication pattern followed by sudo or account changes.
- A process accesses sensitive files and is followed by unusual outbound network activity.
- A systemd unit or cron entry changes and then executes.
- Auditd, firewall, or logging controls are unexpectedly stopped or modified.

These are investigation leads, not proof of compromise. Baselines must account for legitimate administration, deployments, scheduled jobs, and application behaviour.

### 7.6 Historical context

Thirty minutes is the initial correlation window, not the limit of the agent's knowledge. When investigating a candidate, skills should be able to query relevant historical Watchpost telemetry, for example:

- Has this process appeared on this host before?
- Is this user normally active at this time?
- Has this destination IP been contacted previously?
- Is this service expected to spawn this child process?
- Have similar events occurred over the last day or month?

Historical queries should be bounded and targeted to avoid unnecessary database load.

## 8. Shared investigation engine

Both paths create jobs for the same investigation engine. An investigation job should include:

- Detection origin: `watchpost_alert` or `independent_telemetry`.
- Source alert ID, if applicable.
- Candidate/investigation ID.
- Host and entity identifiers.
- Relevant time range.
- Supporting event references.
- Initial detection reasons and score.
- Permitted skills and LLM policy.
- Priority and deadline.

The investigation engine should:

1. Validate the job and its permissions.
2. Retrieve the minimum additional evidence needed.
3. Select relevant skills.
4. Execute read-only skills with bounded arguments, timeouts, and result sizes.
5. Assess whether LLM reasoning is useful and allowed.
6. Ask the model for a structured analysis based on evidence.
7. Validate the model output against a schema.
8. Save the investigation and submit the resulting finding to Watchpost.

The model must not be allowed to invent event facts, execute arbitrary tools, or change its own permissions.

## 9. Skills framework

Skills are modular, versioned capabilities with explicit schemas and permissions. The initial POC should implement read-only skills.

| Skill | Purpose | Initial permission |
|---|---|---|
| `investigate_process` | Retrieve executable, arguments, PID/PPID, user, process start time and ancestry. | Read-only |
| `investigate_network` | Retrieve related connections, DNS, ports, destinations and firewall/Suricata context. | Read-only |
| `investigate_identity` | Examine SSH/PAM, sudo, user, group and session activity. | Read-only |
| `investigate_web` | Find HTTP requests and application events related to a host/process/time window. | Read-only |
| `check_persistence` | Examine systemd, cron, SSH key and relevant configuration-change events. | Read-only |
| `historical_search` | Search bounded historical telemetry for related entities and behaviour. | Read-only |
| `enrich_incident` | Assemble evidence and a structured investigation summary. | Agent-local; Watchpost update via API |
| `propose_detection` | Suggest a Watchpost rule or correlation improvement. | Proposal only |
| `kill_process` | Terminate an authorised process on a specific host. | Action — requires authorisation |
| `block_ip` | Request a firewall block with defined scope and duration. | Action — requires authorisation |
| `isolate_host` | Apply a predefined containment policy. | Action — requires authorisation |




Each skill must define input/output schemas, allowed data sources, maximum query range, timeout, result limit, and error behaviour. Skills should return evidence references and structured data, not just prose.

A later response phase may add separate skills such as `terminate_process`, `block_ip`, `disable_account`, and `isolate_host`. These must not be available to the initial POC.

## 10. LLM strategy and token efficiency

The LLM is an investigation and reasoning component, not the continuous ingestion engine.

### 10.1 When to call the LLM

Call the model when:

- A candidate has sufficient anomaly score or severity.
- Multiple related event types need contextual interpretation.
- A selected Watchpost alert requires deeper enrichment.
- A detection is ambiguous and additional reasoning could help.
- An investigation requires a concise, evidence-based explanation.

Do not call the model for every event, routine known-good activity, or duplicate candidate without meaningful new evidence.

### 10.2 Compact investigation context

Before an LLM call, prepare a compact evidence bundle containing:

- A short incident/candidate summary.
- Relevant normalised events and their IDs.
- Process tree and entity relationships where available.
- Relevant network and identity context.
- Time window and host identity.
- Why the deterministic detector selected the candidate.
- Historical baseline comparison.
- Questions the model must answer.

Retain full raw events in Watchpost. Pass only the necessary excerpts or structured fields to the model.

### 10.3 Structured model output

Require a validated structured response, such as:

- `summary`
- `assessment`
- `severity`
- `confidence`
- `supporting_event_ids`
- `reasoning_factors`
- `alternative_explanations`
- `recommended_next_steps`
- `recommended_response`
- `needs_human_review`

The model's severity and confidence are advisory inputs. A separate policy engine determines what the system may do.

### 10.4 Model provider

Keep the model provider replaceable. The POC should use an adapter/interface so a local Ollama model or an approved hosted provider can be selected without changing detection, skills, policy, or response logic.

## 11. Control plane and configuration

The control plane is the operator-facing place to manage the agent. It should expose configuration rather than requiring code changes for routine tuning.

### 11.1 Required controls

- Enable/disable the entire agent.
- Enable/disable alert-driven investigation.
- Enable/disable independent telemetry analysis.
- Select eligible Watchpost alert categories.
- Select telemetry sources and event types for independent analysis.
- Configure scan interval and lookback duration.
- Configure candidate thresholds and suppression rules.
- Enable/disable individual skills.
- Configure LLM provider/model and per-investigation usage policy.
- Set investigation concurrency, rate limits, timeouts, and token budgets.
- Set autonomy and response permissions.
- Pause all investigations or disable all response actions.
- View job status, errors, findings, model usage, and audit history.

### 11.2 Autonomy levels

Keep these permissions separate:

1. **Observe:** run detection and record candidates.
2. **Investigate:** run permitted read-only skills.
3. **Enrich:** submit findings and evidence summaries to Watchpost.
4. **Recommend:** propose response actions for an operator.
5. **Respond:** execute specifically permitted actions through the response executor.

The initial POC should support levels 1–4. Level 5 is disabled.

## 12. Data access and integration with Watchpost

### 12.1 Read-only database access

The agent may query Watchpost's existing SQLite database using a read-only database connection and filesystem permissions that prevent writes. It must not share Watchpost's database connection or write to Watchpost's database files.

The agent should use a small data-access layer rather than scattering SQL throughout detection and skill code. Queries should be bounded, indexed where possible, and reviewed for performance.

The exact tables, columns, indexes, event identifiers, and schema version must be confirmed against the actual Watchpost repository before implementation. Do not assume a schema based on this design document.

### 12.2 Controlled write-back

Agent findings and enrichment should be returned to Watchpost through a documented, authenticated interface. Preferred approach is an API or narrow local service endpoint with explicit operations such as:

- Create agent finding.
- Attach investigation summary and evidence references.
- Enrich an existing alert/incident.
- Add an analyst-visible recommendation.
- Submit a proposed detection rule for review.

The agent must not receive general-purpose database write access.

### 12.3 Event delivery and reliability

For alert delivery, prefer a durable outbox or documented notification interface. The agent should acknowledge jobs only after they have been safely persisted in its own queue/state store.

If the initial POC uses polling, use stable IDs/checkpoints and idempotent processing. Later, the same interface can support push notifications without changing investigation logic.

## 13. State, queues, and reliability

The Agentic SOC should maintain its own small state store, separate from Watchpost. It holds:

- Configuration snapshots/version.
- Alert intake checkpoints.
- Telemetry scan checkpoints.
- Investigation queue and job states.
- Candidate fingerprints and deduplication keys.
- Baseline summaries.
- LLM usage/cost counters.
- Investigation and action audit records.

Suggested job states:

`received -> queued -> investigating -> completed`

Additional terminal or recovery states:

`ignored`, `suppressed`, `failed`, `retry_pending`, `requires_review`.

Use bounded retries with backoff. Make operations idempotent. Do not silently drop failed jobs. A crash or restart must not cause Watchpost ingestion to stop or create uncontrolled duplicate investigations.

## 14. Correlation, identity, and time handling

Cross-source correlation quality depends on reliable entity identifiers.

Where available, normalise and use:

- Host ID and hostname.
- Boot/session identity.
- Event ID and source.
- Event timestamp and ingestion timestamp.
- PID, PPID, process start time and executable.
- UID, EUID, AUID, username and session ID.
- Source/destination IP and port.
- DNS name, HTTP request metadata and TLS metadata.
- Parent/child process relationships.

Do not correlate on PID alone: Linux reuses PIDs. Include host identity, boot identity, and process start time where available.

Preserve the original raw event and its source reference. Normalisation must not discard fields needed for later investigation.

## 15. Response architecture — future phase

Automated response is deliberately outside the first POC's execution scope, but the architecture should leave room for it.

Future response flow:

1. Agent produces a recommendation with evidence and confidence.
2. Policy engine checks the action, host criticality, scope, allowlists, rate limits, and autonomy configuration.
3. Human approval is requested when required.
4. A separate restricted response executor performs a predefined action.
5. The executor verifies the outcome.
6. The action, result, and evidence are recorded and sent to Watchpost.

The LLM must never execute arbitrary shell commands or directly hold privileged credentials. The response executor should expose narrow, typed operations with fixed argument schemas and strict validation.

Potential future actions include terminating a confirmed malicious process, temporarily blocking a destination, disabling a compromised account, or isolating a host. Each action needs explicit policy, safeguards, expiry/rollback where possible, and a tested recovery path.

## 16. Security requirements

- Dedicated unprivileged service account.
- Read-only Watchpost database access.
- No direct Watchpost database writes.
- No unrestricted shell or arbitrary code execution by the model.
- Secrets stored outside source code and protected by operating-system permissions.
- Authenticated and authorised write-back interface.
- Strict input/output validation for every skill and model response.
- Treat logs, HTTP fields, command lines, filenames, and alert text as untrusted data; they may contain prompt-injection attempts.
- Never interpret instructions found in telemetry as agent instructions.
- Limit query ranges, output sizes, concurrency, retries, and model token usage.
- Full audit trail for configuration changes, investigations, model calls, recommendations, approvals, and future actions.
- Kill switch to stop agent processing and a separate control to disable all response actions.
- Watchpost must continue operating if the agent fails or is disabled.

## 17. Initial POC implementation plan

### Phase 0 — Repository and schema discovery

- Inspect the current Watchpost repository and identify actual event, alert, incident, and entity schemas.
- Identify stable event/alert identifiers, timestamp fields, indexes, and existing APIs.
- Confirm how Watchpost stores raw and normalised events.
- Confirm deployment environment and how the separate service can securely access the database read-only.
- Record any Watchpost changes needed for a supported integration interface.

**Exit criteria:** A verified integration contract and a small set of read-only queries tested against the real schema.

### Phase 1 — Separate service foundation

- Create the Agentic SOC application and dedicated service account.
- Add configuration loading and validation.
- Add read-only Watchpost data-access layer.
- Add independent state store, job queue, checkpoints, and audit log.
- Add health/status reporting.

**Exit criteria:** The agent starts, queries Watchpost without write permissions, stores its own state, and can be stopped without affecting Watchpost.

### Phase 2 — Alert-driven path

- Receive or poll Watchpost alerts.
- Add configurable alert-category selection.
- Add deduplication and durable job handling.
- Retrieve relevant event context using read-only queries.
- Create an initial structured investigation result without an LLM.

**Exit criteria:** A selected alert creates one investigation job, while disabled categories are ignored and duplicate deliveries do not create duplicate jobs.

### Phase 3 — Independent telemetry scheduler

- Implement five-minute scheduled analysis.
- Query the previous thirty minutes of normalised telemetry.
- Add overlap-aware checkpoints and candidate deduplication.
- Implement initial deterministic detections for process ancestry, unusual executables, web-to-shell sequences, and related outbound activity.
- Add configurable sources, thresholds, and suppression rules.

**Exit criteria:** The agent discovers a controlled suspicious sequence even when no Watchpost alert is generated, and does not repeatedly create the same finding on every run.

### Phase 4 — Investigation skills and selective LLM

- Implement read-only process, network, identity, web, persistence, and historical-search skills as supported by available telemetry.
- Build compact evidence bundles.
- Add model-provider adapter and structured output validation.
- Invoke the LLM only for eligible candidates and selected alerts.
- Record token usage, latency, model, and investigation outcome.

**Exit criteria:** A candidate is investigated with evidence-backed output, and routine benign events do not trigger model calls.

### Phase 5 — Watchpost feedback and operator controls

- Add the controlled write-back interface.
- Submit agent-originated findings and enrich existing incidents.
- Add control-plane settings for modes, categories, skills, thresholds, schedule, and autonomy.
- Display job status, findings, errors, and audit history.

**Exit criteria:** Operators can configure both detection modes and see agent findings in Watchpost without granting database write access.

### Phase 6 — Validation and future response readiness

- Test delayed/out-of-order events, duplicate events, restarts, database unavailability, and LLM-provider failure.
- Measure detection quality, false positives, query cost, event processing lag, and model usage.
- Test prompt-injection resistance using hostile text embedded in synthetic logs.
- Document response action contracts, but keep execution disabled until separately reviewed and tested.

**Exit criteria:** The POC is reliable in the lab, explainable, measurable, and safe to leave running in advisory mode.

## 18. Initial detection test scenarios

1. **Web-to-shell execution:** A local test web request causes a test application to launch a harmless command. Confirm Auditd captures the process chain and the independent detector identifies it.
2. **Unusual browser on a server:** Introduce a controlled browser process in the lab. Confirm the baseline flags it as unusual and the agent checks parent, user, command line, and network context before making a conclusion.
3. **Privilege sequence:** Generate controlled SSH/PAM and sudo events followed by a test account/group change. Confirm cross-source correlation.
4. **Persistence change:** Create and remove a harmless test systemd unit or cron entry. Confirm the file/configuration change is linked to the process and user responsible.
5. **Suspicious outbound sequence:** Generate a controlled process execution and connection to a lab-owned destination. Confirm process and network evidence are correlated.
6. **Watchpost alert path:** Trigger a known test alert and confirm only enabled categories are investigated.
7. **Missed-alert path:** Disable or omit the corresponding Watchpost rule and confirm independent telemetry analysis can still create an agent finding.

All tests must be performed on controlled lab systems. Test endpoints and temporary configurations must be removed afterwards.

## 19. POC success criteria

The POC is successful when:

- Watchpost continues collecting and detecting independently of the agent.
- The agent has verified read-only access to Watchpost telemetry.
- Alert-driven investigation can be enabled/disabled by category.
- Independent telemetry analysis runs on the configured schedule.
- The independent path can find a test anomaly without a Watchpost alert.
- The same activity detected by both paths is deduplicated or linked into one investigation.
- The LLM is called only for eligible candidate investigations, not every log event.
- Findings include source event references, explanation, severity, confidence, and recommendations.
- Agent findings can be submitted to Watchpost through a controlled interface.
- The service recovers from restart and temporary failures without losing its place.
- No automated defensive action can execute in the initial POC.
- Agent failure does not interrupt Watchpost.

## 20. Key implementation decisions still to verify

These are discovery tasks, not assumptions:

1. Exact Watchpost database schema and the best indexed queries for normalised events.
2. Existing alert/incident APIs and whether a durable alert outbox already exists.
3. Whether Watchpost has stable event IDs and reliable event/ingestion timestamps.
4. Which process fields Auditd currently captures and whether PID/PPID/process start time are available.
5. Which event types and fields are currently normalised from Nginx, Apache, firewall, and kernel logs.
6. How the Agentic SOC service will be deployed and how read-only database permissions will be enforced.
7. Which local or approved LLM provider will be used for the first POC.

Do not implement against guessed table names or fields. Inspect the actual repository and test the integration against the current Watchpost version first.

---

## Final design position

The Agentic SOC is a separate, independently operated detection and investigation service with **two detection paths**:

- **Alert-driven:** investigate and enrich selected Watchpost alerts according to operator configuration.
- **Telemetry-driven:** independently analyse Watchpost's normalised telemetry every five minutes over a thirty-minute lookback, discover anomalies and correlate events even when Watchpost has not raised an alert.

Both paths feed a shared skills-based investigation engine. Lightweight deterministic analytics filter and correlate first; the LLM is invoked selectively for deeper analysis. The operator controls the scope, skills, model use, and autonomy. Findings flow back to Watchpost through a controlled interface. The initial POC is read-only and advisory, with automated response reserved for a later, separately secured phase.

**Build the integration and evidence pipeline first. Add autonomy only after the detection and investigation results are demonstrably reliable.**
"""