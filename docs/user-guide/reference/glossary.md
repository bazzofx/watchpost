# Glossary

Terms used across the Watchpost console and this user guide.

## Core objects

**Event**
A single normalized record that Watchpost stores. It has fields like
`ts`, `source`, `host`, `event_type`, `outcome`, `severity`, `user`,
`src_ip`, `dest_ip`, `message`, and `raw` (the original input, with secrets
redacted). An event is real (`synthetic=0`) or synthetic (`synthetic=1`).

**Alert**
The result of a detection rule firing. It groups the matching events — its
**evidence** — behind a single finding, and carries a severity and a status.

**Incident**
A correlated group of related alerts (their evidence shares a source IP,
account or host within a time window). An incident shows the ATT&CK kill
chain and can be escalated when it spans three or more tactics.

**Entity**
An account (`user`), source IP (`src_ip`) or host that appears in events.
Each entity has a transparent risk score.

**Finding**
One group of matching events produced by a rule, before it becomes an alert.
Used in detection, the noise lab and backtests.

## Statuses and verdicts

**Open / Investigating / Resolved**
The three alert/incident statuses. "Active" means open or investigating.

**Verdict (disposition)**
The decision you record when resolving an alert: `true_positive`,
`false_positive` or `benign`. It feeds rule performance tracking.

**Acknowledgement**
The first time an alert leaves "open" (Start investigating, or resolving
straight from open). It is set once and never overwritten.

## Detection vocabulary

**Rule**
An explainable detection function over events. Built-in rules ship with the
product; Sigma rules and promoted searches add your own.

**Change request**
A proposed change (rule change, tuning exception, suppression window, Sigma
import, promoted search, asset edit, or security setting) that an admin
must approve before it applies.

**Backtest**
A replay of a proposed rule-parameter change over stored events, reporting
kept / new / lost findings.

**Tuning exception**
An reviewed allowlist that skips findings of one rule for one group key until
it expires.

**Suppression window**
A reviewed pause of all findings of one rule between explicit start and end.

**Labeled sample**
The malicious + benign events an imported rule carries; the rule can be
enabled only while its sample passes.

**Noise lab**
Where each rule is run in isolation against benign look-alike scenarios to
show recall and precision.

**ATT&CK**
The MITRE ATT&CK framework of adversary techniques/tactics. Watchpost maps
rules to a small static catalog and grades each technique's evidence level
(Validated / Mapped only / Disabled / Gap).

## Threat-intelligence and retention

**Threat feed**
A named list of hostile addresses/networks. Tagged events carry a `threat`
value and tagged alerts are raised one severity level.

**Tiered retention**
Optional hot / warm / cold storage: hot events in the database, warm and cold
events in verified daily archive files.

## Host telemetry (auditd)

(Defined in detail in [`../../../GLOSSARY.md`](../../../GLOSSARY.md).)

**Audit event** — one operation on a server, reported by auditd under one ID.
**Audit log** — Watchpost's own record of what users and admins did.
**Effective user** — the account an operation ran as (e.g. `root` after sudo).
**Category** — the security classification of an event, separate from its event
type.
