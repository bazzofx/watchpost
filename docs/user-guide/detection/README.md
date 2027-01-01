# Detection

This section explains how Watchpost detects attacks and how you review, tune
and test detections.

| Guide | What it covers |
| --- | --- |
| [Rules & review](rules-and-review.md) | Built-in rules, how changes are reviewed, and the change requests queue. |
| [Noise lab](noise-lab.md) | How the rules perform against benign look-alike scenarios. |
| [Runtime detection](runtime-detection.md) | Falco-inspired rules on Linux auditd and Docker events (Runtime and Dockers tabs). |
| [Coverage](coverage.md) | MITRE ATT&CK technique grading. |
| [Importing detections](importing-detections.md) | Sigma rules and saved searches promoted to threshold rules. |

## The core idea: changes need two people

Watchpost is transparent, not a black box. Rule changes, tuning exceptions,
suppression windows, security settings and most asset edits all become
**change requests**. The proposal is tested against labeled scenarios (and, for
rule-parameter changes, backtested on your stored events). A **different
admin** must approve it before it takes effect. Everything is written to the
audit log.
