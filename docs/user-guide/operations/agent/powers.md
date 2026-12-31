# Powers

The **Powers** tab on the **Agent** page (admin) is where you choose what the agent watches the logs for.

## Using it

Tick the powers you want and press **Save powers**. The agent applies the change at its next check, without a
restart. All are ticked at first.

| Power | Watches for |
| --- | --- |
| Service account or server starting a shell | A shell or network tool started by a service account or a web or database server |
| Suspicious command lines | Downloads piped to a shell, reverse shells, removed logs, auditing or the firewall turned off |
| Program never seen on the host before | A new program or `sudo` command |
| Failed logins, then access or a change | Repeated failures, then a success or a privilege or account change |
| Persistence and security configuration changes | Accounts, SSH, scheduled tasks, services, security settings, firewall, kernel modules |
| New outbound destination after a tool ran | A first-time destination just after a network tool or a program in `/tmp` |

Scores and grouping are described in [What it looks for](../agent.md#what-it-looks-for).

## Limits

- Powers run only while **Agent on** and **Review the logs on a schedule** are ticked in **Settings**. The tab
  says so when one is off.
- Unticking a power stops new leads from it. Findings already on the page stay.
- Powers do not change Watchpost's own rules or alerts.
- Older pages and the API call them detectors.
