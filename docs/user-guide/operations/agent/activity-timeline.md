# Activity timeline

The **Activity** tab (analyst) shows what the agent has been doing, newest first.

| Entry | Meaning |
| --- | --- |
| Check finished | Events read, open leads, model calls and findings posted |
| Raised a finding | Severity and title |
| Asked the model | Server, the model's rating and confidence, and its summary |
| Not raised: remembered | A [memory](memory.md) set to not raise it again |
| Not raised: exception | An agent exception or a Connections Whitelist entry |
| Not raised: already an alert | See [No duplicate alerts](no-duplicate-alerts.md) |
| Model error / Model not reachable | Ollama gave no usable answer |
| Finding refused | Watchpost would not accept the finding |
| Check failed / Started over | The run broke, or Watchpost's database was replaced |

Each dropped lead is listed once, not at every check.

The agent sends these lines with its run reports, so an entry can appear a little after it happened. The page
shows the newest 200 and Watchpost keeps 2,000. Suppression text from **Ignore known activity** is not listed.
