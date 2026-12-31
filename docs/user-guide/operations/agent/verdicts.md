# Verdicts on findings

Say whether a finding was right. The reason you give is what the agent learns from.

## Using it (analyst)

1. Open a finding on the **Findings** tab and choose **Give a verdict**.
2. Pick the verdict and say why.
3. Leave **Remember for similar activity** ticked to keep a [memory](memory.md). Check the server, program,
   command and address first: they decide what counts as similar.
4. Optionally tick **Don't raise this again for 30 days** (false positive and benign only).

| Verdict | Use it when | The finding becomes |
| --- | --- | --- |
| True positive | It was real and unwanted | Resolved |
| False positive | The agent was wrong | Dismissed |
| Benign (expected) | It happened, and it is normal | Dismissed |

- A new verdict replaces the earlier one and its memory.
- **Reopen** removes the verdict and the memory made from it.
- A resolved finding that gains new events reopens without its verdict. The memory stays.

Acknowledge, Resolve and Dismiss still work and teach the agent nothing. A verdict on an agent finding does not
change any Watchpost alert.
