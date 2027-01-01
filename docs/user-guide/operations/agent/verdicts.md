# Verdicts on findings

Say whether a finding was right. The reason you give is what the agent learns from.

## Resolve (analyst)

1. Open a finding on the **Findings** tab and choose **Resolve**.
2. Pick the verdict and say why.
3. Tick **Remember for similar activity** to keep a [memory](memory.md): the model is told your verdict when
   something matches later. Check the server, program, command, file and address first: they decide what counts
   as similar.

| Verdict | Use it when | Remembered by default |
| --- | --- | --- |
| True positive | It was real and unwanted | Yes |
| False positive | The agent was wrong | Yes |
| Expected | You caused it on purpose, such as a penetration test | No |

The finding moves to **Resolved**. It opens again, without its verdict, if it gains new events.

## Normal behaviour (analyst)

Choose **Normal behaviour** for something that should never be raised again. The pop-up shows what will be
hidden: every field left filled in must match (`*` matches any text). The agent drops matching activity itself,
so the model is not asked.

- It does not expire. Remove it on the **Memory** tab, or with **Reopen**.
- A threat-listed event is still raised.
- Keep it narrow. A blank **Server** means every server.
- A finding made only from alerts has nothing to recognise it by, so it has no such button.

A verdict on an agent finding does not change any Watchpost alert.
