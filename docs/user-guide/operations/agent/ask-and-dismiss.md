# Ask why, and dismiss

On the **Agent** page's **Today** tab, click an item. A panel slides in from the right with:

- why it was raised;
- the rows that were counted (the newest 25, with the total);
- a chat with the agent about them.

The answers come from your local Ollama, using the model set on the **Settings** tab. Watchpost asks it directly,
so `watchpost-agent` does not need to be running. The model only reads; it changes nothing, and it can be wrong,
so check the rows. The conversation is kept until you reload the page. If Ollama is somewhere else, set
`SIEM_OLLAMA_URL` (https unless it is on this machine).

**Dismiss** hides an item for everyone until something new joins it (a new event, alert or host), or for 7 days.
Dismissed items are listed under **Dismissed** at the bottom, with **Restore**. Dismissing changes no alert, event
or rule. Analysts and admins can ask and dismiss.
