# Analyze with AI (process log exclusions)

## What changed

- On an endpoint, **Process Log Exclusion → Learning Pool → Discovered processes** has **Analyze with AI** to the
  right of the **Candidate**, **Review** and **Keep** tabs.
- Tick commands in any of the three tabs and press it. The local Ollama model gives each one
  **AI: N% safe to exclude** and a one-sentence reason.
- It looks at the actual arguments: a checksum, disk or database health check rates high; a download, a read of
  password hashes or a change to the system rates low.
- It is advice only. Nothing is excluded until an admin approves it.
- Rows can be ticked after learning has ended too.

## Limits

- The model can be wrong, and command lines are log data an attacker can write.
- Ratings are not saved: they last until the page is reloaded.
- Eight commands go to the model at a time.
- It uses the model in the agent's settings; switching the model off there disables it.

## Where

`watchpost/process_ai.py`, `POST /api/endpoints/process/analyze`, `static/app/views/endpoints/process.js`.
Restart Watchpost, then refresh the browser.
