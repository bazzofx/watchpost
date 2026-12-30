# First Steps

A short, guided walkthrough of Watchpost in about five minutes. It assumes you
have a running instance and can sign in (see [Quick start](quick-start.md) and
[Sign in and roles](sign-in-and-roles.md)). It uses the bundled synthetic demo
data.

By the end you will have: loaded data, read the dashboard, opened an alert,
seen how alerts become incidents, and resolved an alert.

---

## 1. Sign in and open the dashboard

1. Open the console and sign in as `admin` (or your analyst account).
2. You land on the **Dashboard** (`#dashboard`). If the database is empty you
   will see a single card instead of the panels.

## 2. Load demo data

> **Admin only.** Loading the demo dataset is an admin action. If you signed in
> as an analyst, skip to step 3 and instead ingest a sample file from
> **Ingest**, or ask an admin to load the demo data.

1. From the left rail, open **Administration → Admin** (the cog).
2. Find the **Demo data** card.
3. Press **Load demo data**. Watchpost loads a week of synthetic office
   activity and the labeled attack scenarios, dated on the latest weekday.
   The source of demo events is filtered by `source:demo:*`.

If Watchpost says a copy is already loaded, press **Load demo data** again and
confirm **Load another copy?** to replace it.

## 3. Read the dashboard

Go back to **Dashboard**. The panels now show:

- **Investigation map** — where attacking addresses come from (synthetic geo
  only; see [Dashboard](../monitor/dashboard.md)).
- **Live event stream** — events as they arrive. Press **Pause** to stop the
  drip.
- **Alerts over time**, **Top attacker IPs**, **Top rules**, **Incident board**
  and **Riskiest entities**.
- **MITRE ATT&CK coverage** — the technique matrix, graded
  Validated / Mapped only / Disabled / Gap.

The status strip at the top shows **Open**, **Critical**, **Incidents** and
**Stored** counts live.

## 4. Open an alert

1. Click **Alerts** in the **Investigate** group (or the **Open alert queue**
   link just under the toolbar on the dashboard).
2. The queue is filtered by default to **open critical and high** alerts.
3. Click any row (or press `j` / `k` to move and `Enter` to open).
4. On the alert page read:
   - **Why this fired** — the rule's own explanation.
   - **Evidence** — the events that triggered the rule.
   - **Related timeline** — the surrounding half-hour of events.

To start working it, press **Start investigating** (analyst/admin). Add a note
in the **Notes** card.

## 5. See an incident

1. Click **Incidents** in the **Investigate** group.
2. The board shows Open / Investigating / Resolved columns. Click a card.
3. An incident page shows the **kill chain** (which ATT&CK tactics fired), the
   **Alert timeline**, **Evidence** and **Assets involved**.
4. From here you can download **Report (PDF)**, **Report (Markdown)**, or the
   **Case timeline (JSON / Markdown)**.

## 6. Resolve an alert

1. Return to an alert page.
2. Press **Resolve…** (or press `r`).
3. Choose a **Verdict**:
   - **True positive** — real malicious activity.
   - **False positive** — the rule fired on legitimate activity.
   - **Benign** — real but expected / authorized.
4. Optionally add a **Resolution note**, then press **Resolve**.

The verdict feeds the rule performance tracking you will see under
**Detection**.

## 7. Next

Now that you know the loop, explore:

- [Hunting](../investigate/hunt.md) to search events yourself.
- [Detection: Rules & review](../detection/rules-and-review.md) to see how rules work.
- [Operations: Endpoints](../operations/endpoints.md) for machines that send logs.
