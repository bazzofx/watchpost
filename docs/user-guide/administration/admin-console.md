# Admin Console

**Overview**

The **Admin** view (`#admin`, **Administration → Admin**) is where an
administrator configures Watchpost: demo data, the attack storyline, the asset
inventory, API tokens, agent installers, sign-in sessions, threat intelligence,
retention and the audit log.

**Purpose**

Everything that changes how the system runs — data to load, what is important,
who can integrate, and what is kept — lives here. Only **admin** accounts can
open it (analysts and viewers are redirected away).

**How to access**

Open **Admin** in the **Administration** group of the side rail.

> Several advanced topics mentioned here (threat intelligence feeds, tiered
> retention, agent installers, the globe settings on the **UI** tab) are covered in
> the technical reference ([`../../REFERENCE.md`](../../REFERENCE.md)) and
> [`../../LIVE_INGEST.md`](../../LIVE_INGEST.md). The summaries below describe
> what the UI actually shows.

## Colour theme

Open the **UI** tab, pick **Jet black (default)** or **Teal** under **Colour theme**, and press **Save**. Teal
uses the Graph page's colours across the console. The choice applies to every user and to the sign-in page; others
see it the next time they load the console.

## Demo data

- Find the **Demo data** card.
- Press **Load demo data** to load a week of synthetic office activity and the
  labeled attack scenarios (dated on the latest weekday; filter by
  `source:demo:*`). If a copy is already loaded, confirm **Load another
  copy?** to replace it.
- The result lists each scenario with its accepted/rejected counts, detection
  status and alerts created.

## Attack storyline

Run the real-time synthetic intrusion. See
[Attack storyline](../operations/attack-storyline.md).

## Asset inventory

The asset inventory assigns hosts a **criticality** (`low` to `critical`) and
optional **sensitive-data** tags (`pii`, `pci`, `phi`, `credentials`,
`financial`, `confidential`).

- **Add asset** — enter a **Host name** (matches the event host), a **Kind**, a
  **Criticality**, optional sensitive-data tags, **IP addresses**, an **Owner**
  and a **Description**.
- **How it matters:** an alert whose evidence touches a high/critical asset or a
  sensitive-data system is **raised one or two severity levels**, with the
  rule's base severity and the reason kept on the alert. Incidents and reports
  inherit the weighting, and open alerts are re-weighed whenever the inventory
  changes.
- **Reviewed edits:** because the inventory can *lower* severity, an edit that
  could do that (lowering criticality, removing a tag or address, renaming,
  deleting, or claiming another asset's address) is not applied directly.
  Such edits are proposed for review (you may approve your own) and appear under **Rules & review →
  Change requests**.
- **Delete** an asset always goes through an approved change request.

## Role-scoped API tokens

See [API tokens](api-tokens.md). Tokens are created and revoked here (not on
the Account view).

## Agent installers

Open the **Agent installers** tab to download a Linux agent bundle that lets a
machine send its logs automatically.

The installers need a CA certificate, `ca.pem`. The yellow **?** button beside
the heading shows the commands that create it and the server certificate, and
where to save the files.

1. Set the **Fully qualified domain name** of this Watchpost host, an optional
   **Server IP**, and a **TLS port**, then **Save**.
2. Watchpost checks TLS readiness and enables two downloads when ready:
   **Download installer for Linux** (the normal agent) and **Download Verbose
   Agent** (the same plus an eBPF sensor). See
   [Linux agent: normal or verbose](../operations/linux-agent.md). (**Windows**
   is not available yet.)
3. On the target machine, unpack the bundle and run `install.sh` with the log
   types you want: `-auth`, `-web`, `-firewall`, `-kernel`, `-egress` (outbound
   connections), `-audit` (auditd host telemetry) and `-execve` (commands).
   Click a command box on the tab to copy its commands.

This is the practical route to populate the **Endpoints** page automatically.
See [`../../LIVE_INGEST.md`](../../LIVE_INGEST.md).

## Sign-in sessions

- Lists every active session (**User**, Started, Last seen, Expires), marking
  the current browser **this browser**. Admins can **Revoke** any session.
- **Reset two-factor** — enter a **Username** and press **Reset two-factor** to
  turn off that user's two-factor (for someone who lost their authenticator).

## Threat intelligence

Open the **Threat Intel** tab. It shows where the feeds are saved (database,
tables, size; the full path to admins only), the last sync, and a scrolling list
of the feeds being consumed with entries, size and status.

Threat-intel feeds are named lists of hostile addresses and networks. Events
whose source or destination address is listed get a **threat** tag (shown
wherever events appear and searched with hunt `threat:*`), and an alert whose
evidence is tagged is **raised one severity level**.

- **Open feeds you can turn on** — presets such as Spamhaus DROP, Emerging
  Threats, CINS Army, blocklist.de, IPsum, Feodo, Tor exits and OTX (with your
  own API key). Nothing is fetched until an operator configures `SIEM_THREAT_FEEDS`.
- **Import a list** — paste addresses/networks one per line (with optional
  notes) under a **Feed name**; **Import (replaces the feed)**.
- **Remove** a feed, or **Fetch the configured feeds now**.

A line naming an internal address or an over-broad network is refused so one bad
entry cannot mark the whole office hostile. See
[`../../REFERENCE.md`](../../REFERENCE.md#threat-intelligence).

## Retention

Tiered storage (hot / warm / cold) is **off by default** — everything stays in
the database.

- If a `SIEM_RETENTION_HOT_DAYS` is configured, the card shows the tiers:
  **Database (hot)**, **Warm** (daily gzip archives), **Cold**, and **Deleted**.
- Buttons: **Run now** and **Verify files**. The archives table lists each
  arrival day, its tier, event count, size, checked status and SHA-256, with
  **Bring back** (thaw) for cold days.
- The hot period is never shorter than what the enabled rules read, and **alert
  evidence is never deleted**.

See [`../../REFERENCE.md`](../../REFERENCE.md#tiered-retention-hot-warm-cold).

## Audit log

The audit log is on the Admin page with a **Chain verified** badge. See
[Audit log](audit-log.md).

## Understanding the Results

- **Load demo data** and **Start storyline** are the two ways to populate a
  fresh instance for exploration, and are the actions the
  [First steps](../getting-started/first-steps.md) walkthrough uses.
- The **Asset inventory** (**Assets** tab), **Threat Intel** tab and **Retention**
  card are
  read-heavy and also have their own technical documentation.

## Related Features

- [API tokens](api-tokens.md)
- [Audit log](audit-log.md)
- [Security settings](security-settings.md)
- [Endpoints](../operations/endpoints.md)
- [Attack storyline](../operations/attack-storyline.md)

## Troubleshooting

- **I cannot open Admin** — you are signed in as an analyst or viewer; only
  admins see this view.
- **"Admins only"** appears for non-admin accounts.
