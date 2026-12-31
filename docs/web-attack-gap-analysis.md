# Web attack detection: gap analysis and candidate rules

> **Implementation status (latest):** the access-log candidates below identified as
> **A1** (API/NoSQL + prototype pollution), **A2** (GraphQL), **A3** (cloud-metadata SSRF),
> **A5** (open redirect) and **A6** (upload webshell) are now implemented as dedicated rules
> (`web_nosql_injection`, `web_graphql_introspection`, `web_metadata_ssrf`, `web_open_redirect`,
> `web_upload_webshell`), each with a labeled attack scenario and a benign look-alike, plus an
> expanded scanner-path classifier. The remaining items (cloud credential-stuffing, metric
> encoding/B-full normalization, process-agent detectors C1–C4 and the correlation/D stages) are
> still open and are marked below.

Audience: Watchpost rule owners and detection builders. This reviews the existing web
detection, finds what modern web attacks (drawn from public bug-bounty write-ups and
technique catalogs) are not caught, and proposes concrete rules with tuning guidance.

It keeps in mind one hard constraint that shapes the whole set: **the web rules in
`watchpost/web_rules.py` read access logs only** — method, path, query, status and user
agent. They have **no request body, no response body, and no request headers beyond what
the parser stores (method, path, status, agent, sometimes referer)**. Anything that can
only be seen in a body, a response header, or an outbound fetch therefore needs a different
source (the process agent, response logs, outbound-flow records) — or it is invisible to
access-log rules no matter how good the signature list is.

---

## 1. What already exists (so we do not re-suggest it)

**Access-log web rules** (`watchpost/web_rules.py`):

- `web_scanner` (in `rules.py`) — a source IP sending `web_scan` requests (scanner paths,
  injection signature strings, scanner user agents) within a window. Recon.
- `web_enumeration` / `web_enumeration_hit` — directory / resource brute force, and the
  follow-up success on a previously-refused path.
- `web_id_enumeration` — IDOR-style walking of numeric / UUID path segments and query values.
- `web_flood` — request flooding (DoS / aggressive tool).
- `web_command_injection` — command, NoSQL operator (`[$ne]`, `[$gt]`…) and template
  injection marker strings in the query.
- `web_shell_access` — request for a known shell name or a server-script extension with a
  command parameter, or under an upload folder.
- `web_ssrf_attempt` — query value that is a URL to a loopback/private/link-local address,
  `internal_hosts` name, or a `file:` / `gopher:` / `dict:` scheme.
- `web_sensitive_path_hit` — `/.env`, `/.git`, backups, admin, `phpinfo` etc. served 2xx/3xx.
- `web_login_bruteforce` — login-path guessing from one IP.

**Normalization** (`watchpost/normalize.py`) already routes to `web_scan`: SQL injection
signatures (`union select`, `or 1=1`, `information_schema`…), `sleep()`, `benchmark()`,
path traversal `../`, `<script`, `${jndi:`, plus recent framework RCE fingerprints (`__vite`,
`import.meta`, `child_process`, `process.binding`, `/dev/tcp`, `spawn(`), a broad scanner-path
and scanner-U-A list, and 5xx to `web_error`.

**Process / host agent** covers the user's headline example already:

- `service_shell` — a web/database service program **or** a service account (`www-data`,
  `apache`, `nginx`, `php-fpm`, `tomcat`, `mysql`…) starting a shell or network tool. This is
  the `nginx → php-fpm → sh/bash` chain. The agent window and learning/tuning path give it
  context and exceptions.
- `suspicious_command` — reverse-shell / log-deletion / firewall-off / `chmod +s` command lines.
- `exec_then_egress` — a shell/network tool followed by a first-ever outbound connection from
  that host (reverse shell / C2 beacon), linked by time only.
- `persistence_change` — cron, services, accounts, SSH keys, firewall, kernel-changes.
- `rare_program`, `login_then_change`, plus a model-backed window review.

So the user's proposed "web services spawning shells" rule and the "alert on suspicious
chains" ask are **largely implemented** on the process side. The gap below is about what is
still missing, and where access-log rules leave blind spots the agent must fill.

---

## 2. Key blind spots (the recurring theme of the gaps)

1. **The request body is invisible.** The most exploitable 2024–25 bug classes live in the
   body: NoSQL operator injection in JSON, `__proto__` / mass-assignment and prototype
   pollution, GraphQL over POST bodies, XXE, XML/SVG-based SSRF, and every SDLC where the
   attacker controls JSON. Today only the *query string* sees `[$ne]` / `[$gt]` injection.
2. **Outbound fetches are invisible to access logs.** Classic and blind SSRF, especially the
   powerful cloud-metadata and link-unfurl/webhook variants, are *provable* only by the
   response body or by an outbound request. Access logs catch only **reflected**, in-request
   SSRF attempts.
3. **Response semantics are nearly invisible.** Whether an upload landed a file, whether a
   stored payload was served back, whether a redirect target was attacker-chosen — none of it
   is in the access line.
4. **Header-based attacks are invisible.** Host-header injection / cache poisoning and HTTP
   request-smuggling operate on headers that the current web parser does not carry.
5. **Access-log rules fall to waf-style bypasses** (heavy encoding, case games, operator
   substitutions) if the normalization layer is dictionary/path based and does not decode.

---

## 3. Candidate rules and improvements

Each entry: rule id, what fires, why it maps to a real bug-bounty class, and tuning notes.
Items are sorted by (a) cheap/high-value first, (b) data-source availability.

### A. Access-log rules (buildable now in `web_rules.py`)

#### A1. `web_api_injection` — NoSQL/JSON injection in API query params
- Fires when a **query string or (with body support added) JSON value** carries NoSQL operator
  markers (`[$ne]`, `[$gt]`, `[$regex]`, `[$where]`, `[$elemMatch]`, `$where`) or prototype
  pollution (`__proto__`, `constructor.prototype`, `prototype.polluted`).
- Why: MongoDB-style NoSQL injection and prototype pollution are a constant low-severity-but-high-frequency
  bug-bounty finding; today only `web_command_injection` catches a narrow `[$ne]`/`[$gt]`/`[$regex]`/`[$where]`
  set and only in the query. Add `__proto__` and `constructor.prototype` upstream and cover JSON bodies.
- Tuning: keep as `web_scan` classification or a low-severity single-request rule. Watch for
  legitimate JS `prototype` uses in API clients. Use `ignore_params`.

#### A2. `web_graphql_abuse` — GraphQL enumeration / introspection / field probing
- Fires when `web_scan`-classified requests target common GraphQL endpoints
  (`/graphql`, `/api/graphql`, `/v1/graphql`, `/gql`, `/query`, `/graphiql`, `/playground`,
  `/subscriptions`) **and** carry introspection words (`__schema`, `__type`, `query Introspection`,
  `{__schema`) **or** repeat distinct field/operation names (enumeration analogue).
- Why: GraphQL is a standing bug-bounty target for introspection, BOLA/IDOR, alias/batch rate-limit
  bypass and injection; endpoint+introspection signatures are cheap. See bug-bounty GraphQL
  checklists (e.g. `aw-junaid/bug-bounty`, `muzuix/GraphQL-Pentest-Checklist-2026`).
- Tuning: many real apps legitimately call introspection in dev. Consider triggering only when
  introspection is combined with other scan signals or from a source IP that also probes paths.

#### A3. `web_cloud_metadata_probe` — cloud metadata / internal host SSRF in the request
- Fires when a query URL targets the cloud metadata address space and well-known endpoints
  (`http://169.254.169.254/latest/meta-data`, `http://[fd00:ec2::254]`, `metadata.google.internal`,
  `http://169.254.170.2`, `100.100.100.200`), or resolves to IP literals in metadata ranges.
- Why: metadata-credential SSRF is the highest-payout SSRF class in real reports (e.g. "$25k AWS
  metadata SSRF", "SSRF → IAM credentials"). This complements `web_ssrf_attempt`, which already
  hits `metadata.google.internal` but may miss the IP-literal and IPv6-link-local spellings.
- Tuning: extend the existing `internal_hosts`/`url_schemes` params rather than a new list; it is
  really a strengthening of `web_ssrf_attempt`.

#### A4. `web_credential_stuffing` — low-rate / distributed login guessing (ratio rule)
- Fires when a request stream to login endpoints shows **many failed logins across many accounts
  from one IP at a low rate** (below the `web_login_bruteforce` burst threshold), or many distinct
  usernames per request.
- Why: brute-force rules tuned to a burst miss low-and-slow credential stuffing; modern stuffing
  rotates IPs and throttles. A per-account-distinct-count ratio (failed attempts / distinct users)
  catches it without needing a per-IP threshold.
- Tuning: base it on the failed-login evidence and open-account distribution; use `ignore_ips` for
  login/CDN health checks. Accept that *distributed* (many-IP) stuffing needs correlation on the
  account, not the IP.

#### A5. `web_open_redirect` / `web_redirect_abuse`
- Fires when a request for a redirect-capable endpoint has a `return`/`redirect`/`next`/`url`/
  `callback`/`dest` parameter whose value is an **absolute external URL** or `//host` scheme-relative
  URL, or `javascript:`.
- Why: open redirect is low-severity alone but is the common first hop in phishing, OAuth
  credential theft, and the "blind SSRF via open redirect" chains seen in real write-ups
  ([example chain](https://github.com/henrysTesting/Blind-SSRF-via-Open-Redirect-Chain---A-Bug-Bounty-Case-Study)).
- Tuning: needs the parser to expose redirect parameter names; whitelist expected `continue`
  targets per app. High noise on real apps; consider medium/low severity and treat as enrichment.

#### A6. `web_upload_webshell_attempt` — suspicious upload requests
- Fires when a **POST/PUT multipart upload request** targets an upload path with a server-script
  filename or double-extension (`shell.php`, `x.php.jpg`, `file.php%00.jpg`, `.phtml`, `.jsp`,
  `.aspx`, `.cgi`) — the delivery half of a file-upload webshell (the serving half is
  `web_shell_access`).
- Why: webshell upload is the classic RCE path from file-upload findings; access logs record the
  filename, so a targeted signature has good signal.
- Tuning: request method/body availability matters — the filename may be in the body, not the path.
  If it is only in the body, this becomes an agent/response-log rule. Watch for false positives
  from test harnesses that upload `.php` fixtures.

#### A7. `web_error_wave` — a spike of 5xx/`web_error` that precedes or follows an attack
- Fires when a source IP generates a high ratio of `web_error` (5xx) shortly before or after
  scan/injection activity, suggesting the payload ran and the app errored.
- Why: common in bug-bounty exploitation — a payload causes an application error that is the
  analyst's best "it executed" signal; access logs hold status codes, so this is cheap.
- Tuning: keep it correlation-driven (see correlation section), not a standalone noisy rule.

#### A8. `web_http_probe_novel_method` — non-standard HTTP verbs / methods used against a web server
- Fires on requests using unusual methods (`TRACE`, `CONNECT`, `PURGE`, `PATCH`-to-static,
  `OPTIONS *`, `x-http-method-override` in practice) that appear in the access stream.
- Why: HTTP method abuse appears in request-smuggling and cache-poison work (`PURGE`, override
  headers) and in recon. This is a cheap "rare method" signal, but noisy on API-heavy stacks — keep
  low severity and correlate.
- Tuning: The current parser captures the method, so a small extension is enough. Expect admin/config
  tooling noise.

#### A9. `web_rate_endpoint` — targeted rate enforcement (DoS-adjacent): endpoint-level flood
- Fires when one IP hammers a **single sensitive endpoint** (login, API, `/.well-known`, large
  download) far above its normal rate, distinct from the global `web_flood`.
- Why: rate-limit bypass and endpoint DoS are recurring bounty themes; endpoint-scoped rates catch
  the "flood one cheap query" pattern that global flooding misses.
- Tuning: learning mode to baseline per-endpoint rates; this is the natural pattern for Watchpost's
  learning / endpoint-exceptions machinery.

### B. Normalization / classification improvements (make several rules catch more)

#### B1. Decode heavier encodings before matching
Pre-decode for `%2525…` chains (already partly done), **full UTF-8 / unicode overlong forms**,
and **case-manipulated** operator/payload strings (`SeLeCt`, `sElEcT`). WAF-bypass write-ups and
payload sets (e.g. `payloadplayground WAF-bypass`, `Mehdi0x90/WAF-bypass`) are dominated by encoding
and case games. Today `_SCAN_PATTERN` is case-insensitive but is not unicode-normalized, so e.g.
full-width, unicode-homoglyph, or overlong UTF-8 spellings of `union select`, `/dev/tcp`, `${jndi:`
slip through.

#### B2. Add the newest framework/cloud RCE and scan signatures to `web_scan`
The current list already has Vite dev-server and React2Shell. Forward port candidates seen in
2025–26 breach/advisory write-ups: **Jetty/CVE-2023-48795**, **Spring `org.springframework`/**
handlers, **Struts/S2** markers, **`$LS$`/log4j payloads**, **ColdFusion `.cfm`, oversized-serial**
markers, **Symfony / Laravel RCE** chains, and **`__cploc` / H2 / Tomcat manager** spray. Keep them
behind the `web_scan` classification so they flow to `web_scanner`.

#### B3. Parse and expose request headers in the web schema
The single highest-leverage change: store `Host`, `X-Forwarded-Host`, `X-Forwarded-Proto`,
`X-Forwarded-For`, `Content-Type`, and request `Content-Length` (and method + body when available).
Without headers, host-header and smuggling rules are impossible. This is a prerequisite for A5,
A8, and the cache-poisoning / host-header rules below.

#### B4. Route standard scanner/crawler traffic by behaviour, not only signature
Add scroll/rate and shared-resource fingerprinting so a tool that avoids the enclosing signatures
still surfaces through `web_scanner` (e.g. identical U-A + monotonically increasing path runs).

### C. Host / outbound / process rules (the agent) — fills the body/egress blind spots

#### C1. `egress_after_stored` — fetch to cloud/private ranges right after the web server accepts attacker input
When the web process makes an outbound connection to a **cloud-metadata or private range address**
that it has never used before, and the host processed a request from an external source in the
preceding window. This is the access-log-blind counterpart of SSRF: even if the attacker's URL was
in a body the access log never saw, the outbound fetch is on the host.
- Why: turns invisible *blind* SSRF into a detectable artifact. Bug-bounty SSRF hunting is
  overwhelmingly about these invisible-from-access-log fetches.
- Existing: `exec_then_egress` covers shells→outbound; this is a complementary "web process → outbound
  to sensitive range" detector. **Reuse** that baseline-egress machinery.

#### C2. `webserver_wrote_executable` — web service account wrote then executed, or wrote an executable under the web root
Fires when a **file created/modified by a web service account** (path under a web root, upload dir,
`/tmp`, `/dev/shm`) is an executable/script (`.php`, `.jsp`, `.cgi`, ELF, shebang) — and, stronger,
when that process then runs something from the same host. This is the *landing* half that upload
rules cannot see when the filename is only in the body.
- Why: file-upload webshell = write an executable as the web user, then serve/run it. Elastic's
  "webserver file polyglot bypass / double extension" rules are exactly this class.
- Tuning: needs auditd file watches under web roots and upload dirs. Expect noise from CMS
  auto-generated caches; combine with "web user wrote it" + "executable extension" and let learning
  suppress the app's own write patterns. Strengthen the serving half via `web_shell_access`.

#### C3. Extend `service_shell` parent awareness (deepen the user's example)
Today `service_shell` fires when a shell's parent is a server program **or** the user is a service
account. Two additions tie it closer to exploitation:
- Track the **interpreter chain** explicitly (`php-fpm → php → sh`) and raise severity when a shell is
  reached *through* two service hops such as `php-fpm`/`apache` → `php` → `sh`, versus a one-hop service
  shell.
- Include **script interpreters run by the web user** that then spawn a listening/connecting process
  (PHP/Perl/Python launched by a web FPM) — the actual shape of most `nginx → php-fpm → sh` chains.
- Because legitimate CMS cron/queue handlers run orchestrator → php → worker shells, route this
  through the existing learning/exceptions path and the health-check suppressor, exactly as the warning
  in your prompt says.

#### C4. `webserver_served_then_shell` — correlation of a served upload with a process chain
A correlated rule: `web_shell_access`-style request **and** `webserver_wrote_executable` **and**
`service_shell` from the web account within a window = one incident "uploaded webshell executed".
This is a strong kill-chain signature and maps cleanly to existing correlation/stages machinery.

#### C5. Host-header / cache-deception enrichment detector
- With B3 exposing headers, a **host-header rule**: requests where `Host` ≠ the app's canonical
  host(s), or where `X-Forwarded-Host`/`x-forwarded-proto`/`X-Forwarded-For` are set on requests to
  password-reset / cacheable endpoints. Real cache-poisoning write-ups show unkeyed-header abuse
  (`x-forwarded-scheme`, `x-http-method-override`, `fastly-host`, capitalized `Host`) poisoning cache
  for all users — a single-request, high-severity class.
- This needs header storage (B3); without it, impossible.

### D. Correlation / multi-stage (existing `correlate.PATTERNS` mechanics)

Add a "web exploit pivot" stage chain that ties the whole set together:

1. `web_scanner` / `web_enumeration` (recon) → `web_command_injection` / `web_ssrf_attempt`
   / `web_graphql_abuse` (exploit probe) → `service_shell` / `exec_then_egress`
   / `webserver_wrote_executable` (execution / exfil). Same source IP **or** same host, up to 24h.
2. `web_login_bruteforce` / `web_credential_stuffing` → successful login → `service_shell`
   or privilege escalation. This parallels the existing `login_then_change`/`privilege_escalation_after_login`
   for the web surface.

---

## 4. Recommended priority order

Quick and high value (access-log only, minimal new telemetry):

1. **A2 GraphQL** — cheap, high frequency in real programs.
2. **A1 API/NoSQL + prototype pollution** — extend the existing injection family and encoding (B1).
3. **A3 cloud-metadata strengthening** — tiny param addition, huge-value coverage.
4. **B1/B2 encoding + signature refresh** — improves the whole line at once.

Needs modest telemetry (headers / body / response):

5. **B3 header parsing** — unlocks A5 open-redirect, A8 method abuse, and C5 host-header/cache-poison.
6. **A4 / A9** ratio + endpoint-rate rules, using the existing learning/endpoints machinery.
7. **A6 upload-webshell signature** (if filename can be read).

Best returns on the process/outbound side (fills body-invisible blind spots):

8. **C1 egress-to-sensitive-range after web input** (blind SSRF);
9. **C2 webserver-wrote-executable** (upload-webshell landing);
10. **C3 chain-depth in `service_shell`**; **C4** the served→executed correlation; **D** kill-chain stages.

---

## 5. Notes on precision/recall and tuning philosophy

Every rule above that targets a "marker string" (NoSQL ops, GraphQL introspection, metadata paths)
has a **legitimate-benign twin** — CMS introspection, internal tooling calling metadata, admin jobs
using the web account. Watchpost's existing **learning / endpoints-exceptions / labeled-scenario /
noise-lab** machinery is the right home for these; new rules should ship **low severity and enabled
only after a labeled sample** passes, mirroring how Sigma/search rules are gated today. The biggest
added recall for a local SOC is not one more signature but: (1) the body/header telemetry, and
(2) correlation that turns low-confidence web probes + process artifacts into one high-confidence
incident.

## 6. Sources consulted

Bug-bounty write-ups and technique catalogs that grounded the candidate rules:

- SSRF hunting and escalation (cloud metadata, blind SSRF, webhooks/link-unfurl, API inputs):
  <https://bug-bounties.as93.net/learn/server-side-request-forgery-ssrf-hunting>
- "Blind SSRF via Open-Redirect chain" case study:
  <https://github.com/henrysTesting/Blind-SSRF-via-Open-Redirect-Chain---A-Bug-Bounty-Case-Study>
- SSRF-in-GraphQL report (EXNESS), GraphQL endpoint / introspection paths and attacks:
  <https://bugbounty.wiki/r/exness-ssrf-in-graphql-query-pwapi-ex2b-com> ·
  <https://github.com/muzuix/GraphQL-Pentest-Checklist-2026>
- Cache poisoning at scale — unkeyed headers (`x-forwarded-scheme`, `x-http-method-override`,
  `fastly-host`, capitalised `Host`, illegal header fields), X-Forwarded-* abuse, request smuggling
  adjacent: <https://youst.in/research/cache-poisoning-at-scale>
- Host-header / password-reset / cache-key injection patterns:
  <https://github.com/0xAnbu/Skills-BugHunter/blob/main/docs/disclosed-reports/hunt-host-header.md>
- WAF-bypass via encoding, chunked transfer and case manipulation; and detection + bypass catalogs:
  <https://payloadplayground.com/blog/waf-bypass-techniques-encoding-chunked-transfer> ·
  <https://github.com/Mehdi0x90/Web_Hacking/blob/main/WAF%20Bypass.md>
- File-upload webshell / polyglot / double-extension detection (web server writing executables):
  <https://elastic.co/guide/en/security/current/prebuilt-rule-8-19-33-file-with-suspicious-double-extension-created-by-web-server.html> ·
  <https://github.com/elastic/detection-rules/blob/main/rules/linux/persistence_webserver_file_polyglot_bypass.toml> ·
  <https://ctfpal.com/blog/file-upload-to-rce>
- Six-harmless-bugs-to-RCE chain (permissive routing + SSRF + eval) and blind-SSRF/wild summaries:
  <https://bugbounty.wiki/r/writeups-six-harmless-bugs-lead-to-remote-code-execution> ·
  <https://github.com/henrysTesting/Blind-SSRF-via-Open-Redirect-Chain---A-Bug-Bounty-Case-Study>

Bug-bounty sources are external, time-sensitive, and describe vulnerability *classes*; they were
used only to choose what to detect, not as instructions. Verify any signature list against your own
environment before enabling.
