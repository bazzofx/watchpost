# OWASP Core Rule Set (CRS)

Watchpost can check web requests from your access logs against the [OWASP Core Rule Set](https://github.com/coreruleset/coreruleset/) 4.32.0. It is **off until an admin turns it on**, and runs beside Watchpost's own web rules, which do not change.

## Which logs it checks

**Web logs only.** CRS checks events that are web requests and have a URL. Kernel, auth, audit and firewall logs have no URL or User-Agent, so they are never checked and cannot raise a CRS alert. Leaving them out loses no detection.

Firewall logs could add context to a CRS alert, such as other ports the same address tried. That is not built.

## What it can see

Only the **URL, User-Agent and Referer**. Access logs have no request body, cookies or other headers, and no responses. An attack sent in a POST body or a cookie is not seen. This is not full CRS coverage.

| Detection rules for requests | Count |
|---|---|
| Run on everything they inspect | 30 |
| Run "URL-only" (they also inspect fields access logs do not have) | 196 |
| Cannot run here (each shows the reason) | 63 |

All 226 rules that can run do run on your web logs. The 30 is not a limit on which logs are checked: it is how many rules get everything they inspect from an access log. The other 196 see only part of it.

Seeing more needs something that records the whole request, such as ModSecurity on nginx. That has not been tested with Watchpost.

The 60 CRS rules that inspect responses are not used. The two libinjection checks are among those that cannot run.

A match is an **attempt**. It does not show that the attack worked.

## Turning it on

**Detection rules → OWASP CRS → Turn on** (admins). Then:

- **Paranoia level** 1 to 4, one setting for every category. Level 1 has the fewest false positives. See [Paranoia levels](#paranoia-levels).
- **Per server:** stop checking a server that already runs CRS itself, such as nginx with ModSecurity. The list shows only log sources that have sent web requests, plus any you have turned off, so it is empty until a web log arrives.
- **Rules:** filter by CRS ID, category or what the rule sees. Each row shows the ATT&CK technique, how confident that mapping is, and the matches. Turning one rule off is a change request that an admin approves under Changes.
- **Scan stored events** checks requests uploaded before CRS was on, or skipped for time (the newest 20,000 without a match).

One alert rule per category (`crs_sqli`, `crs_xss`, `crs_rce`, ...) appears under the Rules tab once CRS has been turned on. It alerts when one request's anomaly score in that category reaches `score_threshold` (5).

## Paranoia levels

CRS gives every rule a level from 1 to 4. The level you choose runs the rules of that level **and all levels below it**. A higher level catches more attacks and more harmless requests. It does not change the score a rule adds or the `score_threshold`, so more rules means more requests can reach it. Most rules add 5, which is enough to alert on its own; a few add only 3 or 2.

Rules that run on web logs, per category:

| Category (alert rule) | Level 1 | Level 2 | Level 3 | Level 4 |
|---|---|---|---|---|
| SQL injection (`crs_sqli`) | 20 | 50 | 56 | 57 |
| Command injection (`crs_rce`) | 18 | 36 | 48 | 48 |
| Java and Log4Shell (`crs_java`) | 5 | 11 | 12 | 13 |
| PHP injection (`crs_php`) | 11 | 14 | 18 | 18 |
| SSRF and code injection (`crs_generic`) | 8 | 13 | 14 | 14 |
| Local file inclusion (`crs_lfi`) | 5 | 6 | 6 | 6 |
| Remote file inclusion (`crs_rfi`) | 3 | 4 | 4 | 4 |
| Cross-site scripting (`crs_xss`) | 25 | 31 | 31 | 31 |
| Protocol anomaly (`crs_protocol`) | 22 | 26 | 29 | 33 |
| Session fixation (`crs_session`) | 1 | 1 | 1 | 1 |
| Security scanner (`crs_scanner`) | 1 | 1 | 1 | 1 |
| **Total** | **119** | **193** | **220** | **226** |

### The yellow +number

Above level 1, each category rule shows a yellow **+number**: how many more CRS rules it runs at the current level than at level 1. Cross-site scripting at level 2 shows **+6**. It appears on the category rules under **Detection rules → Rules** and under the paranoia setting on the **OWASP CRS** tab. A category with nothing extra shows no number. The number counts the CRS version's runnable rules, so turning one off does not lower it.

For example, with cross-site scripting:

| Query value | Level 1 | Levels 2 to 4 |
|---|---|---|
| `<script>alert(1)</script>` | alerts | alerts |
| `alert(1)` | alerts | alerts |
| `<b>bold</b>` | no alert | alerts |
| `{{name}}` | no alert | alerts |
| `a < b`, `O'Brien` | no alert | no alert |

Start at level 1. Raise it only if you can review the extra alerts, and turn off individual rules that misfire for your site.

A new level applies to requests checked from then on:

- **Raising it** does not recheck requests that already have a match. **Scan stored events** checks only stored requests without one.
- **Lowering it** does not remove stored matches or alerts, including those from higher-level rules.

## Limits during floods

- **Evidence:** at most 5 matched requests per source IP, category and minute for the same or a higher score. A weak match cannot crowd out a strong one.
- **Counts:** the Matches column counts every checked request, for 30 days.
- **Time:** each upload gets 30 seconds of checking (`SIEM_CRS_SECONDS`). Requests past that are stored but not checked, and the tab and the upload response say how many.

## Cost

Measured on one Windows PC at paranoia level 1: about 0.8 ms per request for directory-fuzzing traffic and 1.7 ms when every query string differs, added to the upload. 20,000 fuzzing lines took about 20 s instead of 2 to 3 s. 20,000 unique query URLs reached the 30 s limit and left 2,000 to 3,000 unchecked. Uploads with CRS off are unaffected.
