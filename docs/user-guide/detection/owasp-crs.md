# OWASP Core Rule Set (CRS)

Watchpost can check web requests from your access logs against the [OWASP Core Rule Set](https://github.com/coreruleset/coreruleset/) 4.32.0. It is **off until an admin turns it on**, and runs beside Watchpost's own web rules, which do not change.

## What it can see

Only the **URL, User-Agent and Referer**. Access logs have no request body, cookies or other headers, and no responses. An attack sent in a POST body or a cookie is not seen. This is not full CRS coverage.

| Detection rules for requests | Count |
|---|---|
| Run on everything they inspect | 30 |
| Run "URL-only" (they also inspect fields access logs do not have) | 196 |
| Cannot run here (each shows the reason) | 63 |

The 60 CRS rules that inspect responses are not used. The two libinjection checks are among those that cannot run.

A match is an **attempt**. It does not show that the attack worked.

## Turning it on

**Administration → OWASP CRS → Turn on.** Then:

- **Paranoia level** 1 to 4. Level 1 has the fewest false positives.
- **Per server:** stop checking a server that already runs CRS itself, such as nginx with ModSecurity.
- **Rules:** filter by CRS ID, category or what the rule sees. Each row shows the ATT&CK technique, how confident that mapping is, and the matches. Turning one rule off is a change request that an admin approves under Coverage + rules.
- **Scan stored events** checks requests uploaded before CRS was on, or skipped for time (the newest 20,000 without a match).

One alert rule per category (`crs_sqli`, `crs_xss`, `crs_rce`, ...) appears under Coverage + rules once CRS has been turned on. It alerts when one request's anomaly score in that category reaches `score_threshold` (5).

## Limits during floods

- **Evidence:** at most 5 matched requests per source IP, category and minute for the same or a higher score. A weak match cannot crowd out a strong one.
- **Counts:** the Matches column counts every checked request, for 30 days.
- **Time:** each upload gets 30 seconds of checking (`SIEM_CRS_SECONDS`). Requests past that are stored but not checked, and the tab and the upload response say how many.

## Cost

Measured on one Windows PC: about 0.8 ms per request for directory-fuzzing traffic and 1.7 ms when every query string differs, added to the upload. 20,000 fuzzing lines took about 20 s instead of 2 to 3 s. 20,000 unique query URLs reached the 30 s limit and left 2,000 to 3,000 unchecked. Uploads with CRS off are unaffected.
