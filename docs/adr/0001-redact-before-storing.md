# Redact recognised secrets before storing events

Status: accepted, 2026-12-30.

## Decision

Recognised secrets are removed by the parser, before an event is inserted, indexed, cached or sent to a browser. This
includes the stored raw records. So a raw record in Watchpost is the redacted original, not a byte-for-byte copy.
The original stays in `/var/log/audit/audit.log` on the server that wrote it.

## Why

Command lines and process titles often hold passwords and tokens. Redacting only in the console would leave them in
the database, its backups, archives, search results and exports, readable by anyone who can reach those.

## What is redacted

- Values of options and variables whose name holds password, passwd, passphrase, pwd, secret, token, API key,
  credential or private key: `--password x`, `--api-key=x`, `DB_PASSWORD=x`, also inside `sh -c "..."`.
- Passwords of `sshpass -p`, `mysql`, `mariadb` and `mysqldump -p`, `useradd` and `usermod -p`, `curl -u name:x`.
- Recognised token shapes: AWS access key IDs, GitHub, Slack, Stripe and `sk-` keys, JSON web tokens, PEM private keys,
  Watchpost API keys, and `Bearer`/`Basic` credentials.
- Everything typed, in `TTY` and `USER_TTY` records.
- The same values when auditd wrote them hex-encoded or split into pieces.

## Trade-offs

- **Recognition is not complete.** A secret passed as a plain argument with no telling name is stored. Treat command
  lines as sensitive.
- **Forensics need the server.** An investigator who needs the exact bytes must read `audit.log` there, before it
  rotates away, and an attacker with root on that server can change it. Watchpost's copy cannot settle what a redacted
  value was.
- **It cannot be undone.** What was not stored cannot be recovered later.
- **Too much can be hidden.** An argument that only looks like a secret, such as the value after `--token-file`, is
  redacted too.
