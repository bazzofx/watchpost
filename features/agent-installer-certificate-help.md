# Agent installers: certificate help

**Where:** Admin → Agent installers → the soft yellow **?** beside the heading.

The installers need a CA certificate, `ca.pem`. The button opens a dialog with:

- `openssl` commands (Git Bash on Windows, or a Linux shell) that create `ca.pem`, `ca.key`, `server.pem` and
  `server.key`, then check them. The saved domain name is filled in.
- Where the files go: `~/watchpost-tls`, which `start_live.ps1 -Shipper` reads. The dialog also shows the path this
  server currently looks in for the CA certificate (`SIEM_AGENT_CA`, or `ca.pem` next to the database).
- What to watch for: keep `ca.key` private, the server certificate lasts 365 days, and a new CA means downloading
  every agent's installer again.

Running the commands again keeps the existing CA and renews the server certificate.

**Code:** `caCertHelp` in `static/app/views/admin/admin.js`, `.cert-help` in `static/views.css`.
