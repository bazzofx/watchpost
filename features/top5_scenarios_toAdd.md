Scenario 1 — Web application compromise
High priority
1. Nginx records a suspicious POST request.
2. Web server returns an unusual response.
3. Auditd records execution of a shell process by the web server account.
4. Process establishes an outbound network connection.
Detection: Potential web application compromise and command execution.

Scenario 2 — Privilege escalation
High priority
1. SSH login from an unfamiliar source.
2. User executes sudo commands.
3. User modifies sudoers or creates another privileged account.
4. New privileged session appears.
Detection: Potential privilege escalation.

Scenario 3 — Linux persistence
Medium priority
1. Suspicious script execution.
2. New systemd service or cron job created.
3. Service configured to execute the script.
Detection: Potential persistence mechanism.

Scenario 4 — Data exfiltration
Medium priority
1. Unusual access to sensitive files.
2. Large outbound network transfer.
3. Connection to an unusual external destination.
Detection: Potential data exfiltration.

Scenario 5 — Security control tampering
Medium priority
1. Firewall configuration modified.
2. Auditd service stopped or audit rules changed.
3. Security logging becomes unavailable.
Detection: Potential defence evasion.