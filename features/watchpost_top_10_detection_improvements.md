# Watchpost: Top 10 Improvements for Linux Detection

**Goal:** Improve Linux telemetry, detection quality, and cross-source
investigations while keeping Watchpost lightweight. These are proposed
priorities based on our discussion, not claims that the features are
currently missing.

1.  **Validate and enrich Auditd process execution** Capture `execve`
    and `execveat` events with PID, PPID, executable, command arguments,
    UID/EUID/AUID, and working directory. Confirm the events reach
    Watchpost intact and group related Auditd records by audit event ID.

2.  **Build reliable process trees** Link parent and child processes
    using host identity, boot identity, PID, PPID, and process start
    time. Do not rely on PID alone because Linux reuses process IDs.

3.  **Detect web services spawning shells** Alert on suspicious chains
    such as `nginx → php-fpm → sh/bash`, with context about the account,
    executable, request and child processes. Tune exceptions carefully
    because legitimate administration and application tasks can also
    spawn shells.

4.  **Correlate process execution with network activity** Associate
    processes with outbound connections, DNS lookups and destination
    ports/IPs. This helps distinguish an ordinary `curl` command from a
    web worker launching a network utility unexpectedly.

5.  **Add Suricata EVE integration** Ingest and normalise relevant
    `eve.json` events: `alert`, `dns`, `http`, `tls`, `flow`, `fileinfo`
    and `anomaly`. Preserve signature metadata and link network
    observations to host and time context where possible.

6.  **Monitor persistence mechanisms** Track creation or modification of
    systemd units, cron jobs, SSH authorised keys and other sensitive
    startup/configuration locations. Correlate the change with the
    process and user that made it.

7.  **Improve identity and privilege-change telemetry** Collect SSH/PAM
    logins, sudo activity, user and group changes, privilege changes and
    session information. Detect suspicious sequences rather than
    treating every failed login or sudo command as malicious.

8.  **Evaluate an eBPF process sensor** Run a small lab evaluation of
    Tetragon for process lifecycle, ancestry and selected network
    visibility. Compare coverage, overhead, kernel compatibility and
    event quality against Auditd before deciding whether to integrate
    it.

9.  **Evaluate Sysmon for Linux as an alternative/complement** Test its
    process, network and file telemetry against the same scenarios.
    Choose based on useful additional coverage and operational cost;
    avoid running multiple overlapping collectors without a clear
    reason.

10. **Strengthen detection validation and incident evidence** Create
    repeatable benign lab tests for web-to-shell execution, privilege
    escalation, persistence and suspicious outbound traffic. Each alert
    should explain the matched events, entities, sequence, time window
    and reason, while retaining raw evidence and tracking false
    positives.

## Recommended implementation order

-   **First:** Items 1--3. Establish trustworthy process telemetry and a
    web-to-shell detection.
-   **Next:** Items 4--7. Add network, persistence and identity context.
-   **Then:** Items 8--9. Compare eBPF and Sysmon for Linux in a
    controlled lab; adopt only what adds measurable value.
-   **Throughout:** Item 10. Test every detection and measure precision,
    false positives, event loss and ingestion overhead.

## First acceptance test

On an isolated lab host, trigger a controlled local web request that
causes a test PHP endpoint to launch a harmless command such as
`/usr/bin/curl --version`. Verify that Watchpost can show the
originating web request, process ancestry, user identity and resulting
process execution, then raise one explainable correlated alert. Keep the
endpoint bound to localhost and remove it immediately after the test.

**Design principle:** Preserve raw events, normalise them consistently,
and correlate using host/process identity and event time. A suspicious
sequence is an investigation lead, not automatic proof of compromise.
