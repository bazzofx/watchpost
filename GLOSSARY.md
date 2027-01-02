# Glossary

Words for Watchpost's host telemetry.

**Audit event**:
One operation on a server, reported by auditd under one event ID.
_Avoid_: audit log entry, audit record

**Audit log**:
Watchpost's own record of what its users and admins did.
_Avoid_: using it for auditd

**Auditd key**:
The name a server's auditd configuration gives to what it watches, such as `wp_identity`.
_Avoid_: rule key, detection rule

**User**:
The identity that logged in, or the service account when there was no login.
_Avoid_: actor, account

**Effective user**:
The account an operation actually ran as, such as `root` after `sudo`.

**Process pattern**:
One distinct execution (program, arguments, user, folder, security label) counted while a server learns processes.

**Process exception**:
An approved pattern. Matching events are dropped before they are stored.
_Avoid_: whitelist

**Suppressed**:
Counted and not stored. A suppressed event cannot be searched or detected later.
_Avoid_: hidden, muted

**Process cluster**:
A visual grouping of the audit events of one process. It is not an event itself.
_Avoid_: action, combined event

**Category**:
The security classification of an event, separate from its event type.
_Avoid_: event type

**File Replaced**:
A rename onto a file that already existed.

**File Renamed**:
A rename to a new name.

**Behaviour record**:
The counts of one source address's repetitive activity of one event type.
_Avoid_: aggregate event, combined log

**Aggregated**:
Counted and written to an archive file, not stored as a row. Unlike Suppressed, the line is kept.
_Avoid_: suppressed, dropped

**Trained Telemetry Pool**:
Reviewed commands shipped with Watchpost. While it is on, matching events are Suppressed on every server.
_Avoid_: global whitelist, trained model

**Shadow mode**:
The pool counts what it would suppress and stores every event.
_Avoid_: dry run, monitor mode
