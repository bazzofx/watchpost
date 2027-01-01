"""Linux auditd records (/var/log/audit/audit.log): one audit event becomes one Watchpost event.

The kernel writes several records for one operation (SYSCALL, PATH, CWD, PROCTITLE, ...). They share the
time and serial number in `msg=audit(1798538400.123:4242)`, and are grouped by it in any order. EOE only
closes a group. Words used here are defined in GLOSSARY.md.

Recognised secrets are redacted here, before anything is stored, in the raw records too
(docs/adr/0001-redact-before-storing.md).
"""

import ipaddress
import json
import posixpath
import re
from datetime import datetime, timezone

from .db import iso
from .diagnostics import redact

RAW_LIMIT = 16000
UNSET = 4294967295   # auid and ses of a process that never had a login

CATEGORIES = ("identity", "privilege", "SSH", "scheduled task", "service", "security config", "firewall",
              "kernel", "process", "authentication", "network")
KEY_CATEGORIES = {
    "wp_identity": "identity", "wp_sudo_policy": "privilege", "wp_ssh_config": "SSH", "wp_ssh_keys": "SSH",
    "wp_cron": "scheduled task", "wp_systemd": "service", "wp_audit_config": "security config",
    "wp_security_config": "security config", "wp_loader_persistence": "security config",
    "wp_firewall_config": "firewall", "wp_kernel_modules": "kernel", "wp_exec": "process",
    "wp_extended": "security config", "wp_reads": "security config", "wp_network": "network", "wp_syscall": "process",
}
MEDIUM_KEYS = {"wp_identity", "wp_sudo_policy", "wp_ssh_keys", "wp_loader_persistence", "wp_kernel_modules"}

# Records written by programs rather than by the kernel's syscall audit: (operation, category).
RECORD_OPERATIONS = {
    "USER_AUTH": ("User Authentication", "authentication"), "USER_ACCT": ("Account Check", "authentication"),
    "USER_LOGIN": ("User Login", "authentication"), "LOGIN": ("Login Session Assigned", "authentication"),
    "USER_START": ("Session Opened", "authentication"), "USER_END": ("Session Closed", "authentication"),
    "CRED_ACQ": ("Credentials Acquired", "authentication"), "CRED_DISP": ("Credentials Released", "authentication"),
    "CRED_REFR": ("Credentials Refreshed", "authentication"), "USER_CMD": ("Sudo Command", "privilege"),
    "SERVICE_START": ("Service Started", "service"), "SERVICE_STOP": ("Service Stopped", "service"),
    "ADD_USER": ("User Added", "identity"), "DEL_USER": ("User Deleted", "identity"),
    "ADD_GROUP": ("Group Added", "identity"), "DEL_GROUP": ("Group Deleted", "identity"),
    "USER_CHAUTHTOK": ("Password Changed", "identity"), "USER_MGMT": ("Account Changed", "identity"),
    "GRP_MGMT": ("Group Changed", "identity"), "DAEMON_START": ("Audit Daemon Started", "security config"),
    "DAEMON_END": ("Audit Daemon Stopped", "security config"),
}

ARCHES = {"c000003e": "x86_64", "40000003": "i386", "c00000b7": "aarch64", "40000028": "arm"}
_X86_64 = {
    2: "open", 44: "sendto", 59: "execve", 76: "truncate", 77: "ftruncate", 82: "rename", 83: "mkdir", 84: "rmdir",
    85: "creat", 86: "link", 87: "unlink", 88: "symlink", 90: "chmod", 91: "fchmod", 92: "chown", 93: "fchown",
    94: "lchown", 132: "utime", 133: "mknod", 175: "init_module", 176: "delete_module", 188: "setxattr",
    189: "lsetxattr", 190: "fsetxattr", 197: "removexattr", 198: "lremovexattr", 199: "fremovexattr",
    235: "utimes", 257: "openat", 258: "mkdirat", 259: "mknodat", 260: "fchownat", 261: "futimesat",
    263: "unlinkat", 264: "renameat", 265: "linkat", 266: "symlinkat", 268: "fchmodat", 280: "utimensat",
    313: "finit_module", 316: "renameat2", 322: "execveat", 437: "openat2", 452: "fchmodat2",
}
_I386 = {
    5: "open", 8: "creat", 9: "link", 10: "unlink", 11: "execve", 15: "chmod", 16: "lchown", 38: "rename",
    39: "mkdir", 40: "rmdir", 83: "symlink", 92: "truncate", 93: "ftruncate", 94: "fchmod", 95: "fchown",
    128: "init_module", 129: "delete_module", 182: "chown", 198: "lchown", 207: "fchown", 212: "chown",
    226: "setxattr", 227: "lsetxattr", 228: "fsetxattr", 235: "removexattr", 295: "openat", 296: "mkdirat",
    298: "fchownat", 301: "unlinkat", 302: "renameat", 303: "linkat", 304: "symlinkat", 306: "fchmodat",
    320: "utimensat", 350: "finit_module", 353: "renameat2", 358: "execveat", 437: "openat2",
}
_AARCH64 = {
    5: "setxattr", 6: "lsetxattr", 7: "fsetxattr", 14: "removexattr", 33: "mknodat", 34: "mkdirat",
    35: "unlinkat", 36: "symlinkat", 37: "linkat", 38: "renameat", 45: "truncate", 46: "ftruncate",
    52: "fchmod", 53: "fchmodat", 54: "fchownat", 55: "fchown", 56: "openat", 88: "utimensat",
    105: "init_module", 106: "delete_module", 221: "execve", 273: "finit_module", 276: "renameat2",
    281: "execveat", 437: "openat2",
}
_X86_64.update({42: "connect", 43: "accept", 101: "ptrace", 105: "setuid", 272: "unshare", 288: "accept4",
                308: "setns", 319: "memfd_create", 321: "bpf", 323: "userfaultfd"})
_I386.update({23: "setuid", 26: "ptrace", 213: "setuid", 310: "unshare", 346: "setns", 356: "memfd_create",
              357: "bpf", 362: "connect", 364: "accept4", 374: "userfaultfd"})
_AARCH64.update({97: "unshare", 117: "ptrace", 146: "setuid", 202: "accept", 203: "connect", 242: "accept4",
                 268: "setns", 279: "memfd_create", 280: "bpf", 282: "userfaultfd"})
_PTRACE_ATTACH = (4, 5, 16, 0x4206)   # POKETEXT, POKEDATA, ATTACH, SEIZE
_OPERATIONS = {"connect": "Network Connect", "accept": "Network Accept", "accept4": "Network Accept",
               "setuid": "User Changed", "setns": "Namespace Changed", "unshare": "Namespace Changed",
               "userfaultfd": "Userfaultfd Opened", "memfd_create": "Memory File Created"}
SYSCALLS = {"x86_64": _X86_64, "i386": _I386, "aarch64": _AARCH64}
ERRORS = {1: "operation not permitted", 2: "no such file or directory", 13: "permission denied",
          16: "device or resource busy", 17: "file exists", 30: "read-only file system",
          39: "directory not empty"}
# open(2) flags that mean the file can be changed: O_WRONLY, O_RDWR, O_TRUNC, O_APPEND.
_WRITE_FLAGS = 0x1 | 0x2 | 0x200 | 0x400
_AT_REMOVEDIR = 0x200

HEADER = re.compile(r"^(?:node=(?P<node>\S+) )?type=(?P<type>\S+) msg=audit\((?P<time>\d{1,11}(?:\.\d+)?)"
                    r":(?P<serial>\d+)\):\s?(?P<body>.*)$", re.S)
_FIELD = re.compile(r"([A-Za-z0-9_\-\[\]]+)=(\"[^\"]*\"|'[^']*'|\S*)")
_HEX = re.compile(r"(?:[0-9A-Fa-f]{2})+")
# The kernel writes these as hex, without quotes, when they hold spaces or other unusual bytes.
_ENCODED = {"name", "cwd", "comm", "exe", "proctitle", "acct", "cmd", "key", "path", "dir"}


# --- Redaction --------------------------------------------------------------------------------

_SECRET_WORD = r"(?:password|passwd|passphrase|pwd|secret|token|api[_-]?key|credential|private[_-]?key)"
_OPTION = re.compile(rf"--?[\w-]*{_SECRET_WORD}[\w-]*", re.I)
_ASSIGNED = re.compile(rf"([\w.-]*{_SECRET_WORD}[\w.-]*=)(?!\[REDACTED\]).+", re.I | re.S)
# The same inside one argument, such as sh -c "tool --password x".
_INLINE = re.compile(rf"(--[\w-]*{_SECRET_WORD}[\w-]*(?:\s+|=)|\b[\w]*{_SECRET_WORD}[\w]*=)"
                     r"(?!\[REDACTED\])(\"[^\"]*\"|'[^']*'|[^\s;&|]+)", re.I)
_TOKENS = re.compile(
    r"\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}|\bxox[abprs]-[A-Za-z0-9-]{10,}"
    r"|\bsk-[A-Za-z0-9_-]{20,}|\b[sr]k_live_[A-Za-z0-9]{10,}|\beyJ[\w-]{8,}\.eyJ[\w-]{8,}\.[\w-]{8,}"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)", re.S)
# Programs whose short option holds a password or a password hash: program -> (option, may be glued to the value).
_SHORT = {"sshpass": ("-p", True), "mysql": ("-p", True), "mysqldump": ("-p", True), "mariadb": ("-p", True),
          "useradd": ("-p", False), "usermod": ("-p", False)}


def redact_text(text):
    if not text:
        return text
    text = _TOKENS.sub("[REDACTED]", text)
    return redact(_INLINE.sub(r"\1[REDACTED]", text))


def redact_args(args):
    """An argument list with recognised secrets replaced."""
    if not args:
        return args
    program = posixpath.basename(args[0])
    short, glued = _SHORT.get(program, (None, False))
    out, hide_next, user_next = [], False, False
    for arg in args:
        if hide_next:
            out.append("[REDACTED]")
            hide_next = False
            continue
        if user_next:   # curl -u name:password
            user_next = False
            name, colon, _ = arg.partition(":")
            out.append(f"{name}:[REDACTED]" if colon else arg)
            continue
        if _OPTION.fullmatch(arg) or (short and arg == short):
            hide_next = True
        elif program == "curl" and arg in ("-u", "--user", "--proxy-user", "-U"):
            user_next = True
        elif short and glued and arg.startswith(short) and len(arg) > len(short):
            arg = short + "[REDACTED]"
        else:
            arg = redact_text(_ASSIGNED.sub(r"\1[REDACTED]", arg))
        out.append(arg)
    return out


# --- Records ----------------------------------------------------------------------------------

def _decode(name, value):
    """A field's text: quotes removed, hex decoded, "(null)" and "?" as None."""
    if value[:1] in "\"'" and value[-1:] == value[:1] and len(value) > 1:
        return value[1:-1]
    if value in ("(null)", "?", ""):
        return None
    encoded = name in _ENCODED or re.fullmatch(r"a\d+(?:\[\d+\])?", name)
    if encoded and _HEX.fullmatch(value):
        return bytes.fromhex(value).decode("utf-8", "replace")
    return value


class Record:
    def __init__(self, line, match):
        self.line, self.type = line, match["type"]
        self.node, self.time, self.serial = match["node"], match["time"], match["serial"]
        # An enriched log appends names (AUID="kali") after byte 0x1D.
        body, _, enriched = match["body"].partition("\x1d")
        self.raw_fields = dict(_FIELD.findall(body))
        self.names = {k: v.strip('"') for k, v in _FIELD.findall(enriched)}
        inner = self.raw_fields.get("msg", "")
        if inner.startswith("'"):   # records from programs nest their fields in msg='...'
            self.raw_fields.update(_FIELD.findall(inner[1:-1]))
        self.fields = {k: (_decode(k, v) if self.type != "SYSCALL" or k in _ENCODED else v)
                       for k, v in self.raw_fields.items()}

    def get(self, name):
        return self.fields.get(name)


def event_key(record):
    return record.node or "", record.time, record.serial


def parse_line(line):
    match = HEADER.match(line.rstrip("\r\n"))
    return Record(line.strip("\r\n "), match) if match else None


def _number(value, base=10):
    try:
        number = int(value, base)
    except (TypeError, ValueError):
        return None
    return number if -(2 ** 63) <= number < 2 ** 63 else None


def _execve_args(records):
    """Arguments of the EXECVE records, long ones joined from their a1[0]=, a1[1]= pieces."""
    fields = {}
    for record in records:
        fields.update(record.raw_fields)
    pieces = {}
    for name, value in fields.items():
        found = re.fullmatch(r"a(\d+)(?:\[(\d+)\])?", name)
        if found:
            pieces[(int(found[1]), int(found[2] or 0))] = value
    args = {}
    for (index, _), value in sorted(pieces.items()):
        quoted = value.startswith('"')
        args.setdefault(index, []).append((quoted, value.strip('"') if quoted else value))
    out = []
    for index in sorted(args):
        parts = args[index]
        text = "".join(value for _, value in parts)
        if not parts[0][0] and _HEX.fullmatch(text):
            text = bytes.fromhex(text).decode("utf-8", "replace")
        out.append(text)
    return out


def _quote(args):
    return " ".join(f'"{a}"' if " " in a or not a else a for a in args)


def _redacted_lines(records, exec_args, safe_args):
    """The raw records with secrets replaced. A record is only rewritten when something in it was secret."""
    lines, rewrote_execve = [], False
    for record in records:
        line = record.line
        head = line[:line.index("):") + 2]
        if record.type == "EXECVE" and safe_args != exec_args:
            if rewrote_execve:
                continue   # the pieces of one long argument list are all in the first line now
            rewrote_execve = True
            line = f"{head} argc={len(safe_args)} " + " ".join(f'a{i}="{a}"' for i, a in enumerate(safe_args))
        elif record.type in ("TTY", "USER_TTY") and record.raw_fields.get("data"):
            line = line.replace(record.raw_fields["data"], '"[REDACTED]"')   # typed keys, passwords included
        else:
            for name in ("proctitle", "cmd"):
                value = record.fields.get(name)
                if value and record.raw_fields.get(name):
                    safe = " ".join(redact_args(value.split("\0"))) if name == "proctitle" else redact_text(value)
                    if safe != value.replace("\0", " "):
                        line = line.replace(record.raw_fields[name], f'"{safe}"')
        lines.append(redact(line))
    return lines


def _full_path(name, parent, cwd):
    if not name:
        return None
    if not name.startswith("/"):
        base = parent if parent and parent.startswith("/") else cwd
        if base:
            name = posixpath.join(base, name)
    return posixpath.normpath(name)


def _paths(records, cwd):
    """[(nametype, full path)] of the PATH records, in item order."""
    items = sorted((r for r in records if r.type == "PATH"), key=lambda r: _number(r.get("item")) or 0)
    parents = [r.get("name") for r in items if r.get("nametype") == "PARENT"]
    parent = parents[0] if len(set(parents)) == 1 else None
    out = []
    for r in items:
        kind = r.get("nametype") or "UNKNOWN"
        path = _full_path(r.get("name"), None if kind == "PARENT" else parent, cwd)
        if path:
            out.append((kind, path))
    return out


def _operation(syscall, syscall_record, paths):
    """(operation, main path, other paths) of a system call."""
    targets = [(kind, path) for kind, path in paths if kind != "PARENT"]
    created = [path for kind, path in targets if kind == "CREATE"]
    deleted = [path for kind, path in targets if kind == "DELETE"]
    main = (created or deleted or [path for _, path in targets] or [None])[-1]
    flags = {i: _number(syscall_record.get(f"a{i}"), 16) or 0 for i in (0, 1, 2)}

    if syscall in ("init_module", "finit_module"):
        operation, main = "Kernel Module Loaded", None if syscall == "init_module" else main
    elif syscall == "delete_module":
        operation, main = "Kernel Module Unloaded", None
    elif syscall in ("execve", "execveat"):
        operation, main = "Process Executed", None
    elif syscall in ("rename", "renameat", "renameat2"):
        # A rename onto an existing file deletes that name and creates it again.
        if created:
            main = created[-1]
            sources = [path for path in deleted if path != main]
        else:   # a failed rename has no CREATE record
            main, sources = ([path for _, path in targets] or [None])[-1], [path for _, path in targets][:-1]
        operation = "File Replaced" if created and main in deleted else "File Renamed"
        return operation, main, sources
    elif syscall in ("unlink", "unlinkat", "rmdir"):
        directory = syscall == "rmdir" or (syscall == "unlinkat" and flags[2] & _AT_REMOVEDIR)
        operation = "Directory Deleted" if directory else "File Deleted"
    elif syscall in ("mkdir", "mkdirat"):
        operation = "Directory Created"
    elif syscall in ("creat", "mknod", "mknodat"):
        operation = "File Created" if created or syscall != "creat" else "File Modified"
    elif syscall in ("open", "openat", "openat2"):
        mode = flags[1] if syscall == "open" else flags[2]
        if created:
            operation = "File Created"
        elif syscall == "openat2":
            operation = "File Accessed"   # its flags are in a structure that auditd does not record
        else:
            operation = "File Modified" if mode & _WRITE_FLAGS else "File Opened"
    elif syscall in _OPERATIONS:
        operation, main = _OPERATIONS[syscall], None
    elif syscall == "ptrace":
        operation, main = ("Trace Me Requested" if flags[0] == 0 else
                           "Process Attached" if flags[0] in _PTRACE_ATTACH else "System Call ptrace"), None
    elif syscall == "bpf":
        operation, main = "Kernel Program Loaded" if flags[0] == 5 else "System Call bpf", None
    elif syscall in ("truncate", "ftruncate"):
        operation = "File Modified"
    elif syscall in ("chmod", "fchmod", "fchmodat", "fchmodat2"):
        mode = flags[2] if syscall.startswith("fchmodat") else flags[1]
        operation = "Setuid Bit Set" if mode & 0o6000 else "File Permissions Changed"
    elif syscall in ("chown", "fchown", "lchown", "fchownat"):
        operation = "File Ownership Changed"
    elif syscall in ("link", "linkat", "symlink", "symlinkat"):
        operation = "Link Created"
    elif syscall and ("xattr" in syscall or "utime" in syscall):
        operation = "File Attributes Changed"
    else:
        operation = f"System Call {syscall}"
    others = [path for _, path in targets if path != main]
    return operation, main, list(dict.fromkeys(others))


def socket_address(saddr):
    """(ip, port) of a SOCKADDR record, or (None, None) for anything that is not IPv4 or IPv6."""
    try:
        raw = bytes.fromhex(saddr or "")
    except ValueError:
        return None, None
    if len(raw) >= 8 and raw[:2] == b"\x02\x00":
        return str(ipaddress.IPv4Address(raw[4:8])), int.from_bytes(raw[2:4], "big")
    if len(raw) >= 24 and raw[:2] == b"\x0a\x00":
        address = ipaddress.IPv6Address(raw[8:24])
        return str(address.ipv4_mapped or address), int.from_bytes(raw[2:4], "big")
    return None, None


def _account(record, field):
    """(numeric id, name) of an id field; the unset id has no name."""
    number = _number(record.get(field))
    if number is None or number == UNSET:
        return number, None
    name = record.names.get(field.upper())
    return number, name if name and name != "unset" else f"uid:{number}"


def build_event(records, default_source, host):
    """One Watchpost event from the records of one audit event, or None when there is only an EOE."""
    by_type = {}
    for record in records:
        if record.type != "EOE":
            by_type.setdefault(record.type, []).append(record)
    if not by_type:
        return None
    records = [r for r in records if r.type != "EOE"]
    syscall = by_type.get("SYSCALL", [None])[0]
    config = by_type.get("CONFIG_CHANGE", [None])[0]
    first = syscall or config or records[0]
    who = syscall or next((r for r in records if r.get("auid") or r.get("uid")), first)

    cwd = next((r.get("cwd") for r in by_type.get("CWD", [])), None)
    exec_args = _execve_args(by_type.get("EXECVE", []))
    title = next((r.get("proctitle") for r in by_type.get("PROCTITLE", []) if r.get("proctitle")), None)
    command = next((r.get("cmd") for r in by_type.get("USER_CMD", [])), None)
    safe_args = redact_args(exec_args)
    if exec_args:
        cmdline = _quote(safe_args)
    elif title:
        cmdline = _quote(redact_args(title.rstrip("\0").split("\0")))
    else:
        cmdline = redact_text(command)

    paths = _paths(records, cwd)
    arch = ARCHES.get(syscall.get("arch"), syscall.get("arch")) if syscall else None
    name = None
    if syscall:
        number = _number(syscall.get("syscall"))
        name = syscall.names.get("SYSCALL") or SYSCALLS.get(arch, {}).get(number) or syscall.get("syscall")

    key = next((r.get("key") for r in (syscall, config) if r and r.get("key")), None)
    keys = [k for k in (key or "").split("\x01") if k]
    category = next((KEY_CATEGORIES[k] for k in keys if k in KEY_CATEGORIES), None)

    exe = next((r.get("exe") for r in (syscall, *records) if r and r.get("exe")), None)
    file_path, related = None, []
    rule_change = config.get("op") if config else None
    if rule_change in ("add_rule", "remove_rule") or (config and not syscall):
        operation = {"add_rule": "Audit Rule Added", "remove_rule": "Audit Rule Removed"}.get(
            rule_change, "Audit Configuration Changed")
        category = category or "security config"
        file_path = config.get("path") or config.get("dir")
    elif syscall:
        operation, file_path, related = _operation(name, syscall, paths)
    else:
        kind = next((r.type for r in records if r.type in RECORD_OPERATIONS), records[0].type)
        operation, default_category = RECORD_OPERATIONS.get(kind, (kind, None))
        category = category or default_category
    if not category and name in ("init_module", "finit_module", "delete_module"):
        category = "kernel"
    elif name in ("execve", "execveat") and (not category or category == "process"):
        category = "privilege" if posixpath.basename(exe or "") in ("sudo", "su") else "process"

    if operation in ("Kernel Module Loaded", "Kernel Module Unloaded"):
        module = next((r.get("name") for r in by_type.get("KERN_MODULE", [])), None)
        file_path = file_path or module

    dest_ip = dest_port = None
    if name in ("connect", "accept", "accept4"):
        dest_ip, dest_port = socket_address(next((r.get("saddr") for r in by_type.get("SOCKADDR", [])), None))

    success = syscall.get("success") if syscall else next((r.get("res") for r in records if r.get("res")), None)
    outcome = {"yes": "success", "success": "success", "1": "success",
               "no": "failure", "failed": "failure", "0": "failure"}.get(success)
    exit_code = _number(syscall.get("exit")) if syscall else None

    if syscall and name in ("execve", "execveat"):
        event_type = "process_start"
    elif operation in ("Kernel Module Loaded", "Kernel Module Unloaded"):
        event_type = "process_start"
    elif syscall and file_path and not operation.startswith(("Audit ", "System Call ")):
        event_type = "file_access"
    else:
        event_type = "other"

    uid, uid_name = _account(who, "uid")
    euid, effective_user = _account(who, "euid")
    auid, login_name = _account(who, "auid")
    # USER_AUTH and friends name the account they are about.
    account = next((r.get("acct") for r in records if r.get("acct")), None) if not syscall else None
    user = account or login_name or uid_name
    address = next((r.get("addr") for r in records if not syscall and r.get("addr")), None)
    session = who.get("ses")
    pid, ppid = _number(who.get("pid")), _number(who.get("ppid"))
    tty = who.get("tty") or who.get("terminal")

    # Partial: the record that says what happened, or a path it promised, has not arrived.
    kernel_parts = {"PATH", "CWD", "PROCTITLE", "EXECVE", "SOCKADDR", "KERN_MODULE"}
    partial = not syscall and set(by_type) <= kernel_parts
    if syscall and len(by_type.get("PATH", [])) < (_number(syscall.get("items")) or 0):
        partial = True

    message = [f"{operation}: {file_path}" if file_path else operation]
    if dest_ip:
        message.append(f"{dest_ip} port {dest_port}")
    if related:
        message.append("also " + " ".join(related))
    if outcome == "failure":
        reason = ERRORS.get(-exit_code) if exit_code is not None and exit_code < 0 else None
        message.append(f"[Failed: {reason}]" if reason else "[Failed]")
    for label, value in (("pid", pid), ("ppid", ppid), ("exe", exe), ("cmd", cmdline), ("key", ",".join(keys))):
        if value not in (None, ""):
            message.append(f"{label}={value}")

    stamp = float(records[0].time)
    return {
        "ts": iso(datetime.fromtimestamp(stamp, timezone.utc)),
        "source": default_source, "host": records[0].node or host,
        "event_type": event_type, "outcome": outcome,
        "severity": "medium" if MEDIUM_KEYS.intersection(keys) else "info",
        "user": redact_text(user), "src_ip": address, "dest_ip": dest_ip, "dest_port": dest_port, "bytes": None,
        "message": redact_text(" ".join(message))[:2000],
        "raw": "\n".join(_redacted_lines(records, exec_args, safe_args))[:RAW_LIMIT],
        "category": category, "operation": operation, "audit_key": ",".join(keys) or None,
        "audit_id": f"{records[0].time}:{records[0].serial}", "syscall": name, "arch": arch,
        "uid": uid, "euid": euid, "auid": auid, "effective_user": effective_user,
        "comm": who.get("comm"), "exe": exe, "cmdline": cmdline[:2000] if cmdline else None,
        "pid": pid, "ppid": ppid, "tty": None if tty == "(none)" else tty,
        "session_id": None if session in (None, str(UNSET)) else session, "cwd": cwd,
        "file_path": redact_text(file_path),
        "related_paths": json.dumps([redact_text(p) for p in related]) if related else None,
        "exit_code": exit_code, "partial": int(partial),
        "dedup_key": "|".join(("auditd", default_source, records[0].node or "", records[0].time, records[0].serial)),
    }


def source_host(source):
    """The agent names the audit log <host>-audit; audit records themselves carry no host name."""
    return source[:-len("-audit")] or None if source.endswith("-audit") else None


def merge(stored_raw, event):
    """A stored event completed by later records of the same audit event, or None if they add nothing."""
    old = stored_raw.split("\n")
    new = [line for line in event["raw"].split("\n") if line not in old]
    if not new:
        return None
    records = [r for r in map(parse_line, old + new) if r]
    return build_event(records, event["source"], event["host"])
