#!/usr/bin/env python3
"""Watchpost Verbose Agent sensor: eBPF records of what auditd and the Docker collector do not see.

Needs root, Linux with eBPF tracepoints, and BCC (Debian and Ubuntu: python3-bpfcc and the kernel headers). It only
observes: nothing is blocked or changed. Records are JSON lines in the format scripts/docker_collector.py writes.

  sensor_exec      a program start inside a container, or one whose environment holds a watched variable
  sensor_file      an executable file created inside a container
  sensor_packet    a packet socket created inside a container
  sensor_connect   a network connection made from a container
  sensor_redirect  stdin, stdout or stderr of a container process pointed at a network connection

Only the variables in ENV_NAMES are read out of the kernel's view of an environment; no other variable is written,
because environments hold passwords and keys.

    sudo python3 verbose_sensor.py --check     # load the probes, then leave: does this kernel work?
    sudo python3 verbose_sensor.py --log /var/log/watchpost-sensor/sensor.log
"""

import argparse
import ipaddress
import json
import os
import re
import shlex
import socket
import sys
import time
from pathlib import Path

LOG = "/var/log/watchpost-sensor/sensor.log"
MAX_BYTES = 10 * 1024 * 1024
# The variables the runtime rules read. Keep in step with ENV_NAMES in watchpost/docker_events.py.
ENV_NAMES = ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "GLIBC_TUNABLES")
MAX_ARGS, MAX_ENV = 20, 64
_CONTAINER = re.compile(r"(?:docker[-/]|containers/|cri-containerd[-:]|crio-|libpod-|/)([0-9a-f]{64})")
_SECRET = re.compile(r"((?:password|passwd|secret|token|api[_-]?key)[\w-]*(?:=|\s+))(\S+)", re.I)
_USERINFO = re.compile(r"(://)[^/@\s]+@")
_NAMESPACE = "var/run/secrets/kubernetes.io/serviceaccount/namespace"
# Linux 6.19 and newer headers need -fms-extensions, as the kernel's own build does; without it struct members go
# missing and nothing compiles. The other two silence warnings those headers raise under BCC.
CFLAGS = ["-fms-extensions", "-Wno-microsoft-anon-tag", "-Wno-duplicate-decl-specifier"]

# Kinds of kernel record. ARG and ENV arrive before the EXEC they belong to.
EXEC, ARG, ENV, FILE, PACKET, CONNECT, REDIRECT = range(1, 8)

PROGRAM = r"""
#include <linux/sched.h>
#include <linux/nsproxy.h>
#include <linux/pid_namespace.h>
#include <linux/utsname.h>
#include <linux/socket.h>
#include <linux/in.h>
#include <linux/in6.h>

#define TEXT_SIZE 256

struct data_t {
    u32 kind;
    u32 pid;
    u32 ppid;
    u32 uid;
    u32 pidns;
    u32 in_container;
    u32 mode;
    s32 fd;
    u16 family;
    u16 port;
    u8 addr[16];
    char node[65];
    char text[TEXT_SIZE];
};

struct peer_t {
    u16 family;
    u16 port;
    u8 addr[16];
};

BPF_PERF_OUTPUT(events);
BPF_PERCPU_ARRAY(scratch, struct data_t, 1);
BPF_HASH(peers, u64, struct peer_t, 10240);

static inline struct data_t *start(u32 kind) {
    u32 zero = 0;
    struct data_t *data = scratch.lookup(&zero);
    if (!data)
        return 0;
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    data->kind = kind;
    data->pid = bpf_get_current_pid_tgid() >> 32;
    data->ppid = task->real_parent->tgid;
    data->uid = bpf_get_current_uid_gid();
    data->pidns = task->nsproxy->pid_ns_for_children->ns.inum;
    data->in_container = data->pidns != HOST_PIDNS;
    data->mode = 0;
    data->fd = -1;
    data->family = 0;
    data->port = 0;
    __builtin_memset(&data->addr, 0, sizeof(data->addr));
    bpf_probe_read_kernel_str(&data->node, sizeof(data->node), task->nsproxy->uts_ns->name.nodename);
    data->text[0] = 0;
    return data;
}

static inline void send(void *ctx, struct data_t *data) {
    events.perf_submit(ctx, data, sizeof(*data));
}

/* Only the variables the rules read leave the kernel. */
static inline int watched(const char *name) {
    char head[16] = {};
    bpf_probe_read_user(&head, sizeof(head) - 1, name);
    if (head[0] == 'G')
        return head[1] == 'L' && head[2] == 'I' && head[3] == 'B' && head[4] == 'C' && head[5] == '_' &&
               head[6] == 'T' && head[7] == 'U' && head[8] == 'N';
    if ((head[0] == 'H' && head[1] == 'T' && head[2] == 'T' && head[3] == 'P') ||
        (head[0] == 'h' && head[1] == 't' && head[2] == 't' && head[3] == 'p')) {
        if (head[4] == '_')
            return (head[5] | 32) == 'p' && (head[6] | 32) == 'r' && (head[7] | 32) == 'o';
        return (head[4] | 32) == 's' && head[5] == '_' && (head[6] | 32) == 'p' && (head[7] | 32) == 'r';
    }
    return 0;
}

static inline void program_start(void *ctx, const char *filename, const char *const *argv, const char *const *envp) {
    struct data_t *data = start(ARG_KIND);
    if (!data)
        return;
    int reported = 0;
#pragma unroll
    for (int i = 0; i < MAX_ENV; i++) {
        const char *item = 0;
        bpf_probe_read_user(&item, sizeof(item), &envp[i]);
        if (!item)
            break;
        if (watched(item)) {
            data->kind = ENV_KIND;
            bpf_probe_read_user_str(&data->text, sizeof(data->text), item);
            send(ctx, data);
            reported = 1;
        }
    }
    /* An ordinary program start on the host is auditd's work. */
    if (!data->in_container && !reported)
        return;
    data->kind = ARG_KIND;
#pragma unroll
    for (int i = 0; i < MAX_ARGS; i++) {
        const char *item = 0;
        bpf_probe_read_user(&item, sizeof(item), &argv[i]);
        if (!item)
            break;
        data->mode = i;
        bpf_probe_read_user_str(&data->text, sizeof(data->text), item);
        send(ctx, data);
    }
    data->kind = EXEC_KIND;
    bpf_probe_read_user_str(&data->text, sizeof(data->text), filename);
    send(ctx, data);
}

TRACEPOINT_PROBE(syscalls, sys_enter_execve) {
    program_start(args, args->filename, args->argv, args->envp);
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_execveat) {
    program_start(args, args->filename, (const char *const *)args->argv, (const char *const *)args->envp);
    return 0;
}

/* A new file that can be run, in a container. */
static inline void created(void *ctx, const char *filename, int flags, int mode) {
    if (!(flags & 0100) || !(mode & 0111))
        return;
    struct data_t *data = start(FILE_KIND);
    if (!data || !data->in_container)
        return;
    data->mode = mode & 07777;
    bpf_probe_read_user_str(&data->text, sizeof(data->text), filename);
    send(ctx, data);
}

TRACEPOINT_PROBE(syscalls, sys_enter_openat) {
    created(args, args->filename, args->flags, args->mode);
    return 0;
}

#ifdef HAS_OPEN
TRACEPOINT_PROBE(syscalls, sys_enter_open) {
    created(args, args->filename, args->flags, args->mode);
    return 0;
}
#endif

TRACEPOINT_PROBE(syscalls, sys_enter_socket) {
    if (args->family != 17) /* AF_PACKET */
        return 0;
    struct data_t *data = start(PACKET_KIND);
    if (!data || !data->in_container)
        return 0;
    data->family = 17;
    send(args, data);
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_connect) {
    struct data_t *data = start(CONNECT_KIND);
    if (!data || !data->in_container)
        return 0;
    struct sockaddr_in v4 = {};
    bpf_probe_read_user(&v4, sizeof(v4), args->uservaddr);
    struct peer_t peer = {};
    if (v4.sin_family == AF_INET) {
        __builtin_memcpy(&peer.addr, &v4.sin_addr, 4);
    } else if (v4.sin_family == AF_INET6) {
        struct sockaddr_in6 v6 = {};
        bpf_probe_read_user(&v6, sizeof(v6), args->uservaddr);
        __builtin_memcpy(&peer.addr, &v6.sin6_addr, 16);
    } else {
        return 0;
    }
    peer.family = v4.sin_family;
    peer.port = ntohs(v4.sin_port);
    u64 key = ((u64)data->pid << 32) | (u32)args->fd;
    peers.update(&key, &peer);
    data->family = peer.family;
    data->port = peer.port;
    data->fd = args->fd;
    __builtin_memcpy(&data->addr, &peer.addr, sizeof(data->addr));
    send(args, data);
    return 0;
}

static inline void redirected(void *ctx, int old, int new) {
    if (new < 0 || new > 2)
        return;
    u64 key = ((u64)(bpf_get_current_pid_tgid() >> 32) << 32) | (u32)old;
    struct peer_t *peer = peers.lookup(&key);
    if (!peer)
        return;
    struct data_t *data = start(REDIRECT_KIND);
    if (!data || !data->in_container)
        return;
    data->fd = new;
    data->family = peer->family;
    data->port = peer->port;
    bpf_probe_read_kernel(&data->addr, sizeof(data->addr), peer->addr);
    send(ctx, data);
}

#ifdef HAS_DUP2
TRACEPOINT_PROBE(syscalls, sys_enter_dup2) {
    redirected(args, args->oldfd, args->newfd);
    return 0;
}
#endif

TRACEPOINT_PROBE(syscalls, sys_enter_dup3) {
    redirected(args, args->oldfd, args->newfd);
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_close) {
    u64 key = ((u64)(bpf_get_current_pid_tgid() >> 32) << 32) | (u32)args->fd;
    peers.delete(&key);
    return 0;
}
"""


def program_text(host_pidns, has_open, has_dup2):
    """The C program with this machine's values filled in."""
    defines = {"HOST_PIDNS": host_pidns, "MAX_ARGS": MAX_ARGS, "MAX_ENV": MAX_ENV, "EXEC_KIND": EXEC,
               "ARG_KIND": ARG, "ENV_KIND": ENV, "FILE_KIND": FILE, "PACKET_KIND": PACKET, "CONNECT_KIND": CONNECT,
               "REDIRECT_KIND": REDIRECT}
    head = "".join(f"#define {name} {value}\n" for name, value in defines.items())
    head += "#define HAS_OPEN\n" if has_open else ""
    head += "#define HAS_DUP2\n" if has_dup2 else ""
    return head + PROGRAM


def redact(text):
    """A first pass before anything is written; the server redacts again."""
    return _SECRET.sub(r"\1[REDACTED]", _USERINFO.sub(r"\1[REDACTED]@", text))


class Writer:
    def __init__(self, path, host):
        self.path, self.host = Path(path), host
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, kind, container, process, ts=None):
        record = {"watchpost_docker": 1, "ts": ts or time.time(), "host": self.host, "kind": kind,
                  "container": container, "process": process}
        if self.path.exists() and self.path.stat().st_size > MAX_BYTES:
            os.replace(self.path, f"{self.path}.1")   # the shipper finishes the old file first
        handle = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
        try:
            os.write(handle, (json.dumps(record) + "\n").encode("utf-8", "replace"))
        finally:
            os.close(handle)


def _text(value):
    return bytes(value).split(b"\0", 1)[0].decode("utf-8", "replace")


class Assembler:
    """Turns kernel records into log lines. `proc` is /proc; tests give a folder."""

    def __init__(self, writer, proc=Path("/proc")):
        self.writer, self.proc = writer, proc
        self.args, self.env, self.containers = {}, {}, {}

    def container(self, pid, pidns, node):
        """(container, kubernetes namespace or None) of a process. A process that already ended is known by its PID
        namespace if an earlier one of the same container was seen, else by its host name."""
        if pidns in self.containers:
            return self.containers[pidns]
        try:
            cgroup = (self.proc / str(pid) / "cgroup").read_text(errors="replace")
        except OSError:
            cgroup = ""
        found = _CONTAINER.search(cgroup)
        kube, namespace = "kubepods" in cgroup, None
        if kube:
            try:
                namespace = (self.proc / str(pid) / "root" / _NAMESPACE).read_text().strip()[:64]
            except OSError:
                namespace = ""
        box = {"id": found[1] if found else node, "name": node, "image": "", "user": ""}
        if found:   # an unresolved one is looked for again with the next process
            self.containers[pidns] = box, namespace
        return box, namespace

    def handle(self, kind, pid, ppid, uid, pidns, in_container, mode, fd, family, port, addr, node, text):
        if kind == ARG:
            args = self.args.setdefault(pid, [])
            if mode == 0:
                args.clear()
            args.append(text)
            return
        if kind == ENV:
            name, _, value = text.partition("=")
            if name in ENV_NAMES:
                self.env.setdefault(pid, {})[name] = redact(value)[:200]
            return
        if in_container:
            box, namespace = self.container(pid, pidns, node)
        else:
            box, namespace = {"id": "", "name": "", "image": "", "user": ""}, None
        process = {"pid": pid, "ppid": ppid, "user": "root" if uid == 0 else f"uid:{uid}"}
        if namespace is not None:
            process.update(k8s=True, namespace=namespace)
        if kind == EXEC:
            argv, env = self.args.pop(pid, []), self.env.pop(pid, {})
            process.update(exe=text, cmdline=redact(shlex.join(argv or [text]))[:2000], env=env)
            self.writer.write("sensor_exec", box, process)
            return
        try:
            process["exe"] = os.readlink(self.proc / str(pid) / "exe").removesuffix(" (deleted)")
        except OSError:
            process["exe"] = ""
        if kind == FILE:
            if not text.startswith("/"):   # relative to the process's folder
                try:
                    text = os.path.join(os.readlink(self.proc / str(pid) / "cwd"), text)
                except OSError:
                    pass
            process.update(file_path=text, mode=mode)
            self.writer.write("sensor_file", box, process)
        elif kind == PACKET:
            self.writer.write("sensor_packet", box, process)
        elif kind in (CONNECT, REDIRECT):
            raw = bytes(addr)
            address = ipaddress.ip_address(raw[:4] if family == socket.AF_INET else raw[:16])
            address = getattr(address, "ipv4_mapped", None) or address
            process.update(dest_ip=str(address), dest_port=port)
            if kind == REDIRECT:
                process["fd"] = fd
            self.writer.write("sensor_connect" if kind == CONNECT else "sensor_redirect", box, process)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Record what auditd and the Docker collector do not see.")
    parser.add_argument("--log", default=LOG)
    parser.add_argument("--host", default=socket.gethostname().split(".")[0])
    parser.add_argument("--check", action="store_true", help="load the probes, then leave")
    args = parser.parse_args(argv)
    try:
        from bcc import BPF
    except ImportError:
        print("verbose sensor: BCC is missing: apt-get install -y python3-bpfcc", file=sys.stderr)
        return 1
    text = program_text(os.stat("/proc/1/ns/pid").st_ino, bool(BPF.tracepoint_exists("syscalls", "sys_enter_open")),
                        bool(BPF.tracepoint_exists("syscalls", "sys_enter_dup2")))
    try:
        bpf = BPF(text=text, cflags=CFLAGS)
    except Exception as exc:   # BCC raises a bare Exception when the program does not compile or load
        print(f"verbose sensor: the probes do not load on this kernel: {exc}", file=sys.stderr)
        return 1
    if args.check:
        print("verbose sensor: the probes load")
        return 0
    assembler = Assembler(Writer(args.log, args.host))

    def received(cpu, data, size):
        e = bpf["events"].event(data)
        assembler.handle(e.kind, e.pid, e.ppid, e.uid, e.pidns, e.in_container, e.mode, e.fd, e.family, e.port,
                         bytes(e.addr), e.node.decode("utf-8", "replace"), _text(e.text))

    def lost(count):
        print(f"verbose sensor: {count} kernel records lost; the server is too busy", file=sys.stderr)

    bpf["events"].open_perf_buffer(received, page_cnt=256, lost_cb=lost)
    while True:
        try:
            bpf.perf_buffer_poll()
        except KeyboardInterrupt:
            return 0


if __name__ == "__main__":
    sys.exit(main())
