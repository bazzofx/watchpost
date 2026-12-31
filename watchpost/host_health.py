"""CPU, RAM, GPU and Ollama use of the machine Watchpost runs on, for the Agent page's Health tab.

Read on request and never stored. A figure that cannot be read is None, not zero. It describes this machine
only: an agent or Ollama installed elsewhere is not measured. Windows and Linux; the standard library only.
"""

import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request

from .agent_api import get_settings

SAMPLE_SECONDS = 0.5
_WINDOWS = sys.platform == "win32"


# Windows ---------------------------------------------------------------------------------------

if _WINDOWS:
    import ctypes
    from ctypes import wintypes

    class _FileTime(ctypes.Structure):
        _fields_ = [("low", wintypes.DWORD), ("high", wintypes.DWORD)]

        def seconds(self):
            return ((self.high << 32) | self.low) / 1e7

    class _Memory(ctypes.Structure):
        _fields_ = [("length", wintypes.DWORD), ("load", wintypes.DWORD)] + [
            (name, ctypes.c_ulonglong) for name in ("total", "available", "total_page", "available_page",
                                                    "total_virtual", "available_virtual", "extended")]

    class _Counters(ctypes.Structure):
        _fields_ = [("cb", wintypes.DWORD), ("faults", wintypes.DWORD)] + [
            (name, ctypes.c_size_t) for name in ("peak_working_set", "working_set", "peak_paged", "paged",
                                                 "peak_nonpaged", "nonpaged", "pagefile", "peak_pagefile")]

    class _Entry(ctypes.Structure):
        _fields_ = [("size", wintypes.DWORD), ("usage", wintypes.DWORD), ("pid", wintypes.DWORD),
                    ("heap", ctypes.c_size_t), ("module", wintypes.DWORD), ("threads", wintypes.DWORD),
                    ("parent", wintypes.DWORD), ("priority", ctypes.c_long), ("flags", wintypes.DWORD),
                    ("name", ctypes.c_wchar * 260)]

    _kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    _kernel.OpenProcess.restype = wintypes.HANDLE
    _kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    for _name in ("Process32FirstW", "Process32NextW"):
        getattr(_kernel, _name).argtypes = [wintypes.HANDLE, ctypes.POINTER(_Entry)]
    _kernel.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(_FileTime)] * 4
    _kernel.K32GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(_Counters), wintypes.DWORD]

    def _cpu_times():
        """(busy, total) processor seconds since boot, over all cores."""
        idle, kernel, user = _FileTime(), _FileTime(), _FileTime()
        if not _kernel.GetSystemTimes(ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)):
            raise OSError(ctypes.get_last_error(), "GetSystemTimes failed")
        total = kernel.seconds() + user.seconds()   # kernel time includes idle
        return total - idle.seconds(), total

    def _memory():
        state = _Memory(length=ctypes.sizeof(_Memory))
        if not _kernel.GlobalMemoryStatusEx(ctypes.byref(state)):
            raise OSError(ctypes.get_last_error(), "GlobalMemoryStatusEx failed")
        return state.total, state.total - state.available

    def _process_table():
        """{pid: (parent pid, name)}."""
        snapshot = _kernel.CreateToolhelp32Snapshot(2, 0)
        if snapshot == wintypes.HANDLE(-1).value:
            return {}
        table, entry = {}, _Entry(size=ctypes.sizeof(_Entry))
        try:
            more = _kernel.Process32FirstW(snapshot, ctypes.byref(entry))
            while more:
                table[entry.pid] = (entry.parent, entry.name)
                more = _kernel.Process32NextW(snapshot, ctypes.byref(entry))
        finally:
            _kernel.CloseHandle(snapshot)
        return table

    def _process_usage(pid):
        """(processor seconds, resident bytes), or None for a process this user may not read."""
        handle = _kernel.OpenProcess(0x1000, False, pid)   # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return None
        try:
            created, ended, kernel, user = (_FileTime() for _ in range(4))
            counters = _Counters(cb=ctypes.sizeof(_Counters))
            if not (_kernel.GetProcessTimes(handle, ctypes.byref(created), ctypes.byref(ended),
                                            ctypes.byref(kernel), ctypes.byref(user))
                    and _kernel.K32GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb)):
                return None
            return kernel.seconds() + user.seconds(), counters.working_set
        finally:
            _kernel.CloseHandle(handle)

# Linux -----------------------------------------------------------------------------------------

else:
    def _read(path):
        with open(path, encoding="utf-8", errors="replace") as handle:
            return handle.read()

    def _cpu_times():
        values = [int(v) for v in _read("/proc/stat").split("\n", 1)[0].split()[1:9]]
        hz = os.sysconf("SC_CLK_TCK")
        return (sum(values) - values[3] - values[4]) / hz, sum(values) / hz   # less idle and iowait

    def _memory():
        fields = {line.split(":")[0]: int(line.split()[1]) * 1024
                  for line in _read("/proc/meminfo").splitlines() if ":" in line}
        return fields["MemTotal"], fields["MemTotal"] - fields["MemAvailable"]

    def _stat(pid):
        # The name is in brackets and may hold spaces, so split after the last bracket.
        head, rest = _read(f"/proc/{pid}/stat").rsplit(")", 1)
        return head.split("(", 1)[1], rest.split()

    def _process_table():
        table = {}
        for entry in os.listdir("/proc"):
            if entry.isdigit():
                try:
                    name, rest = _stat(entry)
                    table[int(entry)] = (int(rest[1]), name)
                except (OSError, ValueError, IndexError):
                    continue
        return table

    def _process_usage(pid):
        try:
            rest = _stat(pid)[1]
            return (int(rest[11]) + int(rest[12])) / os.sysconf("SC_CLK_TCK"), \
                int(rest[21]) * os.sysconf("SC_PAGE_SIZE")
        except (OSError, ValueError, IndexError):
            return None


# Readings --------------------------------------------------------------------------------------

def _family(table, prefix):
    """The processes whose name starts with `prefix`, and all their children (Ollama's model runner)."""
    found = {pid for pid, (_, name) in table.items() if name.lower().startswith(prefix)}
    while True:
        more = {pid for pid, (parent, _) in table.items() if parent in found and pid not in found}
        if not more:
            return found
        found |= more


def _usage_of(pids):
    return {pid: usage for pid in pids if (usage := _process_usage(pid)) is not None}


def _percent(part, whole):
    return round(max(0.0, min(100.0, 100 * part / whole)), 1) if whole > 0 else None


def sample(seconds=SAMPLE_SECONDS):
    """Machine CPU and RAM, and what Ollama's processes take of them, measured over `seconds`."""
    out = {"cpu_percent": None, "cpu_count": os.cpu_count() or 1, "ram_total": None, "ram_used": None,
           "ollama": {"processes": 0, "cpu_percent": None, "ram_used": None}}
    try:
        out["ram_total"], out["ram_used"] = _memory()
        pids = _family(_process_table(), "ollama")
        busy, total = _cpu_times()
        before = _usage_of(pids)
        time.sleep(seconds)
        busy_after, total_after = _cpu_times()
        after = _usage_of(pids)
    except (OSError, ValueError, KeyError, IndexError):
        return out
    out["cpu_percent"] = _percent(busy_after - busy, total_after - total)
    if after:
        spent = sum(after[pid][0] - before[pid][0] for pid in after if pid in before)
        out["ollama"] = {"processes": len(after), "cpu_percent": _percent(spent, total_after - total),
                         "ram_used": sum(rss for _, rss in after.values())}
    return out


def parse_gpus(text):
    """nvidia-smi's CSV: name, load %, memory used MiB, memory total MiB, temperature."""
    gpus = []
    for line in text.splitlines():
        parts = [p.strip() for p in line.split(",")]
        if len(parts) != 5:
            continue
        load, used, total, temp = (int(p) if p.isdigit() else None for p in parts[1:])
        gpus.append({"name": parts[0], "percent": load, "temperature": temp,
                     "memory_used": None if used is None else used * 1024 * 1024,
                     "memory_total": None if total is None else total * 1024 * 1024})
    return gpus


def gpus():
    """NVIDIA cards only. An empty list means none was found or it could not be read."""
    tool = shutil.which("nvidia-smi")
    if not tool:
        return []
    try:
        done = subprocess.run(
            [tool, "--query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu",
             "--format=csv,noheader,nounits"], capture_output=True, text=True, timeout=5,
            creationflags=subprocess.CREATE_NO_WINDOW if _WINDOWS else 0)
    except (OSError, subprocess.SubprocessError):
        return []
    return parse_gpus(done.stdout) if done.returncode == 0 else []


def _ollama_get(base, path):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(base + path, timeout=2) as response:
        return json.loads(response.read(1_000_000))


def ollama_status(base=None):
    """Whether Ollama answers, and the models it holds in memory now."""
    base = (base or os.environ.get("OLLAMA_URL") or "http://127.0.0.1:11434").rstrip("/")
    out = {"running": False, "version": None, "models": []}
    if not base.startswith(("http://", "https://")):
        return out
    try:
        out["version"] = str(_ollama_get(base, "/api/version")["version"])[:64]
        out["running"] = True
        for model in _ollama_get(base, "/api/ps").get("models") or []:
            out["models"].append({"name": str(model.get("name", ""))[:128], "size": int(model.get("size") or 0),
                                  "size_vram": int(model.get("size_vram") or 0),
                                  "expires_at": str(model.get("expires_at") or "")[:40]})
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        pass
    return out


def agent_usage(conn):
    """What the agent asked of the model, from the runs it reported, beside its limits."""
    settings = get_settings(conn)["settings"]

    def since(period):
        row = conn.execute("SELECT COALESCE(SUM(model_calls), 0) AS calls, COALESCE(SUM(tokens), 0) AS tokens"
                           " FROM agent_runs WHERE finished_at >= strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?)",
                           (period,)).fetchone()
        return dict(row)

    latency = conn.execute("SELECT AVG(latency_ms) FROM (SELECT latency_ms FROM agent_findings"
                           " WHERE latency_ms > 0 ORDER BY updated_at DESC LIMIT 20)").fetchone()[0]
    return {"model": settings["model"], "hour": since("-1 hour"), "day": since("-1 day"),
            "max_calls_per_hour": settings["max_model_calls_per_hour"],
            "max_tokens_per_day": settings["max_tokens_per_day"],
            "latency_ms": None if latency is None else int(latency)}


def report(conn):
    machine = sample()
    processes = machine.pop("ollama")
    return {"machine": {**machine, "gpus": gpus()}, "ollama": {**ollama_status(), **processes},
            "agent": agent_usage(conn)}
