"""Start and stop the watchpost-agent program, and Ollama, from the Agent page.

Only on the machine Watchpost runs on, and only fixed commands: nothing in a request reaches a command line.
The agent is a separate process that asks for its settings every few seconds, which is how Watchpost knows it
is running and how it is told to stop. Pausing is the "Agent on" setting (agent_api.py), not handled here.
"""

import ipaddress
import os
import shutil
import subprocess
import sys
import threading
import time
import urllib.request
import uuid
import json
from pathlib import Path
from urllib.parse import urlparse

from .host_health import ollama_status

AGENT_DIR = Path(__file__).resolve().parent.parent / "watchpost-agent"
INSTALL_URL = "https://ollama.com/download"
ALREADY_RUNNING = 3          # the agent's exit code when another copy holds its lock
OLLAMA_WAIT_SECONDS = 20
AGENT_SETTLE_SECONDS = 2.0   # long enough for a missing or wrong token to end the process
_WINDOWS = os.name == "nt"


def find_ollama():
    """The ollama program, or None. A service's PATH often misses the per-user Windows install."""
    found = shutil.which("ollama")
    if found:
        return found
    local = os.environ.get("LOCALAPPDATA")
    places = [Path(local) / "Programs" / "Ollama" / "ollama.exe"] if _WINDOWS and local else \
             [Path("/usr/local/bin/ollama"), Path("/opt/homebrew/bin/ollama")]
    return next((str(p) for p in places if p.is_file()), None)


def _loopback(host):
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _spawn(command, env, cwd=None, output=None):
    """A process of its own: Ctrl+C in Watchpost's window does not reach it, and it has no window."""
    options = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW} if _WINDOWS \
        else {"start_new_session": True}
    out = output if output is not None else subprocess.DEVNULL
    return subprocess.Popen(command, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=out,
                            stderr=subprocess.STDOUT, **options)


def missing_model(base, model):
    """Whether Ollama answers and does not list the model. False when it cannot be told."""
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(base + "/api/tags", timeout=3) as response:
            names = {str(m.get("name", "")) for m in json.loads(response.read(1_000_000)).get("models") or []}
    except (OSError, ValueError, TypeError, AttributeError):
        return False
    return model not in names and f"{model}:latest" not in names


class Result(dict):
    def __init__(self, ok, message, **more):
        super().__init__(ok=ok, message=message, **more)


class AgentProcess:
    """One per server. Everything it knows is in memory: a restarted server learns it again from the agent."""

    def __init__(self, port, host="", agent_dir=AGENT_DIR, clock=time.monotonic):
        self.port, self.host, self.dir, self.clock = port, host, Path(agent_dir), clock
        self.born = clock()
        self.seen = None
        self.stop_token = None
        self.queue = None
        self.proc = None
        self.lock = threading.Lock()

    # What the running agent tells us -----------------------------------------------------------

    def polled(self, stopping=False):
        """The agent asked for its settings. `stopping` is its last request before it exits."""
        self.seen = None if stopping else self.clock()
        if stopping:
            self.born = float("-inf")   # known to be gone, not merely unheard of

    def report_queue(self, report):
        """The agent's count of findings waiting for the model. It also shows the agent is alive mid-pass."""
        self.queue = {**report, "at": self.clock()}
        self.seen = self.clock()

    def queue_now(self):
        """The last report with the seconds left until the next pass, or None when there is none to trust."""
        if self.queue is None or self.clock() - self.queue["at"] > 900:
            return None
        left = self.queue["next_seconds"] - (self.clock() - self.queue["at"])
        return {"waiting": self.queue["waiting"], "analysing": self.queue["analysing"], "next_in": max(0, round(left))}

    def running(self, poll_seconds):
        """True, False, or None while a new server has not yet heard either way."""
        if self.proc is not None and self.proc.poll() is None:
            return True
        window = 2 * poll_seconds + 15
        if self.seen is not None:
            return self.clock() - self.seen <= window
        return None if self.clock() - self.born <= window else False

    # Start -------------------------------------------------------------------------------------

    def ensure_ollama(self):
        base = (os.environ.get("OLLAMA_URL") or "http://127.0.0.1:11434").rstrip("/")
        if ollama_status(base)["running"]:
            return Result(True, "Ollama is running", ollama_url=base)
        parsed = urlparse(base)
        if not _loopback(parsed.hostname or ""):
            return Result(False, f"Ollama at {base} is not answering, and Watchpost can only start it on this "
                                 "machine. Start it there.", reason="ollama_remote")
        exe = find_ollama()
        if not exe:
            return Result(False, "Ollama is not installed on this machine. Install it, then press Start again.",
                          reason="not_installed", install_url=INSTALL_URL,
                          install_command="winget install Ollama.Ollama" if _WINDOWS
                          else "curl -fsSL https://ollama.com/install.sh | sh")
        try:
            served = _spawn([exe, "serve"], {**os.environ, "OLLAMA_HOST": parsed.netloc})
        except OSError as exc:
            return Result(False, f"Ollama is installed but could not be started: {exc}", reason="ollama_failed")
        deadline = time.monotonic() + OLLAMA_WAIT_SECONDS
        while time.monotonic() < deadline:
            if ollama_status(base)["running"]:
                return Result(True, "Ollama was started", ollama_url=base)
            if served.poll() is not None:
                break
            time.sleep(0.5)
        return Result(False, "Ollama was started but is not answering. Run `ollama serve` in a terminal to see why.",
                      reason="ollama_failed")

    def start_ollama(self):
        """Ollama alone, for when it stopped under a running agent."""
        with self.lock:
            result = self.ensure_ollama()
            result.pop("ollama_url", None)
            return result

    def start(self, settings):
        """Ollama first, then the agent. Safe to repeat: what already runs is left alone."""
        with self.lock:
            ollama = self.ensure_ollama()
            if not ollama["ok"]:
                return ollama
            base = ollama.pop("ollama_url")
            notes = [ollama["message"]]
            if settings["llm_enabled"] and missing_model(base, settings["model"]):
                notes.append(f"the model is not downloaded yet: run `ollama pull {settings['model']}`")
            if self.running(settings["fast_poll_seconds"]):
                return Result(True, ". ".join(["The agent is running", *notes]))
            launched = self._launch(base)
            if not launched["ok"]:
                return launched
            return Result(True, ". ".join([launched["message"], *notes]))

    def _launch(self, ollama_url):
        program = self.dir / "main.py"
        if not program.is_file():
            return Result(False, f"The agent is not installed here: {program} is missing.", reason="no_agent")
        address = "127.0.0.1" if self.host in ("", "0.0.0.0", "::") or _loopback(self.host) else self.host
        env = {**os.environ, "OLLAMA_URL": ollama_url,
               "WATCHPOST_URL": os.environ.get("WATCHPOST_URL") or f"http://{address}:{self.port}"}
        data = Path(env.get("AGENT_DATA") or self.dir / "data")
        try:
            data.mkdir(parents=True, exist_ok=True)
            log = data / "agent.log"
            with open(log, "ab") as output:
                start = output.tell()
                self.proc = _spawn([sys.executable, "-X", "utf8", str(program)], env, cwd=str(self.dir),
                                   output=output)
        except OSError as exc:
            return Result(False, f"The agent could not be started: {exc}", reason="agent_failed")
        try:
            code = self.proc.wait(timeout=AGENT_SETTLE_SECONDS)
        except subprocess.TimeoutExpired:
            self.seen = self.clock()
            return Result(True, "The agent was started")
        self.proc = None
        if code == ALREADY_RUNNING:
            self.seen = self.clock()
            return Result(True, "The agent is already running")
        with open(log, "rb") as output:
            output.seek(start)
            said = output.read()[-600:].decode("utf-8", "replace").strip().splitlines()
        return Result(False, f"The agent stopped straight away: {said[-1] if said else f'exit code {code}'}",
                      reason="agent_failed")

    # Stop --------------------------------------------------------------------------------------

    def stop(self, poll_seconds):
        """End the agent. One started from here is ended now; any other is asked, and leaves within seconds."""
        with self.lock:
            self.stop_token = uuid.uuid4().hex
            if self.proc is not None and self.proc.poll() is None:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                self.proc = None
                self.polled(stopping=True)
                return Result(True, "The agent was stopped. Ollama is left running")
            if self.running(poll_seconds) is False:
                return Result(True, "The agent is not running")
            return Result(True, "The agent was told to stop. An agent started before this feature was added "
                                "has to be closed by hand once")
