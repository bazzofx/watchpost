"""Run the Watchpost agent. `python main.py` loops; `python main.py --once` runs one full cycle and exits."""

import argparse
import logging
import os
import sys
import time

from agent import Agent
from client import Watchpost, WatchpostError
from config import Config, ConfigError
from llm import Ollama
from state import State, iso, now

log = logging.getLogger("agent")
CONTROL_SECONDS = 5      # how soon Stop on the Agent page is noticed between checks
ALREADY_RUNNING = 3


class StopRequested(Exception):
    pass


def check_stop(config, last):
    """Stop is a value that changes each time it is pressed. The one found at start is an old request."""
    asked = config.get("stop")
    if "stop" not in last:
        last["stop"] = asked
    elif asked and asked != last["stop"]:
        raise StopRequested


def wait(watchpost, seconds, last, sleep=time.sleep):
    """Sleep until the next check, looking for Stop on the way."""
    while seconds > 0:
        nap = min(CONTROL_SECONDS, seconds)
        sleep(nap)
        seconds -= nap
        if seconds > 0:
            try:
                check_stop(watchpost.config(), last)
            except WatchpostError:
                pass   # the next check reports it


def single_instance(path):
    """Hold a lock for as long as the returned file is open, or None when another agent holds it."""
    handle = open(path, "a+b")
    try:
        if os.name == "nt":
            import msvcrt
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        handle.close()
        return None
    return handle


def step(agent, last, clock=time.monotonic):
    """Run whatever is due. `last` keeps when the previous cycles ran. Returns seconds to sleep."""
    config = agent.watchpost.config()
    check_stop(config, last)
    settings, asked = config["settings"], config["run_now_at"]
    interval = settings["fast_poll_seconds"]
    if not settings["enabled"]:
        return interval
    requested = bool(asked) and asked != agent.state.get("run_now_at")
    full = requested or last.get("full") is None or clock() - last["full"] >= settings["interval_minutes"] * 60
    started = iso(now())
    try:
        run = agent.cycle(settings, full)
    except WatchpostError:
        raise
    except Exception as exc:   # one bad record must not stop the agent for good
        log.exception("cycle failed")
        agent.state.log("cycle_failed", repr(exc))
        agent.report({"started_at": started, "errors": [f"{type(exc).__name__}: {exc}"[:300]]}, "error")
        last["full"] = clock()
        return interval
    agent.tell_queue(settings, False)
    if full:
        last["full"] = clock()
        if requested:
            agent.state.put("run_now_at", asked)
        agent.state.prune(agent.cache_days)
    if full or run["findings"] or run["model_calls"] or run["errors"]:
        log.info("%s cycle: %s events, %s model calls, %s findings posted%s", "full" if full else "quick",
                 run["events_pulled"], run["model_calls"], run["findings"],
                 f", errors: {run['errors']}" if run["errors"] else "")
        agent.report(run)
    return interval


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--once", action="store_true", help="run one full cycle and exit")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    try:
        config = Config.from_env()
        config.data_dir.mkdir(parents=True, exist_ok=True)
        watchpost = Watchpost(config.watchpost_url, config.token())
    except (ConfigError, ValueError) as exc:
        log.error("%s", exc)
        return 2
    lock = None
    if not args.once:
        lock = single_instance(config.data_dir / "agent.lock")
        if lock is None:
            log.error("another agent is already running with %s", config.data_dir)
            return ALREADY_RUNNING
    state = State(config.state_db)
    agent = Agent(state, watchpost, Ollama(config.ollama_url))
    agent.cache_days = config.cache_days
    last, failures = {}, 0
    log.info("watching %s; model server %s", config.watchpost_url, config.ollama_url)
    try:
        while True:
            try:
                pause, failures = step(agent, last), 0
            except WatchpostError as exc:
                failures += 1
                pause = min(300, 15 * failures)
                log.warning("%s (retry in %ss)", exc, pause)
                if args.once:
                    return 1
            if args.once:
                return 0
            wait(watchpost, pause, last)
    except StopRequested:
        log.info("stopped from the Agent page")
        try:
            watchpost.config(stopping=True)
        except WatchpostError:
            pass
        return 0
    except KeyboardInterrupt:
        return 0
    finally:
        state.close()
        if lock:
            lock.close()


if __name__ == "__main__":
    sys.exit(main())
