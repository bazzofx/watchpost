"""Where the agent finds things. Everything else is set on the Agent page in Watchpost."""

import ipaddress
import os
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent


class ConfigError(ValueError):
    pass


def _loopback(host):
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _url(value, name):
    parsed = urlparse(value)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ConfigError(f"{name} must be an http or https URL")
    if parsed.scheme == "http" and not _loopback(parsed.hostname):
        raise ConfigError(f"{name} must use https unless it is on this machine")
    return value.rstrip("/")


@dataclass
class Config:
    watchpost_url: str
    ollama_url: str
    data_dir: Path
    cache_days: int = 7

    @property
    def token_file(self):
        return self.data_dir / "token.txt"

    @property
    def state_db(self):
        return self.data_dir / "agent.db"

    def token(self):
        try:
            token = self.token_file.read_text(encoding="utf-8-sig").strip()
        except FileNotFoundError:
            raise ConfigError(f"no API token: create one in Watchpost (Admin, read + agent) and save it in "
                              f"{self.token_file}")
        if not token.startswith("wp_"):
            raise ConfigError(f"{self.token_file} does not hold a Watchpost API token")
        return token

    @classmethod
    def from_env(cls, env=None):
        env = os.environ if env is None else env
        return cls(watchpost_url=_url(env.get("WATCHPOST_URL", "http://127.0.0.1:8080"), "WATCHPOST_URL"),
                   ollama_url=_url(env.get("OLLAMA_URL", "http://127.0.0.1:11434"), "OLLAMA_URL"),
                   data_dir=Path(env.get("AGENT_DATA") or ROOT / "data"),
                   cache_days=int(env.get("AGENT_CACHE_DAYS", "7")))
