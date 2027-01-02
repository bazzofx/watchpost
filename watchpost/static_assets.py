"""Wire representations of the public UI files."""
import gzip
import hashlib
from functools import lru_cache

# Preserve the cascade from the individual source sheets.
CONSOLE_STYLES = ("style.css", "views.css", "glass.css", "orbit.css", "landing.css", "nav.css", "declutter.css", "graph.css")
# /app.js is one classic script cut into files by feature. They share one scope, so the order matters.
CONSOLE_SCRIPTS = (
    "app/core/state.js", "app/core/dom.js", "app/core/ui.js", "app/shell/auth.js", "app/shell/router.js",
    "app/views/overview.js", "app/views/alerts/analytics.js", "app/views/alerts/list.js",
    "app/views/alerts/detail.js", "app/views/behaviours.js", "app/views/threat-intel.js", "app/views/retention.js", "app/views/playbook.js",
    "app/views/incidents.js", "app/views/entity.js", "app/views/alerts/actions.js", "app/views/search/events.js",
    "app/views/search/hunt.js", "app/views/ingest.js", "app/views/rules/rules.js", "app/views/rules/changes.js",
    "app/views/rules/sigma.js", "app/views/rules/dialogs.js", "app/views/rules/noise-lab.js", "app/views/rules/runtime.js",
    "app/views/rules/matrix.js", "app/views/health.js", "app/views/agent-banner.js",
    "app/views/agent-health.js", "app/views/agent-learning.js", "app/views/agent-panel.js",
    "app/views/agent.js",
    "app/views/endpoints/list.js", "app/views/endpoints/detail.js", "app/views/endpoints/process.js",
    "app/views/endpoints/page.js", "app/views/admin/admin.js", "app/views/admin/account.js",
    "app/views/admin/assets.js", "app/views/admin/crs.js",
    "app/views/admin/trained.js", "app/shell/keyboard.js", "app/main.js",
)
# URLs that are served by joining several files.
BUNDLES = {"/console.css": CONSOLE_STYLES, "/app.js": CONSOLE_SCRIPTS}


def public_file(root, name):
    # Select each component from the directory itself; resolve symlinks before descending.
    current = root
    for part in name.split("/"):
        if not current.is_dir():
            return None
        entry = next((child for child in current.iterdir() if child.name == part), None)
        if entry is None:
            return None
        current = entry.resolve()
        if root not in current.parents:
            return None
    return current if current.is_file() else None


def accepts_gzip(header):
    qualities = {}
    for item in header.lower().split(","):
        name, _, params = item.strip().partition(";")
        name = name.strip()
        if name not in ("gzip", "*", "identity"):
            continue
        quality = 1.0
        if params:
            key, _, value = params.strip().partition("=")
            try:
                quality = float(value) if key.strip() == "q" else 0
            except ValueError:
                quality = 0
        qualities[name] = quality if 0 <= quality <= 1 else 0
    weight = qualities.get("gzip", qualities.get("*", 0))
    return weight > 0 and weight >= qualities.get("identity", 0)


def representation(paths, compress):
    # Edits and atomic replacements invalidate the cached bytes, including edits to bundle inputs.
    inputs = []
    for path in paths:
        stat = path.stat()
        inputs.append((path, stat.st_mtime_ns, stat.st_ctime_ns, stat.st_size))
    return _representation(tuple(inputs), compress)


@lru_cache(maxsize=64)
def _representation(inputs, compress):
    body = b"\n".join(path.read_bytes() for path, *_ in inputs)
    if compress:
        body = gzip.compress(body, compresslevel=6, mtime=0)
    etag = '"' + hashlib.sha256(body).hexdigest() + '"'
    return body, etag
