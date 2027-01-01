"""The console's colour theme: one setting for every user, which an admin changes under Admin > UI.

Display only. The stylesheet for a theme is static/theme-<name>.css; "default" is the built-in look.
"""

from .db import audit, now_iso, transaction

THEMES = {"default": "Jet black (default)", "teal": "Teal"}
_KEY = "ui_theme"


class ThemeError(Exception):
    status = 400


def get_theme(conn):
    row = conn.execute("SELECT value FROM settings WHERE key = ?", (_KEY,)).fetchone()
    return row["value"] if row and row["value"] in THEMES else "default"


def overview(conn):
    return {"theme": get_theme(conn), "themes": [{"id": key, "name": name} for key, name in THEMES.items()]}


def save_theme(conn, data, actor):
    theme = data.get("theme")
    if set(data) != {"theme"} or not isinstance(theme, str) or theme not in THEMES:
        raise ThemeError(f"expected theme, one of: {', '.join(THEMES)}")
    with transaction(conn):
        conn.execute("INSERT INTO settings(key, value, updated_at, updated_by) VALUES (?,?,?,?) ON CONFLICT(key) DO "
                     "UPDATE SET value = excluded.value, updated_at = excluded.updated_at, updated_by = excluded.updated_by",
                     (_KEY, theme, now_iso(), actor))
        audit(conn, actor, "theme_updated", theme, None)
    return overview(conn)
