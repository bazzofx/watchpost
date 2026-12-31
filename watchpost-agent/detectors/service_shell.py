"""A web or database service account, or server process, starting a shell or network tool."""

from .common import NET_TOOLS, SHELLS, command, hit, is_exec, program

SERVICE_USERS = {"www-data", "apache", "nginx", "httpd", "tomcat", "mysql", "postgres", "redis", "nobody"}
SERVERS = ("nginx", "apache2", "httpd", "php-fpm", "tomcat", "mysqld", "mariadbd", "postgres", "redis-server")


def detect(ctx):
    hits = []
    for event in ctx.events:
        if not is_exec(event):
            continue
        name = program(event)
        if name not in SHELLS and name not in NET_TOOLS:
            continue
        parent = ctx.state.parent(event)
        user = (event.get("effective_user") or "").lower()
        if parent and program(parent).startswith(SERVERS):
            why, related = f"the server program {program(parent)} (inferred from the parent PID)", [parent]
        elif user in SERVICE_USERS:
            why, related = f"the service account {user}", [parent] if parent else []
        else:
            continue
        score = 90 if name in NET_TOOLS else 80
        hits.append(hit("service_shell", event, score, f"{name} was started by {why}: {command(event)}",
                        related, signature=f"{user}|{command(event)[:200]}"))
    return hits
