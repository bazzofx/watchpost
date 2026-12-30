# Quick Start

This page explains the fastest ways to get a Watchpost instance running so you
can follow the rest of the guide.

## What you need

- Python **3.10 or newer** with SQLite 3.35+. Watchpost uses only the Python
  standard library; there are no third-party packages to install.
- A terminal on macOS or Linux (the one-line launcher is a bash script).

To check your Python, run:

```bash
python3 --version
```

## Option 1 — Run the offline demo (fastest)

The bundled demo reads synthetic logs into an in-memory database. It is fully
offline and starts fresh every time.

```bash
git clone --depth 1 https://github.com/talalkashar/watchpost.git
cd watchpost
./start.sh --demo
```

Three pre-loads are available with `--demo`:

| Command | What it investigates |
| --- | --- |
| `./start.sh --demo` | A failed-SSH-login investigation. |
| `./start.sh --demo ssh` | Did one address guess several SSH accounts? |
| `./start.sh --demo windows` | Did a Windows login succeed after repeated failures? |
| `./start.sh --demo firewall` | Which denied ports and outbound transfers crossed a firewall rule? |

The demo prints a short summary of what it parsed, then exits. It is a
command-line check, not the web console.

## Option 2 — Run the web console on your machine

```bash
git clone https://github.com/talalkashar/watchpost.git
cd watchpost
./start.sh
```

- The console is served at **http://127.0.0.1:8080**.
- On the first start, Watchpost generates the `admin` (and optionally
  `analyst`) passwords and writes them to **`data/initial_credentials.txt`**
  (mode 0600). It never prints them to the logs.
- Open the URL, sign in as `admin`, then open **Admin → Demo data → Load demo data**
  to populate the dashboard (see [First steps](first-steps.md)).

To set the passwords yourself (recommended for anything but a throwaway run),
set these environment variables **before** the first start; they are read only
while the database is empty:

```bash
export SIEM_ADMIN_PASSWORD='a-long-12+-character-password'
export SIEM_ANALYST_PASSWORD='another-long-password'
./start.sh
```

To add a read-only `viewer` account, set `SIEM_VIEWER_PASSWORD` too.

## Option 3 — Open the hosted demo

A public, read-only demo console is hosted at
**[https://watchpost-nxxu.onrender.com](https://watchpost-nxxu.onrender.com)**.
It runs on a free tier, so the first load can take about a minute to wake up.
You sign in read-only — whichever login your administrator supplies — and can
look at everything but change nothing.

## What happens on start

- Watchpost runs `main.py`, which starts the web server on `127.0.0.1:8080`.
- A range of background services may also start depending on environment
  variables, including the syslog listener, the demo storyline loop, tiered
  retention, threat-intelligence feed fetching and the playbook webhook
  delivery thread. By default these are off.
- The console keeps its database **between runs**, unlike the `--demo`
  command. Stop the server with `Ctrl+C`.

## Troubleshooting

- **"Watchpost needs Python 3.10+" (or a SQLite 3.35+ error)** — install a
  current Python 3.10+ and retry. See
  [Troubleshooting](../reference/troubleshooting.md).
- **Passwords not working** — if the database is not empty, the password
  environment variables are ignored. The generated passwords live in
  `data/initial_credentials.txt`. To start over, delete the database file,
  then start again.

## Next steps

- [Sign in and roles](sign-in-and-roles.md)
- [First steps](first-steps.md)
