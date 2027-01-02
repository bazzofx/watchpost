# Linux agent: normal or verbose

**Overview**

The **Admin → Agent installers** tab offers two downloads that send a Linux server's logs to Watchpost. This page says
how they differ, how to install each and how to switch. (The [Agentic SOC](agent.md) agent is a different thing: it
analyses what has already arrived.)

| | Normal agent | Verbose Agent |
| --- | --- | --- |
| Button | **Download installer for Linux** | **Download Verbose Agent** |
| File | `watchpost-agent-linux.tar.gz` | `watchpost-agent-verbose-linux.tar.gz` |
| Folder after unpacking | `watchpost-agent` | `watchpost-agent-verbose` |
| Log options (`-auth`, `-web`, `-audit`, `-execve`, `-docker` and the rest) | Yes | Yes, the same |
| eBPF sensor (`watchpost-sensor` service) | No | Always |
| Auditd rules (`99-watchpost.rules`) | With `-audit` | Always |
| `-k8s-audit PATH`: Kubernetes API audit log | No | Yes |
| `-rollback`: remove the sensor | No | Yes |
| Extra packages | None for the sensor | `python3-bpfcc` and the kernel headers |
| Extra volume | None | Much more on container hosts |
| Status | In use | The sensor has **not been run on a real server** |

**Which one to use:** the normal agent, unless you need one of the rules below. Try the Verbose Agent on one test
server first.

## What only the Verbose Agent records

| The sensor records | Rules it feeds |
| --- | --- |
| `HTTP_PROXY`, `HTTPS_PROXY` (either case) and `GLIBC_TUNABLES` of started programs. No other environment variable | 2 on the **Runtime** tab |
| In containers: program starts, new executable files, packet sockets, network connections, streams pointed at the network | 3 on the **Dockers** tab, and the container program rules |
| In Kubernetes pods: which pod a connection or command came from | 4 on the **Dockers** tab |

With `-k8s-audit`, the API audit log feeds the Kubernetes Sigma rules, not the runtime rules. Bodies of secrets and
config maps, and the values of environment variables, are removed before the records are stored.

The nine extra rules are listed on the Runtime and Dockers tabs as needing **the Verbose Agent**, and stay silent with
the normal agent. See [Runtime detection](../detection/runtime-detection.md).

## Install the normal agent

```bash
tar -xzf watchpost-agent-linux.tar.gz
cd watchpost-agent
nano 99-watchpost.rules   # what auditd watches
sudo ./install.sh -auth -audit -execve -docker
```

## Install the Verbose Agent

```bash
tar -xzf watchpost-agent-verbose-linux.tar.gz
cd watchpost-agent-verbose
nano 99-watchpost.rules   # what auditd watches
sudo ./install.sh -auth -web -firewall -egress -audit -execve -docker
```

It always loads the auditd rules in `99-watchpost.rules` and sends `audit.log`, with or without `-audit`. Edit that
file before you install. Auditd is installed if it is missing.

It installs in two steps:

1. The normal agent, exactly as the normal bundle installs it, set to send the sensor's log too.
2. The sensor: BCC and the kernel headers if missing, a check that the kernel accepts the probes, then the
   `watchpost-sensor` service.

If step 2 fails, the normal agent stays installed and running; only the sensor is missing. On a server that already has
the normal agent, run it with the same options: it replaces the settings of the last run.

On a Kubernetes control plane, with audit logging already on, add
`-k8s-audit /var/log/kubernetes/audit/audit.log`.

To check the sensor:

```bash
sudo systemctl status watchpost-sensor
sudo journalctl -u watchpost-sensor -n 30
sudo tail -f /var/log/watchpost-sensor/sensor.log
```

Its events arrive under the source `<host>-sensor`.

## Change the log types later

Run `install.sh` again from the unpacked folder with **every** option you want, not only the new ones: the last run
replaces the one before. To add web, firewall and outbound connection logs to `-auth -audit -execve`:

```bash
cd watchpost-agent-verbose
sudo ./install.sh -auth -web -firewall -egress -audit -execve
```

Press Enter at the API key prompt to keep the saved key. Only new lines are sent; `-from-start` also sends what is
already in the logs. Leave out `-docker` on a server without Docker, where the installer stops.

## Go back to the normal agent

Keep the unpacked `watchpost-agent-verbose` folder, and run from it:

```bash
sudo ./install.sh -rollback -auth -web -firewall -egress -audit -execve -docker
```

This removes the sensor and installs the normal agent with the options you give. Name every option you want.

- Running the **normal** bundle's `install.sh` instead stops sending the sensor's log but **leaves the sensor
  running**. Use `-rollback`.
- `sudo ./install.sh -rollback` with no other option removes the sensor only; run it again with your options so the
  shipper stops watching the sensor's log.
- The sensor's log, the installed packages and the read access given to the Kubernetes audit log stay.

## Limits of the sensor

- It reads at most 64 environment variables and 20 arguments of a program start.
- With `-docker` also on, some program starts in containers are recorded twice.
- A server with a proxy set for every program sends a record for each program start.
- It does not see a connection that a child process inherited being pointed at its input or output.
