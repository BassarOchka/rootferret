<div align="center">

<img src="web/app/icon.svg" width="112" alt="RootFerret logo: a ferret with a dark mask">

# RootFerret

**Ferrets out CVEs, rootkits and malware across your servers.**

Self-hosted. One dashboard, one small agent per server, Linux and Windows.

[Russian](#README.ru.md) · [Deploy](#deploy) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/servers-dark.png">
  <img src="docs/servers-light.png" alt="Server list grouped by project, with open CVEs and check results" width="860">
</picture>

</div>

> [!NOTE]
> RootFerret is in active development. Expect new features, and changes between versions: read the [changelog](CHANGELOG.md) before you update. Bug reports and ideas are welcome in [Issues](https://github.com/BassarOchka/rootferret/issues); report security holes as described in [SECURITY.md](SECURITY.md).

## What it does

- **CVEs:** matches installed packages against the distributions' own advisories and shows the version that fixes each one. CVEs [known to be used in real attacks](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) come first. Acknowledge or ignore with a note.
- **Applications and containers:** the same for npm, PyPI, Go, Java, PHP, Ruby, Rust and .NET dependencies, and for everything inside running Docker, Podman and Kubernetes containers.
- **Rootkits:** hidden processes, preloaded libraries, unsigned kernel modules, setuid files no package owns, WMI and Winlogon persistence on Windows.
- **Malware:** ClamAV or Microsoft Defender, webshells, processes running from temp directories or memory.
- **SQL injection:** attack attempts in nginx, Apache, Caddy and IIS logs.
- **Changes and access:** edited critical configs, extra root accounts, empty passwords, weak SSH and RDP settings, open ports.
- **Proof, not just a red light:** every finding lists the exact paths and the commands to check it by hand.
- **AI triage, optional:** OpenRouter, OpenAI, Anthropic or a local model explains what matters first. Nothing is sent until you press the button.
- **Alerts:** Telegram, Slack, email, webhook.
- **Teams:** local accounts, Active Directory / LDAP, admin and read-only roles, folders, prod / staging / dev.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/server-dark.png">
  <img src="docs/server-light.png" alt="One server: checks with file paths and verification commands" width="860">
</picture>

<sub>Screenshots show demo data.</sub>

## How it fits together

```mermaid
flowchart LR
  A1[Agent<br>Linux server] -->|report every 5 min| D
  A2[Agent<br>Windows server] -->|report every 5 min| D
  D[RootFerret dashboard<br>Docker] --> N[Telegram, Slack,<br>email, webhook]
  F[OSV.dev, Arch, Microsoft, CISA<br>CVE data] --> D
  D -.->|only on request| L[AI model]
```

The dashboard runs on one host. Agents connect **to it**, so monitored servers need no open ports. An agent accepts a single request from the dashboard, "scan now"; it cannot be told to run commands.

## Deploy

### 1. Dashboard

You need Docker with Compose v2.

```bash
git clone https://github.com/BassarOchka/rootferret.git && cd rootferret
```

**HTTP, for a trusted network or behind your own proxy**

```bash
docker compose up -d --build
```

Open `http://HOST:8081`. Port and other options: [`.env.example`](.env.example).

**HTTPS with automatic certificates**

```bash
cd deploy/https
cp .env.example .env      # set DOMAIN and TLS
docker compose up -d --build
```

Open `https://DOMAIN`. For a private network without a public domain set `TLS=internal`.

> [!IMPORTANT]
> Create the admin account right after the first start. Until you do, anyone who can open the page can create it.

### 2. Agents

In the dashboard click **Add server** and copy the command. Each server gets its own token.

Ready-made agents are in this repository, in `agent/dist`. To build them yourself, run `./agent/build.sh` (Go 1.25+).

**Linux**, amd64 and arm64, systemd or OpenRC:

```bash
git clone https://github.com/BassarOchka/rootferret.git && cd rootferret/agent
sudo ./install.sh https://DASHBOARD TOKEN
```

**Windows**, in PowerShell opened as Administrator:

```powershell
git clone https://github.com/BassarOchka/rootferret.git ; cd rootferret\agent
powershell -ExecutionPolicy Bypass -File .\install.ps1 -ServerUrl https://DASHBOARD -Token TOKEN
```

Virus scanning on Linux needs the ClamAV daemon, for example `sudo apt install clamav-daemon clamdscan`.

**No report in the dashboard?** This sends one immediately and prints the reason if it fails:

```bash
sudo /usr/local/bin/rootferret-agent -once
```

### Network access

| From | To | For |
|---|---|---|
| Agents | dashboard, 8081 or 443 | reports |
| Dashboard | `api.osv.dev`, `security.archlinux.org`, `api.msrc.microsoft.com`, `www.cisa.gov`, `raw.githubusercontent.com` | CVE data |
| Dashboard | your alert channels and AI provider | only if configured |

### Update, back up, remove

```bash
git pull && docker compose up -d --build                                   # update

docker run --rm --entrypoint tar -v rootferret_data:/data:ro \
  rootferret:local -C /data -cz . > rootferret-backup.tgz                  # back up (contains secrets)

sudo ./install.sh uninstall                                                # remove an agent
```

Running `install.sh` again changes the address and token and keeps your other settings.

<details>
<summary><b>Moving from update-guard 0.2</b></summary>

RootFerret is the new name of update-guard. Stop the old dashboard, copy its data, start the new one:

```bash
(cd /path/to/old/web && docker compose down)
docker compose build
docker volume create rootferret_data
docker run --rm -u root --entrypoint cp -v web_update-guard-data:/from:ro -v rootferret_data:/to rootferret:local -a /from/. /to/
docker compose up -d
```

Compose may warn that the volume was not created by it; that is expected. Tokens stay valid. Old agents keep reporting; running the new `install.sh` replaces them and takes over their settings.

</details>

## Supported systems

| System | Inventory and checks | CVE source |
|---|:-:|---|
| Debian, Ubuntu, RHEL, Rocky, AlmaLinux, SLES, openSUSE, Alpine | ✅ | [OSV.dev](https://osv.dev) |
| Arch Linux | ✅ | [Arch security tracker](https://security.archlinux.org) |
| Windows Server, Windows 10 / 11 | ✅ | Microsoft MSRC: Windows itself, last 12 months |
| Fedora, CentOS Stream, Oracle Linux, Amazon Linux | ✅ | none yet, and the dashboard says so |

Applications are searched in `/opt`, `/srv`, `/var/www`, `/app`, `/home`, `/root` and `/usr/local` (`app_paths` in the agent config). To read RPM-based containers on a host without RPM, install the `rpm` tool there.

Check from your own network that every CVE source answers and that known vulnerable versions are caught:

```bash
docker run --rm -v "$PWD/web:/app:ro" -w /app node:26-alpine npm run test:live
```

## Configuration

- **Dashboard:** everything is on the Settings page.
- **Agent:** `/etc/rootferret/agent.conf`, on Windows `C:\ProgramData\rootferret\agent.conf`. Scan paths, web logs, watched files, intervals. Every option is described in [the example](agent/dist/agent.conf.example).
- **Look:** name in `web/lib/brand.ts`, colors in `web/app/globals.css`.

## Good to know

- Checks are heuristics. No findings does not prove a server is clean.
- Data is one JSON file, made for a single dashboard and up to a few hundred servers. API keys in it are not encrypted, so protect the Docker volume and its backups.
- Only running containers are inspected, not images lying in a registry. Third-party programs on Windows are listed, but not matched against CVEs.
- RootFerret detects SQL injection attempts. It does not test your applications for holes.

## License

Source-available under the [PolyForm Internal Use License 1.0.0](LICENSE). This is not an open-source license.

| You may | You may not |
|---|---|
| run it for yourself or inside your company, for free | redistribute, sell or publish it, changed or not |
| change it for your own internal use | offer it to others as your product or service |

For anything else, ask the copyright holder. Third-party components keep [their own licenses](THIRD_PARTY.md).
