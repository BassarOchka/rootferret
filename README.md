<div align="center">

<img src="docs/site/ferret-hi.gif" width="159" height="177" alt="A pixel ferret with a dark mask waves hello">

# RootFerret

**Ferrets out CVEs, rootkits and malware across your servers.**

Self-hosted. One dashboard, one small agent per server, Linux and Windows.

[Русская версия](README.ru.md) · [Deploy](#deploy) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/servers-dark.png">
  <img src="docs/servers-light.png" alt="Server list grouped by project, with open CVEs and check results" width="860">
</picture>

</div>

> [!NOTE]
> RootFerret is in active development. Expect new features, and changes between versions: read the [changelog](CHANGELOG.md) before you update. Bug reports and ideas are welcome in [Issues](https://github.com/BassarOchka/rootferret/issues); report security holes as described in [SECURITY.md](SECURITY.md).

## What it does

**Finds**

- **CVEs:** matches installed packages against the distributions' own advisories and shows the version that fixes each one. CVEs [known to be used in real attacks](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) come first.
- **Applications:** npm, PyPI, Go, Java, PHP, Ruby, Rust and .NET dependencies.
- **Containers and images:** everything inside running Docker, Podman and Kubernetes containers, and in Docker and Podman images that are only stored.
- **Rootkits:** hidden processes, preloaded libraries, unsigned kernel modules, setuid files no package owns, WMI and Winlogon persistence on Windows.
- **Malware:** ClamAV or Microsoft Defender, webshells, processes running from temp directories or memory.
- **SQL injection:** attack attempts in nginx, Apache, Caddy and IIS logs.
- **Changes and access:** edited critical configs, extra root accounts, empty passwords, weak SSH and RDP settings, open ports.

**Helps**

- **Proof, not just a red light:** every finding lists the exact paths and the commands to check it by hand.
- **Policies:** pick in the dashboard what is checked on which servers. By default an agent only checks what it finds: no Docker, no container scan. The server's page says what is not checked, and why.
- **Alerts:** Telegram, Slack, email, webhook. One short message, grouped by package, the most dangerous first.
- **AI analyst, optional:** OpenRouter, OpenAI, Anthropic or a local model explains what to fix first. Nothing is sent until you press the button.
- **Teams:** local accounts, Active Directory / LDAP, admin and read-only roles, folders, prod / staging / dev.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/server-dark.png">
  <img src="docs/server-light.png" alt="One server: checks with file paths and verification commands" width="860">
</picture>

<sub>Screenshots show demo data.</sub>

### A scan, while it runs

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/site/scan-dark.gif">
  <img src="docs/site/scan-light.gif" alt="Scan status: a ferret digs while the steps are ticked off one by one" width="860">
</picture>

The first scan starts by itself, then one runs every day, or whenever you press **Scan now**. On a server it usually takes minutes. It can take much longer with many images, or on a desktop with a large home folder: looking through applications and through containers stops after 20 minutes each, reading images after two hours. Each image is read only once. The agent uses at most a fifth of one core under systemd.

## How it fits together

```mermaid
flowchart LR
  A1[Agent<br>Linux server] -->|report every 5 min| D
  A2[Agent<br>Windows server] -->|report every 5 min| D
  D[RootFerret dashboard<br>Docker] --> N[Telegram, Slack,<br>email, webhook]
  F[OSV.dev, Arch, Microsoft, CISA<br>CVE data] --> D
  D -.->|only on request| L[AI model]
```

The dashboard runs on one host. Agents connect **to it**, so monitored servers need no open ports. The dashboard can ask an agent to scan now and choose which checks it runs. It cannot send commands or paths.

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
> The first page asks for a setup code, so that only you can create the admin account. Get it with `docker compose logs dashboard`.

### 2. Agents

In the dashboard click **Add server** and choose a policy and copy the command. Each server gets its own token.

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

Virus scanning on Linux needs ClamAV, for example `sudo apt install clamav`. The daemon isn't needed. Under systemd the scan runs once a day as its own service, `rootferret-clamav`, limited to a quarter of one core and 2 GB of memory. To change the limits: `sudo systemctl edit rootferret-clamav`. It is skipped when the server has too little free memory. On Alpine (OpenRC) these limits don't apply.

The installer checks the connection itself and ends with `CONNECTED` or the reason why not. To repeat the check:

```bash
sudo /usr/local/bin/rootferret-agent -check
```

### Network access

| From | To | For |
|---|---|---|
| Agents | dashboard, 8081 or 443 | reports |
| Dashboard | `api.osv.dev`, `security.archlinux.org`, `api.msrc.microsoft.com`, `www.cisa.gov`, `raw.githubusercontent.com` | CVE data |
| Dashboard | your alert channels and AI provider | only if configured |

### Update, back up, remove

```bash
git pull && docker compose up -d --build                                   # update the dashboard, always first

docker compose exec -T dashboard node backup.mjs > rootferret-backup.db          # database, while running
docker compose exec -T dashboard cat /key/secret.key > rootferret-secret.key     # key: store it apart from the database

sudo ./install.sh uninstall                                                # remove an agent
```

To update an agent, run this on the server, in `rootferret/agent`. It reuses the address and the token that are already there:

```bash
git pull
sudo sh -c './install.sh "$(sed -n "s/^ *server_url *= *//p" /etc/rootferret/agent.conf)" "$(sed -n "s/^ROOTFERRET_ENROLL_TOKEN=//p" /etc/rootferret/agent.env)"'
```

Saved API keys and passwords are encrypted with the key, so the database alone does not reveal them. Restoring needs both files:

```bash
docker compose down
docker run --rm -i -u root --entrypoint sh -v rootferret_data:/data rootferret:local -c \
  'rm -f /data/rootferret.db*; cat > /data/rootferret.db; chown -R nextjs:nodejs /data' < rootferret-backup.db
docker run --rm -i -u root --entrypoint sh -v rootferret_key:/key rootferret:local -c \
  'cat > /key/secret.key; chown -R nextjs:nodejs /key' < rootferret-secret.key
docker compose up -d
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

Compose may warn that the volume was not created by it; that is expected. Tokens stay valid, and the data is imported at the first start. Old agents keep reporting; running the new `install.sh` replaces them and takes over their settings.

</details>

## Supported systems

| System | Inventory and checks | CVE source |
|---|:-:|---|
| Debian, Ubuntu, RHEL, Rocky, AlmaLinux, SLES, openSUSE, Alpine | yes | [OSV.dev](https://osv.dev) |
| Arch Linux | yes | [Arch security tracker](https://security.archlinux.org) |
| Windows Server, Windows 10 / 11 | yes | Microsoft MSRC: Windows itself, last 12 months |
| Fedora, CentOS Stream, Oracle Linux, Amazon Linux | yes | none yet, and the dashboard says so |

Applications are searched in `/opt`, `/srv`, `/var/www`, `/app`, `/home`, `/root` and `/usr/local` (`app_paths` in the agent config). To read RPM-based containers on a host without RPM, install the `rpm` tool there.

Check from your own network that every CVE source answers and that known vulnerable versions are caught:

```bash
docker run --rm -v "$PWD/web:/app:ro" -w /app node:26-alpine npm run test:live
```

## Configuration

- **Dashboard:** everything is on the Settings page. Enter the dashboard's own address there to get links in alerts.
- **Policies:** each of the eight checks is `auto`, `on` or `off`. Agents pick up a change within half a minute. The package list and its CVEs are always on.
- **On the server:** `modules_off = images,antivirus` in `agent.conf` switches checks off whatever the policy says, and `policy = local` ignores the dashboard's policy. The dashboard shows both.
- **Agent:** `/etc/rootferret/agent.conf`, on Windows `C:\ProgramData\rootferret\agent.conf`. Scan paths, web logs, watched files, intervals. Every option is described in [the example](agent/dist/agent.conf.example).
- **On a desktop or laptop** games and other programs in home folders bring many CVEs. `app_paths = /opt,/srv,/usr/local` leaves the home folders out.
- **Look:** name in `web/lib/brand.ts`, colors in `web/app/globals.css`.

## Good to know

- Checks are heuristics. No findings does not prove a server is clean.
- Data is one SQLite database, made for a single dashboard and up to a few hundred servers. Encryption of the saved keys protects backups and copies of the database, not a host that is already taken over.
- Images are scanned on the servers that store them, not in a registry. Each is unpacked to a temporary folder once, one at a time, so it needs free disk space. Images with zstd-compressed layers are reported as not readable. Third-party programs on Windows are listed, but not matched against CVEs.
- RootFerret detects SQL injection attempts. It does not test your applications for holes.

## License

Source-available under the [PolyForm Internal Use License 1.0.0](LICENSE). This is not an open-source license.

| You may | You may not |
|---|---|
| run it for yourself or inside your company, for free | redistribute, sell or publish it, changed or not |
| change it for your own internal use | offer it to others as your product or service |

For anything else, ask the copyright holder. Third-party components keep [their own licenses](THIRD_PARTY.md).
