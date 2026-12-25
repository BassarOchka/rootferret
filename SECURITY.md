# Security

## Reporting a vulnerability

Please don't open a public issue. Use **Security → Report a vulnerability** in this repository. Include the version, the steps to reproduce and what an attacker gains.

## What RootFerret can and cannot do

- The agent runs as root (SYSTEM on Windows), because it has to read protected files. Its systemd unit mounts the system read-only.
- Containers are read through `/proc`, without running anything in them. Links that lead out of a container are refused, so a hostile image can't make the agent read host files. Pipes and devices are never opened, and RPM databases are parsed without root rights. If a Docker or Podman socket exists, the agent sends it only read requests: the lists of containers and images, and the export of an image to scan. Links inside an image never leave it, and programs in it are never run.
- Under systemd the agent runs as root with five capabilities: read any file, look into any process, and three to hand untrusted parsing to an unprivileged user. The file system is read-only for it, and system calls are filtered. It can still open the Docker socket, which systemd can't limit to reading, so a taken-over agent could control Docker. On Alpine (OpenRC) these limits don't apply.
- The agent opens no ports. The dashboard can ask it to scan now, switch its checks on and off, and set how often it scans. It can't send commands or paths. Whoever takes over the dashboard can therefore switch checks off, except the package list; `policy = local` in `agent.conf` prevents that.
- ClamAV reads files made by anybody, so under systemd it runs as a service of its own, without network, with the single right to read any file, and with memory and CPU limits.
- Reports contain package names and versions, file paths, config file hashes, listening ports, account names, and sample lines from web logs. They never contain file contents, passwords or password hashes.
- API keys, bot tokens and the SMTP password are stored encrypted (AES-256-GCM). The key lives in a Docker volume of its own, or in `ROOTFERRET_SECRET_KEY`. User passwords and agent tokens are stored only as hashes.
- A stolen agent token allows sending false reports for that one server, not reading anything.
- AI analysis sends the selected server's findings, paths and CVEs to the provider you configured. Use a local model if that data must stay inside.

## Hardening checklist

1. Create the admin account with the setup code from the log.
2. Serve the dashboard over HTTPS ([template](deploy/https)) and don't expose it to the internet without need.
3. Use `ldaps://` for directory sign-in.
4. Keep backups of the database and of the key in different places. The database also describes the weak spots of your servers, so it is sensitive even without the key.
