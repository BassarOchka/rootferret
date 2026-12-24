# Security

## Reporting a vulnerability

Please don't open a public issue. Use **Security → Report a vulnerability** in this repository. Include the version, the steps to reproduce and what an attacker gains.

## What RootFerret can and cannot do

- The agent runs as root (SYSTEM on Windows), because it has to read protected files. Its systemd unit mounts the system read-only.
- Containers are read through `/proc`, without running anything in them. Links that lead out of a container are refused, so a hostile image can't make the agent read host files. If a Docker or Podman socket exists, the agent sends it one read-only request: the list of running containers.
- The agent opens no ports. The only thing the dashboard can ask of it is "scan now".
- Reports contain package names and versions, file paths, config file hashes, listening ports, account names, and sample lines from web logs. They never contain file contents, passwords or password hashes.
- A stolen agent token allows sending false reports for that one server, not reading anything.
- AI analysis sends the selected server's findings, paths and CVEs to the provider you configured. Use a local model if that data must stay inside.

## Hardening checklist

1. Create the admin account immediately after the first start.
2. Serve the dashboard over HTTPS ([template](deploy/https)) and don't expose it to the internet without need.
3. Use `ldaps://` for directory sign-in.
4. Treat the Docker volume and its backups as secrets: they hold agent tokens and API keys in plain text.
