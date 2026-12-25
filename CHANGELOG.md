# Changelog

## 0.6.4

- The AI analyst has a ferret with a crystal ball. It conjures while the model thinks, and types while the answer appears. An empty Events page has a sleeping one. All of them stand still for people who ask their system for less motion.
- Applications and containers have 20 minutes each. Before, a large home folder could use up the time of both.
- A search that reached its limit is shown on the server's page as not finished. Before, nothing said so.

## 0.6.3

**Why the version jumps from 0.4.1.** Versions 0.5.0 to 0.6.2 were finished one after another while this one was being built, and were not published separately. 0.6.3 brings them all at once. Their notes are kept below, so that you can see what changed and in which step.

The most important changes since 0.4.1:

- Data is stored in SQLite, and saved keys and passwords are encrypted (0.5.0).
- The agent runs with far fewer rights (0.5.1).
- Policies decide which checks run on which servers (0.6.0).
- Docker images are scanned, and ClamAV has limits of its own (0.6.0).
- Scans show their progress (0.6.1).
- Alerts are short and grouped, and the AI analyst has a page of its own (0.6.2).

To update from 0.4.1, back up the data, update the dashboard, then run the installer again on every server. Nothing has to be installed in between: the data is converted at the first start. 0.4.1 can't read the new format, so the backup is the only way back.

New in this version:

- A server's page is split into tabs: Checks, CVEs, Applications, Packages and Open ports. Each tab has its own address, and alerts about CVEs open the right one.

## 0.6.2

- **Alerts** are readable: one message per report, grouped by package, exploited CVEs first, at most five packages, with a link to the server. Set the dashboard's address for that link in Settings, under "What to alert about". The webhook has a new field, `url`.
- **AI analyst** has a page of its own. The conversation stays while you look at other pages.
- Go flaws that only exist on another system are no longer reported, such as CVE-2020-0601 on Linux.
- The trash folder of a desktop is no longer scanned for applications.
- The installers check the connection themselves and end with `CONNECTED`, or with the reason why not.
- `rootferret-agent -check` repeats that check in a few seconds. `-once` still exists, but includes the full scan.

## 0.6.1

Dashboard first, then the agents.

- A running scan is shown on the server's page: which step it is at, how many are done, and a ferret that digs until the agent is finished. The page updates by itself.
- **Scan now** and policy changes reach an agent within half a minute instead of five.
- If the ClamAV service can't start, the dashboard says so after two minutes instead of six hours.

## 0.6.0

Update the dashboard first, then run `install.sh` or `install.ps1` again on the servers. Updating straight from 0.4 works; read the notes of 0.5.0 below, because the data moves to SQLite. Agents from 0.4 and 0.5 keep reporting, but don't follow policies.

- **Policies:** choose which checks run on which servers, on the new Policies page and when adding a server. The default only runs what the server has something for. `agent.conf` has the last word: `modules_off`, or `policy = local`.
- Every server's page lists what is **not** checked and why. Switching a check off raises an event and an alert.
- **Stored images:** Docker and Podman images that aren't running are scanned too, once per image. Only critical, high and actively exploited CVEs are kept for them, and they don't count as open.
- **Runtimes in containers and images:** PHP, Node.js, Python, Ruby, Redis, Apache, Memcached and Tomcat compiled into official images are matched against CVEs.
- **ClamAV** runs as a separate service with its own limits: a quarter of one core, 2 GB of memory, no network. It gives the memory back after the scan. The ClamAV daemon is no longer needed.

Fixes:

- Programs that a container image puts straight into `/usr/bin`, such as Caddy, were not found.
- A virus scan by the ClamAV daemon was not covered by the agent's CPU limit.
- A virus scan that was killed or ran out of memory is now reported.

## 0.5.1

Agent only: run `install.sh` again on the servers.

- The systemd service keeps five of root's rights instead of all of them, allows only ordinary system calls and can't load kernel modules or open hardware devices. `systemd-analyze security` went from 7.4 to 3.3.

## 0.5.0

Update the dashboard first, then the agents. Back up before: the data moves to a new format, and 0.4 can't read it.

- **SQLite** instead of one JSON file. Existing data is imported at the first start.
- **Encryption:** saved API keys, bot tokens and passwords are encrypted with a key kept apart from the database. Agent tokens are stored as hashes.
- **Setup code:** creating the first admin takes a code from the dashboard's log.
- **Backup** of a running dashboard: `node backup.mjs`.

Security fixes:

- Agent: a pipe or device in place of a file, in a container or a home directory, could stop all further scans. Archives made to explode could keep a scan busy.
- Agent: RPM databases of containers were parsed as root.
- Agent: a redirect could send the report to another address.
- Windows installer: a settings folder made in advance by another user is no longer accepted.
- Dashboard: a malformed report from one stolen agent token could stop CVE checks for all servers.
- Dashboard: report bodies were read before the token was checked, without a firm size limit.
- Dashboard: parallel sign-in attempts could get past the limit of ten.
- Dashboard: a failed webhook alert could show the webhook's address to viewers.
- Directory (LDAP) sessions last 12 hours instead of 7 days, so a disabled account loses access sooner.
- Added a Content Security Policy, refusal of cross-site requests, and escaping of file names in Slack alerts.

## 0.4.1

Dashboard only, agents stay the same.

- **Rocky Linux:** also checked against Red Hat's advisories, because Rocky's own feed misses some, including regreSSHion (CVE-2024-6387).
- **Severity:** CVEs their advisory leaves unrated, common for the Go standard library, are now rated from GitHub's database or the official CVE record.

## 0.4.0

- **Applications:** CVEs in npm, PyPI, Go, Java, PHP, Ruby, Rust and .NET dependencies, including ones packed inside JAR and WAR files and compiled Go programs.
- **Containers:** OS packages and applications inside running Docker, Podman and Kubernetes containers. Nothing is executed in them.
- Every CVE shows where it was found, with a filter by place.
- The dashboard image no longer contains npm.

## 0.3.0

- New name: RootFerret (was update-guard), with a logo and favicon. The agent installer takes over old installations; see the README for moving dashboard data.
- CVEs from the CISA list of vulnerabilities used in real attacks are marked, sorted first and always alerted, whatever their severity.
- AI triage gets a description of each CVE and knows which ones are being exploited.
- Fewer false alarms: only the running kernel is checked, and Windows Server on the hotpatch track is no longer reported as unpatched.
- Severity of AlmaLinux advisories is read correctly.
- Docker templates for HTTP and for HTTPS with Caddy. The container runs read-only, unprivileged and without capabilities.
- Agent archives and a dashboard image are built by CI on every version tag.
- Next.js 16.5, React 19.3, Tailwind 4.3, TypeScript 7.1, Node 26 LTS.
- License: PolyForm Internal Use 1.0.0.

## 0.2.0

- Sign-in with local accounts and Active Directory / LDAP, admin and viewer roles.
- Windows, RHEL family, SUSE and Alpine support.
- Malware scan, webshell search, SQL injection attempts in web logs.
- Exact paths and verification commands for every finding.
- AI triage and chat, alerts, events, config change tracking, folders and environments.
- CVEs can be acknowledged or ignored.
