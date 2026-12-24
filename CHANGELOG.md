# Changelog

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
