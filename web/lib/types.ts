export type Severity = "info" | "warn" | "crit";
export type CveSeverity = "critical" | "high" | "medium" | "low" | "unknown";
export const CVE_SEVERITIES: CveSeverity[] = ["critical", "high", "medium", "low", "unknown"];
export const ENVIRONMENTS = ["prod", "staging", "dev"] as const;
export type Environment = (typeof ENVIRONMENTS)[number] | "";

export interface HostFacts {
  hostname: string;
  os_id: string;
  os_version: string;
  pretty_name: string;
  kernel: string;
  arch: string;
  uptime_seconds: number;
  pkg_manager: string;
}

export interface Package {
  name: string;
  version: string;
  source?: string;
  source_version?: string;
}

export interface Finding {
  check: string;
  category: string; // rootkit | malware | sqli | accounts | exposure
  severity: Severity;
  detail: string;
  paths: string[];
  verify: string[];
}

export interface Metrics {
  load1: number;
  mem_used_pct: number;
  disk_used_pct: number;
  reboot_required: boolean;
  listeners: { addr: string; port: number; process: string }[];
}

/** Packages found outside the server's own package manager. */
export interface AppSource {
  location: string; // "/srv/shop", "container web (nginx:1.27): /app/server"
  ecosystem: string; // npm, PyPI, Go, Maven...; "os" for the OS packages of a container
  host: HostFacts | null; // only for "os"
  packages: Package[];
  note: string;
}

export type ModuleId = "system" | "config" | "web_logs" | "webshells" | "apps" | "containers" | "images" | "antivirus";
export type Mode = "auto" | "on" | "off";

/** Which modules the agents of a group of servers run. */
export interface Policy {
  id: string;
  name: string;
  modules: Record<ModuleId, Mode>;
  scan_hours: number; // 0 = only on request
}

export interface ModuleStatus {
  module: string;
  mode: string;
  active: boolean;
  reason: string;
}

/** What an agent is doing right now. */
export interface ScanProgress {
  started: string;
  steps: { module: string; state: "wait" | "run" | "done"; detail: string }[];
}

/** Images that are stored on a server but not running. */
export const isImage = (location: string) => location.startsWith("image ");

export interface AgentReport {
  agent_version: string;
  timestamp: string;
  host: HostFacts;
  packages: Package[];
  findings: Finding[];
  metrics: Metrics | null; // null: agent older than 0.2
  config_hashes: Record<string, string>;
  last_scan: string | null;
  apps: AppSource[];
  apps_at: string | null;
  modules: ModuleStatus[]; // empty: agent older than 0.6
  policy_local: boolean; // the server ignores the policy of the dashboard
}

export type AckStatus = "open" | "acknowledged" | "ignored";

/** What a vulnerability source reports, before triage state is attached. */
export interface CveRaw {
  cve_id: string;
  package: string;
  installed_version: string;
  fixed_version: string | null;
  severity: CveSeverity;
  source: "osv" | "arch" | "msrc";
  location: string; // "" = the server itself, otherwise AppSource.location
}

/** Identifies one CVE entry of a server, across syncs and in the API. */
export const cveKey = (c: { cve_id: string; package: string; location: string }) => `${c.cve_id}|${c.package}|${c.location}`;

export interface CveMatch extends CveRaw {
  kev: boolean; // on the CISA list of vulnerabilities used in real attacks
  ack_status: AckStatus;
  ack_note: string;
  ack_by: string;
  ack_at: string | null;
}

export type CveCoverage = "pending" | "covered" | "unsupported" | "error";

export interface Server {
  id: string;
  name: string;
  created_at: string;
  environment: Environment;
  project: string;
  policy_id?: string; // unset: the default policy
  last_report: AgentReport | null;
  last_seen: string | null;
  offline_alerted: boolean;
  scan_requested: boolean;
  cves: CveMatch[];
  /** "0 CVEs" must never be confused with "never checked". */
  cve_coverage: CveCoverage;
  cve_apps_at: string | null; // which apps_at the CVE list is based on
}

export type Role = "admin" | "viewer";

export interface User {
  username: string;
  role: Role;
  hash: string;
  salt: string;
}

export interface LdapConfig {
  enabled: boolean;
  url: string;
  domain: string; // AD: bind as user@domain
  user_dn_template: string; // other LDAP: uid={username},ou=people,dc=...
  base_dn: string;
  allowed_group_dn: string;
  admin_group_dn: string;
  skip_tls_verify: boolean;
}

export type LlmProvider = "openrouter" | "openai" | "anthropic" | "custom" | "";

export interface Settings {
  llm: { provider: LlmProvider; api_key: string; model: string; base_url: string };
  slack: { enabled: boolean; webhook_url: string };
  telegram: { enabled: boolean; bot_token: string; chat_id: string };
  webhook: { enabled: boolean; url: string };
  email: {
    enabled: boolean; host: string; port: number; secure: boolean;
    user: string; password: string; from: string; to: string;
  };
  alerts: {
    min_cve_severity: CveSeverity;
    findings: boolean;
    config_changes: boolean;
    offline_minutes: number; // 0 = off
    dashboard_url: string; // for links in alerts
  };
  cve_sync_hours: number; // 0 = manual only
  ldap: LdapConfig;
}

export interface AppEvent {
  id: string;
  server_id: string;
  server_name: string;
  type: "config_change" | "finding" | "cve" | "offline" | "alert_failed" | "policy";
  severity: Severity;
  message: string;
  created_at: string;
  acknowledged: boolean;
}
