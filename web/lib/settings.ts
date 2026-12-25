import { mergeSettings, SECRETS } from "./db";
import { isSealed } from "./secret";
import { CVE_SEVERITIES, type Settings } from "./types";

/** Secrets are write-only: the browser gets this placeholder, and sending it
 *  back unchanged keeps the stored value. */
export const KEEP = "********";

/** Stored credentials that the current key file can't decrypt. */
export const unreadable = (s: Settings) => SECRETS.filter(([a, b]) => isSealed((s as any)[a][b])).map(([a]) => a);

export function maskSettings(s: Settings): Settings {
  const out: any = structuredClone(s);
  for (const [a, b] of SECRETS) if (out[a][b]) out[a][b] = KEEP;
  return out;
}

export function applySettings(current: Settings, patch: any): Settings | string {
  const next: any = mergeSettings(current, patch);
  for (const [a, b] of SECRETS) if (next[a][b] === KEEP) next[a][b] = (current as any)[a][b];
  // A stored key must not follow the user to a different host they type in.
  const cur = current as any;
  if (patch?.llm?.api_key === KEEP && (next.llm.provider !== cur.llm.provider || next.llm.base_url !== cur.llm.base_url)) next.llm.api_key = "";
  if (patch?.email?.password === KEEP && next.email.host !== cur.email.host) next.email.password = "";

  const url = (v: string, re: RegExp) => re.test(v) && URL.canParse(v);
  const http = /^https?:\/\//;
  next.email.port = Number(next.email.port);
  next.cve_sync_hours = Number(next.cve_sync_hours);
  next.alerts.offline_minutes = Number(next.alerts.offline_minutes);
  if (!["", "openrouter", "openai", "anthropic", "custom"].includes(next.llm.provider)) return "unknown AI provider";
  if (next.llm.provider === "custom" && !url(next.llm.base_url, http)) return "custom AI provider needs a base URL such as http://host:11434/v1";
  if (next.slack.enabled && !(isSealed(next.slack.webhook_url) || url(next.slack.webhook_url, http))) return "Slack needs a webhook URL";
  if (next.webhook.enabled && !(isSealed(next.webhook.url) || url(next.webhook.url, http))) return "webhook needs a URL";
  if (next.telegram.enabled && !(next.telegram.bot_token && next.telegram.chat_id)) return "Telegram needs a bot token and a chat ID";
  if (next.email.enabled && !(next.email.host && next.email.from && next.email.to && next.email.port > 0 && next.email.port < 65536)) return "email needs a host, port, From and To";
  if (!CVE_SEVERITIES.includes(next.alerts.min_cve_severity)) return "unknown severity";
  if (!(next.cve_sync_hours >= 0) || !(next.alerts.offline_minutes >= 0)) return "intervals must be 0 or more";
  if (next.alerts.dashboard_url && !url(next.alerts.dashboard_url, http)) return "the dashboard address must start with http:// or https://";
  const l = next.ldap;
  if (l.enabled) {
    if (!url(l.url, /^ldaps?:\/\//)) return "LDAP needs a URL starting with ldap:// or ldaps://";
    if (!l.domain && !l.user_dn_template.includes("{username}")) return "LDAP needs a domain, or a user DN template containing {username}";
    if ((l.admin_group_dn || l.allowed_group_dn) && !l.base_dn) return "LDAP groups need a base DN";
  }
  return next;
}
