"use client";
import { useState, type ReactNode } from "react";
import { CVE_SEVERITIES, type Settings } from "@/lib/types";
import { call } from "@/lib/util";
import { ErrorText, Field } from "./ui";

const MODEL_HINT: Record<string, string> = {
  openrouter: "Model ID from openrouter.ai/models, in the form provider/model",
  openai: "Model ID from your OpenAI account",
  anthropic: "Model ID from the Anthropic docs",
  custom: "The name your server uses, for example qwen2.5-coder:14b in Ollama",
};

export function SettingsForm({ initial }: { initial: Settings }) {
  const [s, setS] = useState(initial);
  const [saved, setSaved] = useState(initial);
  const [msg, setMsg] = useState<{ at: string; ok?: string; err?: string }>({ at: "" });
  const set = (sec: keyof Settings, patch: object) => setS({ ...s, [sec]: { ...(s[sec] as object), ...patch } });

  async function save(at: string, keys: (keyof Settings)[]) {
    try {
      const r = await call<Settings>("/api/settings", "POST", Object.fromEntries(keys.map((k) => [k, s[k]])));
      setSaved(r);
      const next = { ...s } as any;
      for (const k of keys) next[k] = r[k];
      setS(next);
      setMsg({ at, ok: "Saved" });
    } catch (e: any) { setMsg({ at, err: e.message }); }
  }
  async function test(at: string) {
    setMsg({ at, ok: "Testing…" });
    try { setMsg({ at, ok: (await call("/api/settings/test", "POST", { target: at })).message }); } catch (e: any) { setMsg({ at, err: e.message }); }
  }
  const section = (at: keyof Settings, title: string, hint: ReactNode, body: ReactNode, opts: { keys?: (keyof Settings)[]; test?: boolean } = {}) => {
    const keys = opts.keys ?? [at];
    const dirty = keys.some((k) => JSON.stringify(s[k]) !== JSON.stringify(saved[k]));
    return (
      <form className="border-b border-line py-6 dark:border-line-dark md:grid md:grid-cols-[16rem_1fr] md:gap-8" onSubmit={(e) => { e.preventDefault(); save(at, keys); }}>
        <div className="mb-3"><h2 className="text-sm font-medium">{title}</h2><p className="hint mt-1">{hint}</p></div>
        <div className="max-w-lg">
          {body}
          <div className="flex flex-wrap items-center gap-2">
            <button className="btn btn-primary" disabled={!dirty}>Save</button>
            {opts.test && <button type="button" className="btn" disabled={dirty} title={dirty ? "Save first" : undefined} onClick={() => test(at)}>Send test</button>}
            {msg.at === at && msg.ok && <span role="status" className="text-sm">{msg.ok}</span>}
          </div>
          {msg.at === at && <ErrorText>{msg.err}</ErrorText>}
        </div>
      </form>
    );
  };
  const text = (sec: keyof Settings, k: string, label: string, o: { ph?: string; hint?: string; type?: string } = {}) => (
    <Field label={label} hint={o.hint}>
      <input className="field" type={o.type ?? "text"} placeholder={o.ph} autoComplete={o.type === "password" ? "new-password" : "off"} value={(s[sec] as any)[k]}
        onFocus={(e) => o.type === "password" && e.target.select()} onChange={(e) => set(sec, { [k]: e.target.value })} />
    </Field>
  );
  const check = (sec: keyof Settings, k: string, label: string) => (
    <label className="mb-3 flex items-center gap-2 text-sm"><input type="checkbox" checked={(s[sec] as any)[k]} onChange={(e) => set(sec, { [k]: e.target.checked })} />{label}</label>
  );
  return (
    <>
      {section("llm", "AI provider", "Used for server analysis and chat. Snapshots of the server you analyze are sent to this provider.", <>
        <Field label="Provider">
          <select className="field" value={s.llm.provider} onChange={(e) => set("llm", { provider: e.target.value })}>
            <option value="">None</option><option value="openrouter">OpenRouter</option><option value="openai">OpenAI</option><option value="anthropic">Anthropic</option><option value="custom">Local or other (OpenAI-compatible)</option>
          </select>
        </Field>
        {s.llm.provider === "custom" && text("llm", "base_url", "Base URL", { ph: "http://host.docker.internal:11434/v1", hint: "Ollama, LM Studio, vLLM and similar. From inside Docker, localhost means the container itself, so use host.docker.internal." })}
        {s.llm.provider && <>
          {text("llm", "api_key", s.llm.provider === "custom" ? "API key (if your server needs one)" : "API key", { type: "password" })}
          {text("llm", "model", "Model", { hint: MODEL_HINT[s.llm.provider] })}
        </>}
      </>, { test: !!saved.llm.provider })}
      {section("alerts", "What to alert about", "Everything is also recorded on the Events page.", <>
        <Field label="New CVEs of at least this severity">
          <select className="field" value={s.alerts.min_cve_severity} onChange={(e) => set("alerts", { min_cve_severity: e.target.value })}>{CVE_SEVERITIES.filter((x) => x !== "unknown").map((x) => <option key={x}>{x}</option>)}</select>
        </Field>
        {check("alerts", "findings", "New critical findings: rootkits, malware, accounts")}
        {check("alerts", "config_changes", "Changes in critical config files")}
        {text("alerts", "offline_minutes", "Server silent for this many minutes (0 = off)", { type: "number" })}
        {text("alerts", "dashboard_url", "Address of this dashboard, for links in alerts", { ph: "http://192.168.1.10:8081" })}
        <Field label="Update CVE data every N hours (0 = only by hand)"><input className="field" type="number" min={0} value={s.cve_sync_hours} onChange={(e) => setS({ ...s, cve_sync_hours: Number(e.target.value) })} /></Field>
      </>, { keys: ["alerts", "cve_sync_hours"] })}
      {section("telegram", "Telegram", "Create a bot with @BotFather and send it a message first.", <>{check("telegram", "enabled", "Send alerts to Telegram")}{text("telegram", "bot_token", "Bot token", { type: "password" })}{text("telegram", "chat_id", "Chat ID", { ph: "-1001234567890" })}</>, { test: true })}
      {section("slack", "Slack", "An incoming webhook of your workspace.", <>{check("slack", "enabled", "Send alerts to Slack")}{text("slack", "webhook_url", "Webhook URL", { type: "password" })}</>, { test: true })}
      {section("email", "Email", "Any SMTP server.", <>
        {check("email", "enabled", "Send alerts by email")}
        {text("email", "host", "SMTP host")}{text("email", "port", "Port", { type: "number" })}
        {check("email", "secure", "TLS from the start (port 465). Off means STARTTLS when offered.")}
        {text("email", "user", "User")}{text("email", "password", "Password", { type: "password" })}{text("email", "from", "From")}{text("email", "to", "To (comma-separated)")}
      </>, { test: true })}
      {section("webhook", "Webhook", "POST with JSON: title, text, severity, server, url, sent_at.", <>{check("webhook", "enabled", "Send alerts to a webhook")}{text("webhook", "url", "URL", { type: "password" })}</>, { test: true })}
      {section("ldap", "Active Directory / LDAP sign-in", "Local accounts keep working if the directory is down.", <>
        {check("ldap", "enabled", "Let directory users sign in")}
        {text("ldap", "url", "Server URL", { ph: "ldaps://dc1.corp.local", hint: "Use ldaps://. With ldap:// passwords cross the network unencrypted." })}
        {check("ldap", "skip_tls_verify", "Accept an untrusted certificate (labs only)")}
        {text("ldap", "domain", "AD domain", { ph: "corp.local" })}
        {text("ldap", "user_dn_template", "User DN template (non-AD directories)", { ph: "uid={username},ou=people,dc=corp,dc=local" })}
        {text("ldap", "base_dn", "Base DN", { ph: "dc=corp,dc=local" })}
        {text("ldap", "allowed_group_dn", "Group allowed to sign in", { hint: "Empty: every directory user gets read-only access." })}
        {text("ldap", "admin_group_dn", "Group with admin rights", { hint: "Direct members only; nested groups are not resolved." })}
      </>)}
    </>
  );
}
