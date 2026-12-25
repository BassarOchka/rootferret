import nodemailer from "nodemailer";
import { type Alert, type Line, render, STYLES } from "./alert";
import { pushEvent, update } from "./db";
import { isSealed } from "./secret";
import type { Server, Settings, Severity } from "./types";

type Channel = "slack" | "telegram" | "webhook" | "email";

async function post(url: string, body: unknown) {
  const res = await fetch(url, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), signal: AbortSignal.timeout(15_000),
  });
  if (!res.ok) throw new Error(`returned ${res.status}: ${(await res.text()).slice(0, 200)}`);
}

type Target = Pick<Server, "id" | "name" | "environment">;
const DOT: Record<Severity, string> = { crit: "🔴", warn: "🟡", info: "🟢" };

export async function sendTo(ch: Channel, s: Settings, alert: Alert, server?: Target) {
  const { severity, headline, lines } = alert;
  const title = `${server ? `${server.name}${server.environment ? ` (${server.environment})` : ""}: ` : ""}${headline}`;
  const url = server?.id && s.alerts.dashboard_url ? `${s.alerts.dashboard_url.replace(/\/+$/, "")}/servers/${server.id}${alert.tab ? `?tab=${alert.tab}` : ""}` : "";
  const link = url ? [{ href: url, text: "Open in RootFerret" }] : undefined;
  const all: Line[] = [[`${DOT[severity]} `, { b: title }], ...lines];
  const secret = { slack: s.slack.webhook_url, telegram: s.telegram.bot_token, webhook: s.webhook.url, email: s.email.password }[ch];
  if (isSealed(secret)) throw new Error("the stored credential can't be decrypted: restore the key file or enter it again in Settings");
  switch (ch) {
    case "slack":
      return post(s.slack.webhook_url, { text: render(all, STYLES.slack, 3800, link), unfurl_links: false });
    case "telegram":
      return post(`https://api.telegram.org/bot${s.telegram.bot_token}/sendMessage`, {
        chat_id: s.telegram.chat_id, text: render(all, STYLES.telegram, 3800, link), parse_mode: "HTML", link_preview_options: { is_disabled: true },
      });
    case "webhook":
      return post(s.webhook.url, { title, text: render(lines, STYLES.plain, 20_000), severity, server: server?.name ?? null, url: url || null, sent_at: new Date().toISOString() });
    case "email": {
      const e = s.email;
      await nodemailer
        .createTransport({ host: e.host, port: e.port, secure: e.secure, auth: e.user ? { user: e.user, pass: e.password } : undefined, connectionTimeout: 15_000 })
        .sendMail({ from: e.from, to: e.to, subject: `[RootFerret] ${title}`, text: render(lines, STYLES.plain, 20_000, link) });
    }
  }
}

/** Sends to every enabled channel. A failing channel is recorded as an event
 *  instead of being lost silently, and never blocks the others. */
export async function notify(s: Settings, server: Target, alert: Alert) {
  await Promise.all((["slack", "telegram", "webhook", "email"] as const).filter((c) => s[c].enabled).map(async (c) => {
    try {
      await sendTo(c, s, alert, server);
    } catch (e: any) {
      // never store the message as is: fetch errors can include the URL with its token
      const msg = [s.telegram.bot_token, s.slack.webhook_url, s.webhook.url, s.email.password].filter(Boolean).reduce((m, x) => m.replaceAll(x, "***"), String(e.message));
      await update((db) => { pushEvent(db, server, "alert_failed", "warn", `could not send alert via ${c}: ${msg}`); });
    }
  }));
}
