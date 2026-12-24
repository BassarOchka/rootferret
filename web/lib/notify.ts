import nodemailer from "nodemailer";
import { pushEvent, update } from "./db";
import type { Server, Settings, Severity } from "./types";

type Channel = "slack" | "telegram" | "webhook" | "email";

async function post(url: string, body: unknown) {
  const res = await fetch(url, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), signal: AbortSignal.timeout(15_000),
  });
  if (!res.ok) throw new Error(`returned ${res.status}: ${(await res.text()).slice(0, 200)}`);
}

export async function sendTo(ch: Channel, s: Settings, title: string, text: string, severity: Severity, server?: string) {
  switch (ch) {
    case "slack":
      return post(s.slack.webhook_url, { text: `*${title}*\n${text}` });
    case "telegram":
      // Plain text on purpose: messages contain untrusted file names and log lines.
      return post(`https://api.telegram.org/bot${s.telegram.bot_token}/sendMessage`, { chat_id: s.telegram.chat_id, text: `${title}\n${text}`.slice(0, 4000) });
    case "webhook":
      return post(s.webhook.url, { title, text, severity, server: server ?? null, sent_at: new Date().toISOString() });
    case "email": {
      const e = s.email;
      await nodemailer
        .createTransport({ host: e.host, port: e.port, secure: e.secure, auth: e.user ? { user: e.user, pass: e.password } : undefined, connectionTimeout: 15_000 })
        .sendMail({ from: e.from, to: e.to, subject: title, text });
    }
  }
}

/** Sends to every enabled channel. A failing channel is recorded as an event
 *  instead of being lost silently, and never blocks the others. */
export async function notify(s: Settings, server: Server, severity: Severity, text: string) {
  const title = `[RootFerret] ${server.name}${server.environment ? ` (${server.environment})` : ""}`;
  await Promise.all((["slack", "telegram", "webhook", "email"] as const).filter((c) => s[c].enabled).map(async (c) => {
    try {
      await sendTo(c, s, title, text, severity, server.name);
    } catch (e: any) {
      // never store the message as is: fetch errors can include the URL with its token
      const msg = String(e.message).replaceAll(s.telegram.bot_token || "\0", "***").replaceAll(s.slack.webhook_url || "\0", "***");
      await update((db) => { pushEvent(db, server, "alert_failed", "warn", `could not send alert via ${c}: ${msg}`); });
    }
  }));
}
