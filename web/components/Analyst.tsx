"use client";
import Link from "next/link";
import { useState } from "react";
import type { Msg } from "@/lib/llm";
import { CVE_SEVERITIES, type CveSeverity } from "@/lib/types";
import { call } from "@/lib/util";
import { ErrorText } from "./ui";

const FIRST = "Analyze this server. What needs attention first, what is probably a false positive, and how do I verify and fix each point?";

export function Analyst({ id, configured }: { id: string; configured: boolean }) {
  const [sevs, setSevs] = useState<CveSeverity[]>(["critical", "high"]);
  const [findings, setFindings] = useState(true);
  const [chat, setChat] = useState<Msg[]>([]);
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [info, setInfo] = useState("");

  async function send(content: string) {
    const messages: Msg[] = [...chat, { role: "user", content }];
    setChat(messages); setBusy(true); setErr(""); setText("");
    try {
      const r = await call(`/api/servers/${id}/analyze`, "POST", { severities: sevs, findings, messages });
      setChat([...messages, { role: "assistant", content: r.text }]);
      setInfo(r.cves_total > r.cves_sent ? `The model saw the ${r.cves_sent} most severe of ${r.cves_total} matching CVEs.` : "");
    } catch (e: any) {
      setErr(e.message); setChat(chat); setText(content === FIRST ? "" : content);
    } finally { setBusy(false); }
  }
  const toggle = (s: CveSeverity) => setSevs(sevs.includes(s) ? sevs.filter((x) => x !== s) : [...sevs, s]);
  return (
    <section className="mb-8 rounded-md border border-line p-4 dark:border-line-dark">
      <h2 className="mb-1 text-sm font-medium">AI analysis</h2>
      {!configured ? <p className="hint">Connect OpenRouter, OpenAI, Anthropic or a local model in <Link href="/settings" className="text-accent underline">Settings</Link>.</p> : (
        <>
          <fieldset className="mb-3 flex flex-wrap items-center gap-x-4 gap-y-1 text-sm" disabled={busy}>
            <legend className="hint mb-1">Send to the model: OS, open ports, CVEs exploited in attacks and</legend>
            <label className="flex items-center gap-1.5"><input type="checkbox" checked={findings} onChange={(e) => setFindings(e.target.checked)} /> security checks</label>
            {CVE_SEVERITIES.map((s) => <label key={s} className="flex items-center gap-1.5"><input type="checkbox" checked={sevs.includes(s)} onChange={() => toggle(s)} /> {s} CVEs</label>)}
          </fieldset>
          {chat.length === 0 && !busy && <button className="btn btn-primary mb-3" onClick={() => send(FIRST)}>Analyze server</button>}
          <div className="space-y-3" aria-live="polite">
            {chat.map((m, i) => (
              <div key={i} className={`whitespace-pre-wrap break-words text-sm ${m.role === "user" ? "border-l-2 border-accent pl-3 text-muted dark:text-muted-dark" : "leading-relaxed"}`}>{m.content}</div>
            ))}
            {busy && <p className="hint">The model is thinking…</p>}
          </div>
          {info && <p className="hint mt-2">{info}</p>}
          <ErrorText>{err}</ErrorText>
          <form className="mt-3 flex gap-2" onSubmit={(e) => { e.preventDefault(); if (text.trim()) send(text.trim()); }}>
            <input aria-label="Question" className="field flex-1" placeholder="Ask about this server" value={text} onChange={(e) => setText(e.target.value)} disabled={busy} />
            <button className="btn" disabled={busy || !text.trim()}>Ask</button>
            {chat.length > 0 && <button type="button" className="btn" disabled={busy} onClick={() => { setChat([]); setInfo(""); }}>Clear</button>}
          </form>
          <p className="hint mt-2">Models make mistakes. Verify before you ignore a CVE or run a command.</p>
        </>
      )}
    </section>
  );
}
