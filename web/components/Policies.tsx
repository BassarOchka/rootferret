"use client";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { DEFAULT_POLICY, MODES, MODULES } from "@/lib/policy";
import type { Policy } from "@/lib/types";
import { call } from "@/lib/util";
import { ErrorText, Field } from "./ui";

const HOURS: [number, string][] = [[6, "every 6 hours"], [12, "every 12 hours"], [24, "once a day"], [168, "once a week"], [0, "only on request"]];

export function Policies({ initial, used }: { initial: Policy[]; used: Record<string, number> }) {
  const [draft, setDraft] = useState<Policy | null>(null);
  return (
    <>
      <div className="mb-2 flex flex-wrap items-center gap-3">
        <h1 className="mr-auto text-lg font-medium">Policies</h1>
        {!draft && <button className="btn btn-primary" onClick={() => setDraft({ ...structuredClone(initial.find((p) => p.id === DEFAULT_POLICY) ?? initial[0]), id: "", name: "" })}>New policy</button>}
      </div>
      <p className="hint mb-6 max-w-2xl">A policy decides what the agents check. Auto means: only where there is something to look at. The list of installed packages and their CVEs is always on. Agents pick up a change within half a minute. Needs agent 0.6 or newer.</p>
      {draft && <Editor key="new" p={draft} used={0} open onDone={() => setDraft(null)} />}
      {initial.map((p) => <Editor key={p.id + JSON.stringify(p)} p={p} used={used[p.id] ?? 0} />)}
    </>
  );
}

function Editor({ p, used, open, onDone }: { p: Policy; used: number; open?: boolean; onDone?: () => void }) {
  const router = useRouter();
  const [v, setV] = useState(p);
  const [err, setErr] = useState("");
  const [sure, setSure] = useState(false);
  const act = async (fn: () => Promise<unknown>) => { try { await fn(); setErr(""); onDone?.(); router.refresh(); } catch (e: any) { setErr(e.message); } };
  const off = MODULES.filter((m) => p.modules[m.id] === "off").map((m) => m.label.toLowerCase());
  return (
    <details open={open} className="border-t border-line dark:border-line-dark">
      <summary className="flex cursor-pointer flex-wrap items-baseline gap-x-3 py-3 text-sm">
        <span className="font-medium">{p.name || "New policy"}</span>
        {p.id && <span className="hint">{used} server{used === 1 ? "" : "s"}</span>}
        {p.id && <span className="hint">{off.length ? `off: ${off.join(", ")}` : "nothing switched off"}</span>}
      </summary>
      <form className="max-w-2xl pb-6" onSubmit={(e) => { e.preventDefault(); act(() => call(p.id ? `/api/policies/${p.id}` : "/api/policies", p.id ? "PUT" : "POST", v)); }}>
        <div className="grid gap-x-4 sm:grid-cols-2">
          <Field label="Name"><input className="field" required maxLength={60} value={v.name} onChange={(e) => setV({ ...v, name: e.target.value })} /></Field>
          <Field label="Full scan" hint="Applications, containers, images, webshells, antivirus">
            <select className="field" value={v.scan_hours} onChange={(e) => setV({ ...v, scan_hours: Number(e.target.value) })}>
              {HOURS.map(([h, t]) => <option key={h} value={h}>{t}</option>)}
              {!HOURS.some(([h]) => h === v.scan_hours) && <option value={v.scan_hours}>every {v.scan_hours} hours</option>}
            </select>
          </Field>
        </div>
        {MODULES.map((m) => (
          <fieldset key={m.id} className="row flex flex-wrap items-center gap-x-4 gap-y-1 py-2">
            <legend className="sr-only">{m.label}</legend>
            <span className="min-w-0 flex-1 basis-64 text-sm">{m.label}<span className="hint block">{m.help}</span></span>
            <span className="flex gap-4">
              {MODES.map((x) => (
                <label key={x} className="flex cursor-pointer items-center gap-1.5 py-1 text-sm">
                  <input type="radio" name={m.id} checked={v.modules[m.id] === x} onChange={() => setV({ ...v, modules: { ...v.modules, [m.id]: x } })} /> {x}
                </label>
              ))}
            </span>
          </fieldset>
        ))}
        <ErrorText>{err}</ErrorText>
        <div className="mt-4 flex gap-2">
          <button className="btn btn-primary">{p.id ? "Save" : "Create"}</button>
          {!p.id && <button type="button" className="btn" onClick={onDone}>Cancel</button>}
          {p.id && p.id !== DEFAULT_POLICY && (
            <button type="button" className="btn ml-auto text-crit dark:text-crit-dark" onClick={() => (sure ? act(() => call(`/api/policies/${p.id}`, "DELETE")) : setSure(true))}>{sure ? "Really delete?" : "Delete"}</button>
          )}
        </div>
      </form>
    </details>
  );
}
