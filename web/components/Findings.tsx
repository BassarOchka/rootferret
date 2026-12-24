import type { Finding } from "@/lib/types";
import { CopyLine, Status } from "./ui";

const CATS: [string, string][] = [["rootkit", "Rootkits and persistence"], ["malware", "Viruses and malware"], ["sqli", "SQL injection"], ["accounts", "Accounts and access"], ["exposure", "Exposure"]];
const RANK = { crit: 0, warn: 1, info: 2 };

export function Findings({ list }: { list: Finding[] }) {
  return (
    <section className="mb-8">
      <h2 className="mb-1 text-sm font-medium">Security checks</h2>
      <p className="hint mb-3">Open a check to see the exact paths and the commands to verify it by hand.</p>
      {CATS.map(([cat, title]) => {
        const items = list.filter((f) => f.category === cat).sort((a, b) => RANK[a.severity] - RANK[b.severity]);
        return items.length > 0 && (
          <div key={cat} className="mb-4">
            <h3 className="hint mb-1">{title}</h3>
            <ul>
              {items.map((f, i) => (
                <li key={i} className="row">
                  <details open={f.severity === "crit"}>
                    <summary className="flex cursor-pointer gap-3 py-2 text-sm">
                      <span className="w-16 shrink-0 pt-0.5"><Status s={f.severity} /></span>
                      <span className="min-w-0 break-words">{f.detail} <span className="hint font-mono">{f.check}</span></span>
                    </summary>
                    <div className="space-y-3 pb-3 sm:pl-[76px]">
                      {f.paths.length > 0 && <div><p className="label">Found at</p><ul className="space-y-0.5">{f.paths.map((p, j) => <li key={j} className="break-all font-mono text-xs">{p}</li>)}</ul></div>}
                      {f.verify.length > 0 && <div><p className="label">Check by hand on the server</p><div className="space-y-1">{f.verify.map((v, j) => <CopyLine key={j} text={v} />)}</div></div>}
                      {!f.paths.length && !f.verify.length && <p className="hint">No paths or commands for this check.</p>}
                    </div>
                  </details>
                </li>
              ))}
            </ul>
          </div>
        );
      })}
    </section>
  );
}
