import { MODULES } from "@/lib/policy";
import type { AgentReport } from "@/lib/types";

/** Says what is NOT checked, so that silence is never taken for "all clear". */
export function Modules({ report: r, policy }: { report: AgentReport; policy: string }) {
  if (!r.modules.length) return <p className="hint mb-6">This agent is older than 0.6 and doesn&apos;t follow policies. Update it to use them.</p>;
  const label = (id: string) => MODULES.find((m) => m.id === id)?.label ?? id;
  const off = r.modules.filter((m) => !m.active);
  const idle = r.modules.filter((m) => m.active && m.reason);
  return (
    <section className="mb-8">
      <h2 className="mb-1 text-sm font-medium">Policy: {r.policy_local ? "set on the server itself" : policy}</h2>
      <p className="mb-1 text-sm">Checked: packages, {r.modules.filter((m) => m.active && !m.reason).map((m) => label(m.module).toLowerCase()).join(", ")}.</p>
      {idle.map((m) => <p key={m.module} className="text-sm text-warn-ink dark:text-warn-ink-dark">{label(m.module)}: switched on, but {m.reason}</p>)}
      {r.apps.filter((a) => a.ecosystem === "incomplete").map((a) => <p key={a.location} className="text-sm text-warn-ink dark:text-warn-ink-dark">Not finished: {a.location}, {a.note}</p>)}
      {off.length > 0 && <ul className="hint">{off.map((m) => <li key={m.module}>Not checked: {label(m.module).toLowerCase()} ({m.reason})</li>)}</ul>}
    </section>
  );
}
