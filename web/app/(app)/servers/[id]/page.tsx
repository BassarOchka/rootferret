import { notFound } from "next/navigation";
import { Analyst } from "@/components/Analyst";
import { Apps } from "@/components/Apps";
import { CveTable } from "@/components/CveTable";
import { Findings } from "@/components/Findings";
import { Packages } from "@/components/Packages";
import { ServerActions } from "@/components/ServerActions";
import { EnvBadge } from "@/components/ui";
import { pageSession } from "@/lib/auth";
import { readDb } from "@/lib/db";
import { timeAgo, uptime } from "@/lib/util";

export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const me = await pageSession();
  const admin = me.role === "admin";
  const { id } = await params;
  const db = await readDb();
  const s = db.servers.find((x) => x.id === id);
  if (!s) notFound();
  const r = s.last_report;
  const m = r?.metrics;
  const projects = [...new Set(db.servers.map((x) => x.project).filter(Boolean))].sort();
  const facts: [string, string][] = r ? [
    ["System", r.host.pretty_name || r.host.os_id],
    ["Kernel / build", r.host.kernel],
    ["Uptime", uptime(r.host.uptime_seconds) + (m?.reboot_required ? ", reboot required" : "")],
    ["Last malware scan", timeAgo(r.last_scan)],
    ...(m ? ([[r.host.os_id === "windows" ? "CPU" : "Load", r.host.os_id === "windows" ? `${m.load1}%` : String(m.load1)], ["Memory used", `${m.mem_used_pct}%`], ["System disk used", `${m.disk_used_pct}%`]] as [string, string][]) : []),
    ["Agent", `v${r.agent_version}, seen ${timeAgo(s.last_seen)}`],
  ] : [];
  const open = m?.listeners.filter((l) => !/^(127\.|::1$)/.test(l.addr)) ?? [];
  return (
    <>
      <div className="mb-5 flex flex-wrap items-center gap-3">
        <h1 className="break-all text-lg font-medium">{s.name || "new server"}</h1>
        <EnvBadge e={s.environment} />
        {s.project && <span className="hint">{s.project}</span>}
        {admin && <div className="ml-auto"><ServerActions id={s.id} name={s.name} environment={s.environment} project={s.project} projects={projects} scanRequested={s.scan_requested} /></div>}
      </div>
      {!r ? (
        <div className="rounded-md border border-dashed border-line px-4 py-12 text-center text-sm dark:border-line-dark">
          <p>No report has arrived from this server yet.</p>
          <p className="hint mt-2">On the server, run <code>sudo /usr/local/bin/rootferret-agent -once</code> (Windows: <code>&amp; "$env:ProgramFiles\rootferret\rootferret-agent.exe" -once</code>). It sends a report right away and prints the reason if it can&apos;t.</p>
        </div>
      ) : (
        <>
          <dl className="mb-8 grid grid-cols-2 gap-4 border-b border-line pb-6 dark:border-line-dark sm:grid-cols-4">
            {facts.map(([k, v]) => <div key={k}><dt className="hint">{k}</dt><dd className="break-words font-mono text-xs">{v}</dd></div>)}
          </dl>
          <Findings list={r.findings} />
          <CveTable id={s.id} cves={s.cves} coverage={s.cve_coverage} os={r.host.pretty_name || r.host.os_id} admin={admin} />
          {admin && <Analyst id={s.id} configured={!!db.settings.llm.provider} />}
          {m && (
            <section className="mb-8">
              <h2 className="mb-2 text-sm font-medium">Ports open to the network <span className="hint">({open.length})</span></h2>
              {open.length ? <ul className="flex flex-wrap gap-2">{open.map((l, i) => <li key={i} className="rounded-sm border border-line px-2 py-1 font-mono text-xs dark:border-line-dark">{l.addr}:{l.port} <span className="hint">{l.process}</span></li>)}</ul> : <p className="hint">Nothing listens outside localhost.</p>}
            </section>
          )}
          <Apps server={s} />
          <Packages list={r.packages} />
        </>
      )}
    </>
  );
}
