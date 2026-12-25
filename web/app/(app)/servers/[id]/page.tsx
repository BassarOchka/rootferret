import Link from "next/link";
import { notFound } from "next/navigation";
import { Apps } from "@/components/Apps";
import { CveTable } from "@/components/CveTable";
import { Ferret } from "@/components/Ferret";
import { Findings } from "@/components/Findings";
import { Modules } from "@/components/Modules";
import { Packages } from "@/components/Packages";
import { ScanStatus } from "@/components/ScanStatus";
import { ServerActions } from "@/components/ServerActions";
import { type Tab, Tabs } from "@/components/Tabs";
import { EnvBadge } from "@/components/ui";
import { pageSession } from "@/lib/auth";
import { readDb } from "@/lib/db";
import { policyOf } from "@/lib/policy";
import { scanState } from "@/lib/scan";
import { openCounts, timeAgo, uptime } from "@/lib/util";

export default async function Page({ params, searchParams }: { params: Promise<{ id: string }>; searchParams: Promise<{ tab?: string }> }) {
  const me = await pageSession();
  const admin = me.role === "admin";
  const { id } = await params;
  const { tab } = await searchParams;
  const db = await readDb();
  const s = db.server(id);
  if (!s) notFound();
  const r = s.last_report;
  const m = r?.metrics;
  const now = scanState(s);
  const projects = [...new Set(db.servers.map((x) => x.project).filter(Boolean))].sort();
  const facts: [string, string][] = r ? [
    ["System", r.host.pretty_name || r.host.os_id],
    ["Kernel / build", r.host.kernel],
    ["Uptime", uptime(r.host.uptime_seconds) + (m?.reboot_required ? ", reboot required" : "")],
    ["Last scan", now.scan ? "running now" : timeAgo(r.last_scan)],
    ...(m ? ([[r.host.os_id === "windows" ? "CPU" : "Load", r.host.os_id === "windows" ? `${m.load1}%` : String(m.load1)], ["Memory used", `${m.mem_used_pct}%`], ["System disk used", `${m.disk_used_pct}%`]] as [string, string][]) : []),
    ["Agent", `v${r.agent_version}, seen ${timeAgo(s.last_seen)}`],
  ] : [];
  const open = m?.listeners.filter((l) => !/^(127\.|::1$)/.test(l.addr)) ?? [];
  const alerts = r?.findings.filter((f) => f.severity === "crit").length ?? 0;
  const cves = openCounts(s.cves);
  const total = Object.values(cves).reduce((a, b) => a + b, 0);
  const tabs: Tab[] = r ? [
    { id: "checks", label: "Checks", count: alerts ? `${alerts} alert${alerts > 1 ? "s" : ""}` : "", bad: true },
    { id: "cves", label: "CVEs", count: String(total), bad: cves.critical + cves.high > 0 },
    { id: "apps", label: "Applications", count: r.apps_at ? String(r.apps.filter((a) => a.ecosystem !== "incomplete").length) : "" },
    { id: "packages", label: "Packages", count: String(r.packages.length) },
    { id: "ports", label: "Open ports", count: String(open.length) },
  ] : [];
  const on = tabs.find((t) => t.id === tab)?.id ?? "checks";
  return (
    <>
      <div className="mb-5 flex flex-wrap items-center gap-3">
        <h1 className="break-all text-lg font-medium">{s.name || "new server"}</h1>
        <EnvBadge e={s.environment} />
        {s.project && <span className="hint">{s.project}</span>}
        {admin && <div className="ml-auto flex flex-wrap gap-2">{r && <Link className="btn" href={`/analyst?server=${s.id}`}>Ask AI</Link>}<ServerActions id={s.id} name={s.name} environment={s.environment} project={s.project} policy={policyOf(db.policies, s).id} projects={projects} policies={db.policies.map(({ id, name }) => ({ id, name }))} scanRequested={s.scan_requested} scanning={!!now.scan} /></div>}
      </div>
      <ScanStatus id={s.id} initial={now} />
      {!r ? (
        <div className="rounded-md border border-dashed border-line px-4 py-12 text-center text-sm dark:border-line-dark">
          <div className="mb-3 flex justify-center"><Ferret kind="sleep" /></div>
          <p>No report has arrived from this server yet.</p>
          <p className="hint mt-2">On the server, run <code>sudo /usr/local/bin/rootferret-agent -check</code> (Windows: <code>&amp; "$env:ProgramFiles\rootferret\rootferret-agent.exe" -check</code>). It sends a report right away and prints the reason if it can&apos;t.</p>
        </div>
      ) : (
        <>
          <dl className="mb-5 grid grid-cols-2 gap-4 sm:grid-cols-4">
            {facts.map(([k, v]) => <div key={k}><dt className="hint">{k}</dt><dd className="break-words font-mono text-xs">{v}</dd></div>)}
          </dl>
          <Tabs base={`/servers/${s.id}`} list={tabs} on={on} />
          {on === "checks" && <><Modules report={r} policy={policyOf(db.policies, s).name} /><Findings list={r.findings} /></>}
          {on === "cves" && <CveTable id={s.id} cves={s.cves} coverage={s.cve_coverage} os={r.host.pretty_name || r.host.os_id} admin={admin} />}
          {on === "apps" && <Apps server={s} />}
          {on === "packages" && <Packages list={r.packages} />}
          {on === "ports" && (
            <section>
              <p className="hint mb-3">Ports that other machines can reach, unless a firewall is in the way.</p>
              {open.length ? <ul className="flex flex-wrap gap-2">{open.map((l, i) => <li key={i} className="rounded-sm border border-line px-2 py-1 font-mono text-xs dark:border-line-dark">{l.addr}:{l.port} <span className="hint">{l.process}</span></li>)}</ul> : <p className="text-sm">Nothing listens outside localhost.</p>}
            </section>
          )}
        </>
      )}
    </>
  );
}
