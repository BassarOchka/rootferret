import Link from "next/link";
import { AddServer } from "@/components/AddServer";
import { SyncCves } from "@/components/SyncCves";
import { EnvBadge, Status } from "@/components/ui";
import { pageSession } from "@/lib/auth";
import { syncRunning } from "@/lib/cve/sync";
import { readDb } from "@/lib/db";
import { ENVIRONMENTS, isImage, type Server } from "@/lib/types";
import { openCounts, timeAgo, worst } from "@/lib/util";

export default async function Page({ searchParams }: { searchParams: Promise<{ env?: string }> }) {
  const me = await pageSession();
  const { env } = await searchParams;
  const db = await readDb();
  const shown = db.servers.filter((s) => !env || s.environment === env);
  const projects = [...new Set(db.servers.map((s) => s.project).filter(Boolean))].sort();
  const groups = Object.entries(Object.groupBy(shown, (s) => s.project)).sort(([a], [b]) => (a === "" ? 1 : b === "" ? -1 : a.localeCompare(b)));
  const counts = shown.map((s) => openCounts(s.cves));
  const stats: [string, number, boolean][] = [
    ["servers", shown.length, false],
    ["open CVEs exploited in attacks", shown.reduce((n, s) => n + s.cves.filter((c) => c.kev && c.ack_status === "open" && !isImage(c.location)).length, 0), true],
    ["open critical CVEs", counts.reduce((n, c) => n + c.critical, 0), true],
    ["open high CVEs", counts.reduce((n, c) => n + c.high, 0), true],
    ["servers with alerts", shown.filter((s) => s.last_report && worst(s.last_report.findings) === "crit").length, true],
  ];
  return (
    <>
      <div className="mb-5 flex flex-wrap items-center gap-3">
        <h1 className="mr-auto text-lg font-medium">Servers</h1>
        <nav className="flex gap-1" aria-label="Environment">
          {["", ...ENVIRONMENTS].map((e) => (
            <Link key={e} href={e ? `/?env=${e}` : "/"} className={`btn px-2 py-1 text-xs ${(env ?? "") === e ? "border-accent text-accent dark:border-accent" : ""}`}>{e || "all"}</Link>
          ))}
        </nav>
        {me.role === "admin" && <AddServer projects={projects} policies={db.policies.map(({ id, name }) => ({ id, name }))} />}
      </div>
      <dl className="mb-5 grid grid-cols-2 gap-4 border-b border-line pb-5 dark:border-line-dark sm:grid-cols-5">
        {stats.map(([label, n, bad]) => (
          <div key={label} className="flex flex-col-reverse">
            <dt className="hint">{label}</dt>
            <dd className={`font-mono text-2xl ${bad && n ? "text-crit dark:text-crit-dark" : ""}`}>{n}</dd>
          </div>
        ))}
      </dl>
      <SyncCves last={timeAgo(db.cve_synced_at)} errors={db.cve_sync_errors} running={syncRunning()} admin={me.role === "admin"} />
      {!shown.length && (
        <p className="rounded-md border border-dashed border-line py-14 text-center text-sm dark:border-line-dark">
          {db.servers.length ? "No servers in this environment." : "No servers yet. Click Add server and run the command it shows on the machine you want to watch."}
        </p>
      )}
      {groups.map(([project, list]) => (
        <section key={project} className="mb-7">
          {(project || groups.length > 1) && <h2 className="mb-1 text-sm font-medium">{project || "No folder"} <span className="hint">({list!.length})</span></h2>}
          <div className="overflow-x-auto">
            <table className="w-full min-w-[720px] table-fixed border-collapse text-sm">
              <thead><tr className="row">
                <th className="th w-[27%]">Server</th><th className="th w-[27%]">System</th><th className="th w-[9%]">Packages</th><th className="th w-[17%]">Open CVEs</th><th className="th w-[10%]">Checks</th><th className="th w-[10%]">Last seen</th>
              </tr></thead>
              <tbody>{list!.map((s) => <Row key={s.id} s={s} />)}</tbody>
            </table>
          </div>
        </section>
      ))}
    </>
  );
}

function Row({ s }: { s: Server }) {
  const r = s.last_report;
  const n = openCounts(s.cves);
  return (
    <tr className="row">
      <td className="td"><span className="flex flex-wrap items-center gap-2"><Link href={`/servers/${s.id}`} className="break-all font-medium hover:text-accent">{s.name || "new server"}</Link><EnvBadge e={s.environment} /></span></td>
      <td className="td text-xs">{r ? <>{r.host.pretty_name || r.host.os_id}<br /><span className="hint font-mono">{r.host.kernel}</span></> : <span className="hint">waiting for the first report</span>}</td>
      <td className="td font-mono text-xs">{r?.packages.length ?? "–"}</td>
      <td className="td font-mono text-xs">{r ? <Link href={`/servers/${s.id}?tab=cves`} className="block hover:underline"><Cves s={s} n={n} /></Link> : "–"}</td>
      <td className="td">{r ? <Status s={worst(r.findings)} /> : "–"}</td>
      <td className="td text-xs">{s.offline_alerted ? <Status s="crit" text={timeAgo(s.last_seen)} /> : timeAgo(s.last_seen)}</td>
    </tr>
  );
}

function Cves({ s, n }: { s: Server; n: ReturnType<typeof openCounts> }) {
  if (!s.last_report) return <>–</>;
  const total = Object.values(n).reduce((a, b) => a + b, 0);
  if (!total && s.cve_coverage === "unsupported") return <span className="hint font-sans">no CVE source</span>;
  if (s.cve_coverage === "pending") return <span className="hint font-sans">not checked yet</span>;
  if (s.cve_coverage === "error" && !s.cves.length) return <span className="hint font-sans">check failed</span>;
  return total ? (
    <span className="flex flex-wrap gap-x-2">
      {n.critical > 0 && <b className="text-crit dark:text-crit-dark">{n.critical} crit</b>}
      {n.high > 0 && <span className="text-crit dark:text-crit-dark">{n.high} high</span>}
      {total - n.critical - n.high > 0 && <span className="hint">{total - n.critical - n.high} other</span>}
    </span>
  ) : <span className="hint font-sans">none</span>;
}
