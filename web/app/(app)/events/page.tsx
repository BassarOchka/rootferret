import Link from "next/link";
import { AckAll } from "@/components/AckEvents";
import { Ferret } from "@/components/Ferret";
import { Status } from "@/components/ui";
import { pageSession } from "@/lib/auth";
import { readDb } from "@/lib/db";
import { timeAgo } from "@/lib/util";

const TYPE = { config_change: "Config change", finding: "Security check", cve: "New CVEs", offline: "Offline", alert_failed: "Alert not sent", policy: "Policy" };

export default async function Page({ searchParams }: { searchParams: Promise<{ all?: string }> }) {
  const me = await pageSession();
  const { all } = await searchParams;
  const db = await readDb();
  const ids = new Set(db.servers.map((s) => s.id));
  const list = db.events.filter((e) => all || !e.acknowledged).slice(0, 300);
  return (
    <>
      <div className="mb-5 flex flex-wrap items-center gap-3">
        <h1 className="mr-auto text-lg font-medium">Events</h1>
        <Link className="btn" href={all ? "/events" : "/events?all=1"}>{all ? "Hide acknowledged" : "Show all"}</Link>
        {me.role === "admin" && list.some((e) => !e.acknowledged) && <AckAll />}
      </div>
      {!list.length && (
        <div className="rounded-md border border-dashed border-line px-4 py-12 text-center text-sm dark:border-line-dark">
          <div className="mb-3 flex justify-center"><Ferret kind="sleep" /></div>
          <p>{all ? "No events yet." : "Nothing new."}</p>
          <p className="hint mt-2">Changed config files, new critical findings and CVEs show up here.</p>
        </div>
      )}
      <ul>
        {list.map((e) => (
          <li key={e.id} className={`row flex flex-wrap gap-x-4 gap-y-1 py-2.5 text-sm ${e.acknowledged ? "opacity-60" : ""}`}>
            <span className="w-16"><Status s={e.severity} /></span>
            <span className="min-w-0 flex-1 basis-80 break-words">
              {ids.has(e.server_id) ? <Link href={`/servers/${e.server_id}`} className="font-medium hover:text-accent">{e.server_name || "server"}</Link> : <span className="font-medium">{e.server_name}</span>}
              <span className="hint"> · {TYPE[e.type]} · {timeAgo(e.created_at)}</span><br />{e.message}
            </span>
            {me.role === "admin" && !e.acknowledged && <AckAll id={e.id} />}
          </li>
        ))}
      </ul>
    </>
  );
}
