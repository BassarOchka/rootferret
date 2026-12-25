"use client";
import { useRouter } from "next/navigation";
import { useEffect, useRef, useState } from "react";
import { MODULES } from "@/lib/policy";
import type { ScanState } from "@/lib/scan";
import { call, timeAgo } from "@/lib/util";
import { Ferret } from "./Ferret";

const label = (id: string) => MODULES.find((m) => m.id === id)?.label ?? id;

/** Shows a running scan and reloads the page's data when something new arrived. */
export function ScanStatus({ id, initial }: { id: string; initial: ScanState }) {
  const router = useRouter();
  const [s, setS] = useState(initial);
  const [accepted, setAccepted] = useState(false); // taken by the agent, no progress yet
  const last = useRef(initial);

  const take = (n: ScanState) => {
    const o = last.current;
    last.current = n;
    if (o.requested && !n.requested && !n.scan && n.live) setAccepted(true);
    if (n.scan || n.requested) setAccepted(false);
    setS(n);
    return o.requested !== n.requested || !!o.scan !== !!n.scan || o.last_seen !== n.last_seen;
  };
  useEffect(() => { take(initial); }, [initial]);

  const busy = !!s.scan || s.requested || accepted;
  useEffect(() => {
    let stop = false;
    const t = setInterval(async () => {
      if (document.hidden) return;
      const n = await call(`/api/servers/${id}/scan`).catch(() => null);
      if (n && !stop && take(n)) router.refresh();
    }, busy ? 3000 : 10_000);
    return () => { stop = true; clearInterval(t); };
  }, [id, busy, router]);
  useEffect(() => {
    if (!accepted) return;
    const t = setTimeout(() => setAccepted(false), 25_000); // a very short scan can be over already
    return () => clearTimeout(t);
  }, [accepted]);

  if (!busy) return null;
  const steps = s.scan?.steps ?? [];
  return (
    <section role="status" className="mb-6 flex flex-wrap items-center gap-x-5 gap-y-2 rounded-md border border-line bg-surface px-4 py-3 text-sm dark:border-line-dark dark:bg-surface-dark">
      <Ferret kind="dig" />
      {s.scan ? (
        <div className="min-w-0 flex-1 basis-56">
          <p className="font-medium">Scanning <span className="hint font-normal">{steps.filter((x) => x.state === "done").length} of {steps.length} done, started {timeAgo(s.scan.started)}</span></p>
          <ul className="mt-1 flex flex-wrap gap-x-5 gap-y-1 text-xs">
            {steps.map((x) => (
              <li key={x.module} className={x.state === "run" ? "text-accent" : "text-muted dark:text-muted-dark"}>
                {label(x.module)}: {x.state === "done" ? "done" : x.state === "run" ? x.detail || "running" : "waiting"}
              </li>
            ))}
          </ul>
        </div>
      ) : accepted ? <p>The agent is starting the scan.</p> : (
        <p>Scan requested. {s.live ? "The agent picks it up within half a minute." : "The agent picks it up with its next report, normally within 5 minutes. Agents older than 0.6.1 can't show progress."}</p>
      )}
    </section>
  );
}
