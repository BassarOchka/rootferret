"use client";
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { call } from "@/lib/util";

export function SyncCves({ last, errors, running, admin }: { last: string; errors: string[]; running: boolean; admin: boolean }) {
  const router = useRouter();
  const [busy, setBusy] = useState(running);
  useEffect(() => {
    if (!busy) return;
    const t = setInterval(async () => {
      if (!(await call("/api/cve/sync")).running) { setBusy(false); router.refresh(); }
    }, 2000);
    return () => clearInterval(t);
  }, [busy, router]);
  return (
    <div className="mb-4">
      <div className="flex items-center gap-3">
        <span className="hint">{busy ? "Updating CVE data. The first run can take a few minutes." : `CVE data updated ${last}`}</span>
        {admin && !busy && <button className="btn px-2 py-0.5 text-xs" onClick={() => call("/api/cve/sync", "POST").then(() => setBusy(true))}>Update now</button>}
      </div>
      {!busy && errors.length > 0 && (
        <details className="mt-1 text-xs text-warn-ink dark:text-warn-ink-dark">
          <summary>Last update had {errors.length} problem(s)</summary>
          <ul className="mt-1 list-disc pl-5">{errors.map((e, i) => <li key={i} className="break-words">{e}</li>)}</ul>
        </details>
      )}
    </div>
  );
}
