"use client";
import { useState } from "react";
import type { Package } from "@/lib/types";

export function Packages({ list }: { list: Package[] }) {
  const [q, setQ] = useState("");
  const hit = list.filter((p) => p.name.toLowerCase().includes(q.toLowerCase()));
  return (
    <section>
      <h2 className="mb-2 text-sm font-medium">Packages <span className="hint">({list.length})</span></h2>
      <input aria-label="Filter packages" className="field mb-2 max-w-xs" placeholder="Filter by name" value={q} onChange={(e) => setQ(e.target.value)} />
      <div className="max-h-[70vh] overflow-y-auto" tabIndex={0}>
        <table className="w-full border-collapse font-mono text-xs"><tbody>
          {hit.slice(0, 3000).map((p, i) => <tr key={i} className="row"><td className="td break-all">{p.name}</td><td className="td break-all">{p.version}</td></tr>)}
        </tbody></table>
        {!hit.length && <p className="hint py-3">No package matches.</p>}
      </div>
    </section>
  );
}
