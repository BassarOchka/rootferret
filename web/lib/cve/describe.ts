// Short CVE descriptions for the AI snapshot, fetched when first needed.
import { readFile, writeFile } from "fs/promises";
import path from "path";

export async function describe(cves: string[], dataDir: string): Promise<Record<string, string>> {
  const file = path.join(dataDir, "cve-text.json");
  const known: Record<string, string> = await readFile(file, "utf-8").then(JSON.parse).catch(() => ({}));
  const todo = [...new Set(cves)].filter((c) => !(c in known) && /^CVE-\d{4}-\d+$/.test(c));
  let added = 0;
  const queue = todo.values();
  await Promise.all(Array.from({ length: Math.min(20, todo.length) }, async () => {
    for (const id of queue) {
      try {
        const res = await fetch(`https://api.osv.dev/v1/vulns/${id}`, { signal: AbortSignal.timeout(10_000) });
        if (!res.ok) continue;
        const v = await res.json();
        const text = [v.summary, v.details].filter(Boolean).join(". ").replace(/\s+/g, " ").slice(0, 400);
        if (text) { known[id] = text; added++; }
      } catch { /* the analysis works without a description */ }
    }
  }));
  if (added) await writeFile(file, JSON.stringify(known)).catch(() => undefined);
  return Object.fromEntries(cves.filter((c) => known[c]).map((c) => [c, known[c]]));
}
