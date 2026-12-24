// CISA KEV: vulnerabilities known to be used in real attacks.
import { mkdir, readFile, writeFile } from "fs/promises";
import path from "path";

const URLS = [
  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
  "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json", // CISA's own mirror
];

export function parseKev(doc: any): string[] {
  const ids = (doc?.vulnerabilities ?? []).map((v: any) => String(v.cveID)).filter((x: string) => x.startsWith("CVE-"));
  if (!ids.length) throw new Error("unexpected format");
  return ids;
}

/** The last good copy is kept, so a failed download never clears the marks. */
export async function fetchKev(dataDir: string): Promise<{ kev: Set<string>; error?: string }> {
  const file = path.join(dataDir, "kev-cache.json");
  let error = "";
  for (const url of URLS) {
    try {
      const res = await fetch(url, { signal: AbortSignal.timeout(60_000) });
      if (!res.ok) throw new Error(`status ${res.status}`);
      const ids = parseKev(await res.json());
      await mkdir(dataDir, { recursive: true });
      await writeFile(file, JSON.stringify(ids));
      return { kev: new Set(ids) };
    } catch (e: any) {
      error = `CISA KEV list: ${e.message}`;
    }
  }
  const old: string[] = await readFile(file, "utf-8").then(JSON.parse).catch(() => []);
  return { kev: new Set(old), error };
}
