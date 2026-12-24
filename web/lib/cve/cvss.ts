import type { CveSeverity } from "../types.ts";

export function scoreToSeverity(n: number): CveSeverity {
  return n >= 9 ? "critical" : n >= 7 ? "high" : n >= 4 ? "medium" : n > 0 ? "low" : "unknown";
}

/** CVSS v3.0/3.1 base score, per the FIRST specification. */
export function cvss3(vector: string): number | null {
  const m = Object.fromEntries(vector.split("/").slice(1).map((x) => x.split(":")));
  const changed = m.S === "C";
  const cia = { H: 0.56, L: 0.22, N: 0 } as Record<string, number>;
  const AV = ({ N: 0.85, A: 0.62, L: 0.55, P: 0.2 } as Record<string, number>)[m.AV];
  const AC = ({ L: 0.77, H: 0.44 } as Record<string, number>)[m.AC];
  const PR = ({ N: 0.85, L: changed ? 0.68 : 0.62, H: changed ? 0.5 : 0.27 } as Record<string, number>)[m.PR];
  const UI = ({ N: 0.85, R: 0.62 } as Record<string, number>)[m.UI];
  const [c, i, a] = [cia[m.C], cia[m.I], cia[m.A]];
  if ([AV, AC, PR, UI, c, i, a].some((v) => v === undefined)) return null;
  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 : 6.42 * iss;
  if (impact <= 0) return 0;
  const raw = Math.min((changed ? 1.08 : 1) * (impact + 8.22 * AV * AC * PR * UI), 10);
  const n = Math.round(raw * 100_000);
  return n % 10_000 === 0 ? n / 100_000 : (Math.floor(n / 10_000) + 1) / 10;
}
