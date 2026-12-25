import { ENVIRONMENTS, type Environment } from "./types";

export const str = (v: unknown, max = 200) => String(v ?? "").trim().slice(0, max);
export const env = (v: unknown): Environment => (ENVIRONMENTS.includes(v as any) ? (v as Environment) : "");
export const bad = (error: string, status = 400) => Response.json({ error }, { status });

/** Parses a JSON body, reading at most max bytes. null: not a JSON object, or too large. */
export async function readJson(req: Request, max = 1 << 20): Promise<any> {
  const parts: Uint8Array[] = [];
  let size = 0;
  try {
    for await (const chunk of (req.body ?? []) as AsyncIterable<Uint8Array>) {
      if ((size += chunk.length) > max) return null;
      parts.push(chunk);
    }
    const v = JSON.parse(Buffer.concat(parts).toString("utf8"));
    return v && typeof v === "object" ? v : null;
  } catch {
    return null;
  }
}
