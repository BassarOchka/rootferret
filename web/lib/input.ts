import { ENVIRONMENTS, type Environment } from "./types";

export const str = (v: unknown, max = 200) => String(v ?? "").trim().slice(0, max);
export const env = (v: unknown): Environment => (ENVIRONMENTS.includes(v as any) ? (v as Environment) : "");
export const bad = (error: string, status = 400) => Response.json({ error }, { status });
