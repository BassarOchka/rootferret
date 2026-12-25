// Encryption of stored credentials with a key kept outside the database.
import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";

const PREFIX = "enc:v1:";
export const isSealed = (v: string) => v.startsWith(PREFIX);

/** ROOTFERRET_SECRET_KEY, or a key file created on first use. */
export function loadKey(file: string): Buffer {
  const env = process.env.ROOTFERRET_SECRET_KEY;
  if (env) {
    if (env.length < 32) throw new Error("ROOTFERRET_SECRET_KEY must be at least 32 characters, for example from: openssl rand -hex 32");
    return createHash("sha256").update(env).digest();
  }
  mkdirSync(path.dirname(file), { recursive: true });
  try {
    writeFileSync(file, randomBytes(32).toString("hex") + "\n", { mode: 0o600, flag: "wx" });
  } catch (e: any) {
    if (e.code !== "EEXIST") throw e;
  }
  const hex = readFileSync(file, "utf8").trim();
  if (!/^[0-9a-f]{64}$/.test(hex)) throw new Error(`${file} is damaged: expected 64 hex digits`);
  return Buffer.from(hex, "hex");
}

/** name ties the value to its field, so values can't be swapped inside the database. */
export function seal(key: Buffer, name: string, value: string): string {
  if (!value || isSealed(value)) return value;
  const iv = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", key, iv).setAAD(Buffer.from(name));
  const data = Buffer.concat([c.update(value, "utf8"), c.final()]);
  return PREFIX + Buffer.concat([iv, c.getAuthTag(), data]).toString("base64");
}

/** With the wrong key the value comes back still sealed: saving must not
 *  destroy it, because the right key file may return. */
export function unseal(key: Buffer, name: string, value: string): string {
  if (!isSealed(value)) return value;
  try {
    const b = Buffer.from(value.slice(PREFIX.length), "base64");
    const d = createDecipheriv("aes-256-gcm", key, b.subarray(0, 12), { authTagLength: 16 }).setAAD(Buffer.from(name)).setAuthTag(b.subarray(12, 28));
    return Buffer.concat([d.update(b.subarray(28)), d.final()]).toString("utf8");
  } catch {
    return value;
  }
}
