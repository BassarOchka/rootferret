// First start: creating the admin takes a code from the server's log, so that
// being the first to open the page is not enough.
import { randomInt, timingSafeEqual } from "node:crypto";
import { readDb } from "./db";

const ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // no 0/O, 1/I
const g = globalThis as unknown as { __rfSetup?: string };

const code = () => (g.__rfSetup ??= Array.from({ length: 16 }, () => ALPHABET[randomInt(ALPHABET.length)]).join(""));

export async function announceSetup() {
  if ((await readDb()).users.length) return;
  console.log(`\nNo admin account yet. Open the dashboard and enter this setup code: ${code().match(/.{4}/g)!.join("-")}\n`);
}

export function setupCodeMatches(input: unknown): boolean {
  const a = Buffer.from(String(input ?? "").toUpperCase().replace(/[^A-Z0-9]/g, ""));
  const b = Buffer.from(code());
  return a.length === b.length && timingSafeEqual(a, b);
}
