import { createHmac, randomBytes, scrypt, timingSafeEqual } from "node:crypto";
import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import { type Db, readDb, update } from "./db";
import { ldapLogin } from "./ldap";
import type { Role, User } from "./types";

const COOKIE = "rf_session";
const MAX_AGE = 7 * 24 * 3600;
const LDAP_MAX_AGE = 12 * 3600; // a disabled directory account loses access the same day

export interface Session {
  username: string;
  role: Role;
}

const derive = (password: string, salt: string) =>
  new Promise<Buffer>((ok, no) => scrypt(password, salt, 64, (e, k) => (e ? no(e) : ok(k))));

export async function makeUser(username: string, password: string, role: Role): Promise<User> {
  const salt = randomBytes(16).toString("hex");
  return { username, role, salt, hash: (await derive(password, salt)).toString("hex") };
}

const mac = (s: string, secret: string) => createHmac("sha256", secret).update(s).digest();

function seal(payload: object, secret: string): string {
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return `${body}.${mac(body, secret).toString("base64url")}`;
}

function open(value: string, secret: string): any {
  const [body, sig] = value.split(".");
  if (!body || !sig || !secret) return null;
  const a = Buffer.from(sig, "base64url");
  const b = mac(body, secret);
  if (a.length !== b.length || !timingSafeEqual(a, b)) return null;
  const p = JSON.parse(Buffer.from(body, "base64url").toString());
  return p.exp > Date.now() / 1000 ? p : null;
}

export async function startSession(username: string, role: Role, ldap: boolean) {
  const { secret, stamp } = await update((db) => {
    db.session_secret ||= randomBytes(32).toString("hex");
    return { secret: db.session_secret, stamp: db.users.find((u) => u.username === username)?.salt.slice(0, 8) ?? "" };
  });
  const maxAge = ldap ? LDAP_MAX_AGE : MAX_AGE;
  const exp = Math.floor(Date.now() / 1000) + maxAge;
  (await cookies()).set(COOKIE, seal({ u: username, r: role, l: ldap, s: stamp, exp }, secret), {
    httpOnly: true,
    sameSite: "strict",
    secure: process.env.ROOTFERRET_SECURE_COOKIES === "true", // set when served over HTTPS
    path: "/",
    maxAge,
  });
}

export async function endSession() {
  (await cookies()).delete(COOKIE);
}

function resolve(db: Db, cookie: string | undefined): Session | null {
  const p = cookie ? open(cookie, db.session_secret) : null;
  if (!p) return null;
  if (p.l) return db.settings.ldap.enabled ? { username: p.u, role: p.r } : null;
  // Local role comes from the db, and the salt stamp ends every session of a
  // user who was deleted or whose password changed.
  const u = db.users.find((x) => x.username === p.u);
  return u && u.salt.slice(0, 8) === p.s ? { username: u.username, role: u.role } : null;
}

export async function getSession(): Promise<Session | null> {
  const value = (await cookies()).get(COOKIE)?.value;
  return resolve(await readDb(), value);
}

/** For pages. Call it in EVERY page, not just the layout: Next.js can render
 *  a page's data without re-running its layout. */
export async function pageSession(adminOnly = false): Promise<Session> {
  const s = await getSession();
  if (!s) redirect((await readDb()).users.length ? "/login" : "/setup");
  if (adminOnly && s.role !== "admin") redirect("/");
  return s;
}

type Handler = (req: Request, ctx: { params: Promise<any> }, session: Session) => Promise<Response>;

/** For API routes: every route except login, setup and the agent endpoint. */
export function guarded(role: Role, fn: Handler) {
  return async (req: Request, ctx: { params: Promise<any> }) => {
    // sent by browsers over HTTPS; the SameSite cookie covers plain HTTP
    if (req.method !== "GET" && !["same-origin", "none", null].includes(req.headers.get("sec-fetch-site"))) return Response.json({ error: "cross-site request refused" }, { status: 403 });
    const s = await getSession();
    if (!s) return Response.json({ error: "not signed in" }, { status: 401 });
    if (role === "admin" && s.role !== "admin") return Response.json({ error: "admin role required" }, { status: 403 });
    return fn(req, ctx, s);
  };
}

// Brute-force brake: 10 failures per username per 15 minutes.
const WINDOW = 15 * 60_000;
const g = globalThis as unknown as { __rfFails?: Map<string, number[]> };
const fails = (g.__rfFails ??= new Map<string, number[]>());

/** Counts the attempt BEFORE the slow password check, so that parallel
 *  requests can't slip through together. */
function tooMany(key: string): boolean {
  const recent = (fails.get(key) ?? []).filter((t) => t > Date.now() - WINDOW);
  if (recent.length >= 10) return true;
  fails.delete(key); // re-inserted at the end: the map stays ordered by last attempt
  fails.set(key, [...recent, Date.now()]);
  for (const [k, times] of fails) {
    if (fails.size <= 10_000 && times.at(-1)! > Date.now() - WINDOW) break;
    fails.delete(k);
  }
  return false;
}

export async function login(username: string, password: string): Promise<{ error: string; status: number } | null> {
  if (username.length > 128 || password.length > 1024) return { error: "wrong username or password", status: 401 };
  const key = username.toLowerCase();
  if (tooMany(key)) return { error: "too many failed attempts, try again in 15 minutes", status: 429 };
  const db = await readDb();
  const user = db.users.find((u) => u.username === username);
  // Hash even for unknown users, so timing doesn't reveal which names exist.
  const got = await derive(password, user?.salt ?? "no-such-user");
  if (user && timingSafeEqual(got, Buffer.from(user.hash, "hex"))) {
    fails.delete(key);
    await startSession(user.username, user.role, false);
    return null;
  }
  let error = "wrong username or password";
  if (!user && db.settings.ldap.enabled) {
    const r = await ldapLogin(db.settings.ldap, username, password);
    if (r.role) {
      fails.delete(key);
      await startSession(username, r.role, true);
      return null;
    }
    if (r.error) error = r.error;
  }
  return { error, status: 401 };
}
