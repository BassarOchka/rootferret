"use client";
import { useState } from "react";
import { BRAND } from "@/lib/brand";
import { call } from "@/lib/util";
import { ErrorText, Field } from "./ui";

export function AuthForm({ setup }: { setup: boolean }) {
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  async function submit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const f = Object.fromEntries(new FormData(e.currentTarget));
    if (setup && f.password !== f.confirm) return setErr("passwords don't match");
    setBusy(true);
    setErr("");
    try {
      await call(setup ? "/api/setup" : "/api/login", "POST", { username: f.username, password: f.password, code: f.code });
      location.href = "/";
    } catch (x: any) {
      setErr(x.message);
      setBusy(false);
    }
  }
  return (
    <main className="flex min-h-screen items-center justify-center px-4">
      <form onSubmit={submit} className="w-full max-w-sm rounded-md border border-line bg-surface p-6 dark:border-line-dark dark:bg-surface-dark">
        <p className="mb-4 flex items-center gap-2.5 font-semibold"><img src="/icon.svg" alt="" width={36} height={36} />{BRAND}</p>
        <h1 className="mb-4 text-base font-medium">{setup ? "Create the admin account" : "Sign in"}</h1>
        {setup && <Field label="Setup code" hint="Printed in the log: docker compose logs dashboard"><input name="code" className="field font-mono" required autoFocus autoComplete="off" placeholder="XXXX-XXXX-XXXX-XXXX" /></Field>}
        <Field label="Username"><input name="username" className="field" required autoFocus={!setup} autoComplete="username" /></Field>
        <Field label={setup ? "Password (at least 10 characters)" : "Password"}>
          <input name="password" type="password" className="field" required minLength={setup ? 10 : undefined} autoComplete={setup ? "new-password" : "current-password"} />
        </Field>
        {setup && <Field label="Repeat password"><input name="confirm" type="password" className="field" required autoComplete="new-password" /></Field>}
        <ErrorText>{err}</ErrorText>
        <button className="btn btn-primary mt-2 w-full" disabled={busy}>{busy ? "One moment…" : setup ? "Create account" : "Sign in"}</button>
      </form>
    </main>
  );
}
