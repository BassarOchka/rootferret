import { Nav } from "@/components/Nav";
import { pageSession } from "@/lib/auth";
import { readDb } from "@/lib/db";

export const dynamic = "force-dynamic";

export default async function AppLayout({ children }: { children: React.ReactNode }) {
  const s = await pageSession();
  const alerts = (await readDb()).events.filter((e) => !e.acknowledged && e.severity === "crit").length;
  return (
    <>
      <Nav username={s.username} admin={s.role === "admin"} alerts={alerts} />
      <main className="mx-auto max-w-6xl px-4 py-6">{children}</main>
    </>
  );
}
