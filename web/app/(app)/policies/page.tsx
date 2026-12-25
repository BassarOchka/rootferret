import { Policies } from "@/components/Policies";
import { pageSession } from "@/lib/auth";
import { readDb } from "@/lib/db";
import { policyOf } from "@/lib/policy";

export default async function Page() {
  await pageSession(true);
  const db = await readDb();
  const used: Record<string, number> = {};
  for (const s of db.servers) { const { id } = policyOf(db.policies, s); used[id] = (used[id] ?? 0) + 1; }
  return <Policies initial={db.policies} used={used} />;
}
