import { redirect } from "next/navigation";
import { AuthForm } from "@/components/AuthForm";
import { getSession } from "@/lib/auth";
import { readDb } from "@/lib/db";

export const dynamic = "force-dynamic";

export default async function Page() {
  const ready = (await readDb()).users.length > 0;
  if (!ready) redirect("/setup");
  if (await getSession()) redirect("/");
  return <AuthForm setup={false} />;
}
