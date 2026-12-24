import { SettingsForm } from "@/components/SettingsForm";
import { Users } from "@/components/Users";
import { pageSession } from "@/lib/auth";
import { readDb } from "@/lib/db";
import { maskSettings } from "@/lib/settings";

export default async function Page() {
  const me = await pageSession(true);
  const db = await readDb();
  return (
    <>
      <h1 className="mb-5 text-lg font-medium">Settings</h1>
      <SettingsForm initial={maskSettings(db.settings)} />
      <Users list={db.users.map(({ username, role }) => ({ username, role }))} me={me.username} />
    </>
  );
}
