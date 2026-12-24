import { Client, EqualityFilter, OrFilter } from "ldapts";
import type { LdapConfig, Role } from "./types";

const escapeDn = (s: string) => s.replace(/[,\\#+<>;"=\0]/g, (c) => `\\${c.charCodeAt(0).toString(16).padStart(2, "0")}`);

/** Checks the password by binding as the user, then maps groups to a role. */
export async function ldapLogin(cfg: LdapConfig, username: string, password: string): Promise<{ role?: Role; error?: string }> {
  // LDAP treats an empty password as an anonymous bind, which SUCCEEDS.
  if (!password || !/^[\w.@\- ]{1,128}$/u.test(username)) return {};
  const client = new Client({
    url: cfg.url, timeout: 8000, connectTimeout: 8000,
    tlsOptions: cfg.url.startsWith("ldaps:") ? { rejectUnauthorized: !cfg.skip_tls_verify } : undefined,
  });
  const bare = username.split("@")[0];
  const bindDn = cfg.user_dn_template ? cfg.user_dn_template.replaceAll("{username}", escapeDn(bare)) : `${bare}@${cfg.domain}`;
  try {
    try {
      await client.bind(bindDn, password);
    } catch (e: any) {
      if (e?.code === 49) return {}; // invalid credentials
      return { error: "directory server is unreachable or refused the request" };
    }
    if (!cfg.allowed_group_dn && !cfg.admin_group_dn) return { role: "viewer" };
    const { searchEntries } = await client.search(cfg.base_dn, {
      scope: "sub", attributes: ["memberOf"], sizeLimit: 2,
      filter: new OrFilter({
        filters: [
          new EqualityFilter({ attribute: "sAMAccountName", value: bare }),
          new EqualityFilter({ attribute: "uid", value: bare }),
        ],
      }),
    });
    if (searchEntries.length !== 1) return { error: "account not found under the configured base DN" };
    const groups = ([] as unknown[]).concat(searchEntries[0].memberOf ?? []).map((x) => String(x).toLowerCase());
    if (cfg.admin_group_dn && groups.includes(cfg.admin_group_dn.toLowerCase())) return { role: "admin" };
    if (!cfg.allowed_group_dn || groups.includes(cfg.allowed_group_dn.toLowerCase())) return { role: "viewer" };
    return { error: "your account is not in a group allowed to sign in" };
  } catch {
    return { error: "directory lookup failed" };
  } finally {
    await client.unbind().catch(() => undefined);
  }
}
