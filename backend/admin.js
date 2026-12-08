// Account recovery from the command line, for when nobody can sign in.
//   docker compose exec backend npm run admin -- list
//   docker compose exec backend npm run admin -- reset-password admin
//   docker compose exec backend npm run admin -- create maria.k analyst Finance
//   docker compose exec backend npm run admin -- enable maria.k
import { initDb, audit } from "./db.js";
import { listAccounts, createAccount, updateAccount, setPassword, tempPassword, ROLES } from "./auth.js";

initDb();
const [cmd, username, role, team] = process.argv.slice(2);
const usage = `Usage: npm run admin -- <command>
  list                               show all accounts
  create <username> <role> [team]    add an account (role: ${ROLES.join(", ")}); prints a temporary password
  reset-password <username>          prints a new temporary password; signs the account out everywhere
  enable <username> | disable <username>`;

try {
  if (cmd === "list") console.table(listAccounts().map(({ username, role, team, disabled, must_change, last_login }) =>
    ({ username, role, team, disabled, must_change, last_login })));
  else if (cmd === "create" && username && role) {
    const r = await createAccount({ username, role, team });
    audit("cli", "account.create", r.account.username, { role, team });
    console.log(`Created ${r.account.username} (${r.account.role}). Temporary password: ${r.password}`);
  } else if (cmd === "reset-password" && username) {
    const pw = tempPassword();
    await setPassword(username, pw, { temporary: true });
    audit("cli", "account.reset_password", username);
    console.log(`Temporary password for ${username}: ${pw}  (they choose a new one when they sign in)`);
  } else if ((cmd === "enable" || cmd === "disable") && username) {
    updateAccount(username, { disabled: cmd === "disable" });
    audit("cli", "account.update", username, { disabled: cmd === "disable" });
    console.log(`${username} ${cmd}d.`);
  } else { console.log(usage); process.exitCode = cmd ? 1 : 0; }
} catch (e) {
  console.error(e.message);
  process.exitCode = 1;
}
