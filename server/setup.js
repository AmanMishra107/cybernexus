import { createInterface } from "node:readline/promises";
import { connect, migrate, DEFAULT_ORG_ID, seedDefaults } from "./store.js";
import { uid, digest, audit, secret, email } from "./core.js";
import { seedThreatIntel } from "./intel.js";

process.umask(0o077);
const arg = process.argv[2] || "";
const db = await connect();
await migrate(db);

if (arg === "--health") {
  console.log(JSON.stringify(await db.health(), null, 2));
  await db.close();
  process.exit(0);
}

if (arg === "--migrate-only") {
  console.log("Migrations and system defaults are current.");
  await db.close();
  process.exit(0);
}

if (arg === "--seed") {
  await seedDefaults(db);
  const seeded = await seedThreatIntel(db);
  console.log(`Seed complete. Threat intelligence entries added: ${seeded}.`);
  await db.close();
  process.exit(0);
}

await seedThreatIntel(db);

if (!(await db.one("SELECT id FROM members WHERE role IN ('owner','platform_admin')"))) {
  let value = arg;
  if (value === "--interactive") {
    const rl = createInterface({ input: process.stdin, output: process.stdout });
    value = await rl.question("Owner email: ");
    rl.close();
  }
  const address = email.safeParse(value);
  if (!address.success) {
    throw Error("Run npm run setup -- your-email@example.com");
  }
  const token = secret();
  const id = uid();
  const now = Date.now();
  await db.batch([
    [
      "INSERT INTO members(id,email,role,invite,expires,created,org_id,failed_attempts,email_verified,mfa_enabled) VALUES(?,?,?,?,?,?,?,0,0,0)",
      id,
      address.data,
      "owner",
      await digest(token),
      now + 86400000,
      now,
      DEFAULT_ORG_ID,
    ],
    [
      "INSERT INTO organization_memberships(id,org_id,member_id,role,status,joined_at) VALUES(?,?,?,?,?,?) ON CONFLICT(org_id,member_id) DO NOTHING",
      uid(),
      DEFAULT_ORG_ID,
      id,
      "owner",
      "active",
      now,
    ],
    audit("setup", "Owner invited", id, "", DEFAULT_ORG_ID),
  ]);
  console.log("Owner activation code (valid for 24 hours, keep private):", token);
} else if (arg === "--renew") {
  const owner = await db.one("SELECT * FROM members WHERE role IN ('owner','platform_admin')");
  if (!owner.invite) throw Error("Owner already active");
  const token = secret();
  await db.batch([
    [
      "UPDATE members SET invite=?,expires=? WHERE id=? AND invite IS NOT NULL",
      await digest(token),
      Date.now() + 86400000,
      owner.id,
    ],
    audit("setup", "Activation renewed", owner.id, "", owner.org_id || DEFAULT_ORG_ID),
  ]);
  console.log("New activation code:", token);
} else {
  console.log("Migrations current. Owner exists.");
}

await db.close();
