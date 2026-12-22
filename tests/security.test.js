import test from "node:test";
import assert from "node:assert/strict";
import { openTestDb } from "./helpers/db.js";
import { migrate, DEFAULT_ORG_ID } from "../server/store.js";
import { api, digest, uid, secret } from "../server/core.js";
import { identity } from "../server/identity.js";
import {
  isPrivateOrReservedIp,
  redactSensitiveText,
  maskSecret,
  encryptField,
  decryptField,
} from "../server/crypto.js";

const origin = "http://127.0.0.1:8000";

async function setupAuth() {
  const db = await openTestDb();
  await migrate(db);
  const code = secret();
  const pw = secret();
  await db.batch([
    [
      "INSERT INTO members(id,role,email,invite,expires,created,org_id,failed_attempts) VALUES(?,?,?,?,?,?,?,0)",
      uid(), "owner", "sec@acme.test", await digest(code), Date.now() + 86400000, Date.now(), DEFAULT_ORG_ID,
    ],
  ]);
  const env = { self: true, identity: identity(origin, false), origin };
  const call = (path, data, headers = {}) =>
    api(
      new Request(origin + "/api/" + path, {
        method: data ? "POST" : "GET",
        headers: { "content-type": "application/json", ...headers },
        body: data ? JSON.stringify(data) : undefined,
      }),
      db,
      env,
    );
  const reg = await call("register", { email: "sec@acme.test", code, password: pw }, { "x-cybernexus": "1", origin });
  return { call, pw, cookie: reg.headers.get("set-cookie").split(";")[0] };
}

test("SSRF guard blocks all private, loopback, and reserved IP ranges", () => {
  for (const ip of ["127.0.0.1", "10.0.0.1", "172.16.5.4", "192.168.1.1", "169.254.169.254", "::1", "localhost"]) {
    assert.equal(isPrivateOrReservedIp(ip), true, `Expected ${ip} to be blocked`);
  }
  assert.equal(isPrivateOrReservedIp("8.8.8.8"), false);
  assert.equal(isPrivateOrReservedIp("1.1.1.1"), false);
});

test("sensitive data redaction & secret masking", () => {
  const input = "Contact alice@example.com with Bearer abcdefghijklmnopqrstuvwxyz123456 and key sk-1234567890abcdefghijklmnop";
  const clean = redactSensitiveText(input);
  assert.doesNotMatch(clean, /alice@example\.com/);
  assert.doesNotMatch(clean, /abcdefghijklmnopqrstuvwxyz/);
  assert.doesNotMatch(clean, /sk-123456/);
  assert.equal(maskSecret("super-secret-value-999"), "sup••••••999");
  assert.equal(maskSecret("abc"), "••••••");
});

test("AES-256-GCM field encryption round-trip", () => {
  process.env.ENCRYPTION_KEY = "test-encryption-key-material-for-unit-tests";
  const enc = encryptField("JBSWY3DPEHPK3PXP");
  assert.ok(enc.startsWith("enc:"));
  assert.equal(decryptField(enc), "JBSWY3DPEHPK3PXP");
});

test("CSRF header and Origin enforcement reject forged requests", async () => {
  const { call, cookie } = await setupAuth();
  assert.equal((await call("open", { scan: uid() }, { cookie, origin })).status, 403);
  assert.equal((await call("open", { scan: uid() }, { cookie, "x-cybernexus": "1", origin: "https://evil.test" })).status, 403);
});

test("reputation lookup enforces explicit user consent", async () => {
  const { call, cookie } = await setupAuth();
  const res = await call(
    "reputation/lookup",
    { type: "ip", value: "8.8.8.8", consent: false },
    { cookie, "x-cybernexus": "1", origin },
  );
  assert.equal(res.status, 400);
});

test("account locks out after 5 consecutive failed logins", async () => {
  const { call } = await setupAuth();
  for (let i = 0; i < 5; i++) {
    const r = await call("login", { email: "sec@acme.test", password: "wrong-password-12345" }, { "x-cybernexus": "1", origin });
    assert.equal(r.status, 401);
  }
  const locked = await call("login", { email: "sec@acme.test", password: "wrong-password-12345" }, { "x-cybernexus": "1", origin });
  assert.equal(locked.status, 429);
});
