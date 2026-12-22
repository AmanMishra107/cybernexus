import test from "node:test";
import assert from "node:assert/strict";
import { PGlite } from "@electric-sql/pglite";
import { openTestDb } from "./helpers/db.js";
import { api, digest, uid, secret } from "../server/core.js";
import { migrate, postgres } from "../server/store.js";
import { identity } from "../server/identity.js";
import { flush } from "../server/mail.js";
import { sample, analyze } from "../src/analyze.js";
const origin = "http://127.0.0.1:8000";
async function prepare(db) {
  await migrate(db);
  await migrate(db);
  const admin = { id: uid(), role: "owner", email: "owner@example.org" };
  const code = secret();
  await db.batch([
    [
      "INSERT INTO members(id,role,email,invite,expires,created) VALUES(?,?,?,?,?,?)",
      admin.id,
      admin.role,
      admin.email,
      await digest(code),
      Date.now() + 999999,
      Date.now(),
    ],
  ]);
  const env = {
    self: true,
    identity: identity(origin, false),
    origin,
    mail: true,
  };
  function call(path, data, cookie = "", headers = {}) {
    const req = new Request(origin + "/api/" + path, {
      method: data ? "POST" : "GET",
      headers: {
        "content-type": "application/json",
        "x-cybernexus": "1",
        cookie,
        origin,
        ...headers,
      },
      body: JSON.stringify(data),
    });
    return api(req, db, env);
  }
  const body = { code, email: admin.email, password: secret() };
  const res = await call("register", body);
  assert.equal(res.status, 200);
  return { call, body, cookie: res.headers.get("set-cookie").split(";")[0] };
}
async function setup() {
  const db = await openTestDb();
  return { db, ...(await prepare(db)) };
}
test("invalidated invitations and logout", async () => {
  const { call, cookie, body } = await setup();
  assert.equal((await call("register", body)).status, 401);
  assert.equal((await call("state")).status, 401);
  assert.equal(
    (await call("logout", {}, cookie, { origin: "https://different.test" }))
      .status,
    403,
  );
  assert.equal((await call("logout", {}, cookie)).status, 200);
  assert.equal((await call("state", undefined, cookie)).status, 401);
  assert.equal((await call("login", body)).status, 200);
});
test("viewer rejected, sessions revoked on role change", async () => {
  const { call, cookie } = await setup();
  const email = "read@example.org";
  const invite = await (
    await call("invite", { email, role: "viewer" }, cookie)
  ).json();
  const r = await call("register", {
    email,
    code: invite.token,
    password: secret(),
  });
  const other = r.headers.get("set-cookie").split(";")[0];
  const state = await (await call("state", undefined, other)).json();
  assert.equal(state.role, "viewer");
  for (const path of ["scan", "source", "role", "invite", "update", "assist"])
    assert.equal((await call(path, {}, other)).status, 403);
  const member = state.members.find((m) => m.email === email);
  assert.equal(
    (await call("role", { id: member.id, role: "analyst" }, cookie)).status,
    200,
  );
  assert.equal((await call("state", undefined, other)).status, 401);
});
async function caseTest(db, { call, cookie }) {
  const r = await analyze("log", sample.log);
  r.score = 0;
  for (let i = 0; i < 2; i++) {
    const res = await call("scan", r, cookie);
    assert.equal(res.status, 200);
    assert.equal((await res.json()).score, 90);
  }
  const data = await (await call("state", undefined, cookie)).json();
  assert.equal(data.cases.length, 1);
  let incident = data.cases[0];
  assert.equal(
    (
      await call(
        "update",
        { ...incident, status: "Resolved", note: "" },
        cookie,
      )
    ).status,
    400,
  );
  const update = {
    ...incident,
    assignee: data.members[0].id,
    status: "Resolved",
    note: "Reviewed access",
  };
  assert.equal((await call("update", update, cookie)).status, 200);
  assert.equal((await call("update", update, cookie)).status, 409);
  assert.equal(
    (await (await call("case/" + incident.id, undefined, cookie)).json()).events
      .length,
    2,
  );
  const sent = [];
  await flush(db, async (id) => sent.push(id));
  await flush(db, async (id) => sent.push(id));
  assert.deepEqual(sent, [incident.id]);
}
test("SQLite atomic incident, deduplication, concurrency, email", async () => {
  const ctx = await setup();
  await caseTest(ctx.db, ctx);
});
test("collector limited to ingestion and immediately revocable", async () => {
  const { call, cookie } = await setup();
  const { token } = await (
    await call("source", { name: "Office" }, cookie)
  ).json();
  const headers = { authorization: "Bearer " + token };
  const body = {
    failures: 7,
    peak: 6,
    success: true,
    denied: 0,
    id: uid(),
    region: "Mumbai",
  };
  assert.equal((await call("ingest", body, "", headers)).status, 200);
  assert.equal((await call("state", undefined, "", headers)).status, 401);
  const state = await (await call("state", undefined, cookie)).json();
  assert.equal(state.records[0].region, "Mumbai");
  assert.equal(state.cases.length, 1);
  assert.equal(
    (await call("revoke", { id: state.sources[0].id }, cookie)).status,
    200,
  );
  assert.equal((await call("ingest", body, "", headers)).status, 403);
});
test("PostgreSQL transaction path via PGlite", async () => {
  const conn = new PGlite();
  try {
    await conn.exec("SET search_path TO cn_private");
    const client = {
      query: (...a) =>
        conn.query(...a).then((r) => ({ ...r, rowCount: r.affectedRows })),
      release() {},
    };
    const db = postgres({ ...client, connect: async () => client });
    await caseTest(db, await prepare(db));
  } finally {
    await conn.close();
  }
});
