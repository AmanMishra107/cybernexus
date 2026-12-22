import test from "node:test";
import assert from "node:assert/strict";
import { openTestDb } from "./helpers/db.js";
import { migrate } from "../server/store.js";
import { api } from "../server/core.js";
test("provider boundaries with mock responses", async () => {
  const db = await openTestDb();
  await migrate(db);
  const origin = "https://example.org";
  const env = {
    origin,
    identity: async () => ({ role: "admin", email: "admin@example.org" }),
    VT_API_KEY: "mock",
    GEMINI_API_KEY: "mock",
    GEMINI_MODEL: "gemini-test",
  };
  const call = (p, data) =>
    api(
      new Request(origin + "/api/" + p, {
        method: data ? "POST" : "GET",
        headers: {
          origin,
          "X-CyberNexus": "1",
          "Content-Type": "application/json",
        },
        body: JSON.stringify(data),
      }),
      db,
      env,
    );
  const old = global.fetch;
  try {
    global.fetch = async (url, options) => {
      if (url.includes("virustotal.com"))
        return Response.json({
          data: {
            attributes: {
              last_analysis_stats: {
                malicious: 1,
                suspicious: 2,
                undetected: 3,
              },
            },
          },
        });
      assert.ok(!options.body.includes("omit_me"));
      return Response.json({
        candidates: [{ content: { parts: [{ text: "review" }] } }],
      });
    };
    assert.equal(
      (await (await call("hash/" + "f".repeat(64))).json()).malicious,
      1,
    );
    assert.equal(
      (
        await (
          await call("assist", {
            question: "Review",
            context: {
              type: "log",
              score: 40,
              signals: ["one"],
              target: "omit_me",
            },
          })
        ).json()
      ).answer,
      "review",
    );
  } finally {
    global.fetch = old;
  }
});
