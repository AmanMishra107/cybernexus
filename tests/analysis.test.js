import test from "node:test";
import assert from "node:assert/strict";
import { zipSync, strToU8 } from "fflate";
import { PDFDocument } from "pdf-lib";
import { analyze, sample, severity, inspectURL } from "../src/analyze.js";
import { catalog, group, stats, demo, hours } from "../src/data.js";
import { answer } from "../src/assistant.js";
import { report } from "../src/report.js";
test("threshold edges", () =>
  assert.deepEqual([0, 34, 35, 69, 70, 100].map(severity), [
    "Low",
    "Low",
    "Medium",
    "Medium",
    "High",
    "High",
  ]));
test("domain normalization and low-risk URL", () =>
  assert.equal(inspectURL("Example.org").score, 0));
test("no query secrets or user info in stored results", () => {
  let r = inspectURL("https://alice:secret@a.test/path?token=private");
  assert.equal(r.target, "a.test");
  assert.doesNotMatch(JSON.stringify(r), /secret|private|alice/);
});
test("suspicious example includes lexical finding", () => {
  const r = inspectURL(sample.url);
  assert.ok(r.score >= 35);
  assert.equal(r.facts["Local ML pattern"], "Suspicious");
});
test("reject malformed and non-web input", () => {
  for (let s of [
    "",
    "hello world",
    "ftp://example.org",
    "javascript:alert(1)",
    "https://",
  ])
    assert.throws(() => inspectURL(s));
});
test("email parses sender, reply mismatch and authentication headers", async () => {
  const r = await analyze("email", sample.email);
  assert.equal(r.score, 100);
  assert.equal(r.facts["DMARC (reported)"], "fail");
  assert.ok(r.findings.some((f) => f.title === "Different reply domain"));
  assert.doesNotMatch(JSON.stringify(r), /Your account will be suspended/);
});
test("ignores unreported email auth", async () => {
  const r = await analyze(
    "email",
    "From: alice@example.org\nSubject: Notes\n\nHi.",
  );
  assert.equal(r.score, 0);
  assert.equal(r.facts["SPF (reported)"], "Unavailable");
});
test("file digest and header match", async () => {
  const r = await analyze("file", "", new File(["abc"], "example.txt"));
  assert.equal(
    r.facts["SHA-256"],
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
  );
  assert.equal(r.score, 0);
});
test("flags wrong suffix for MZ", async () =>
  assert.equal(
    (await analyze("file", "", new File([sample.file], "report.pdf"))).score,
    75,
  ));
test("correlates earlier failures only", async () => {
  const r = await analyze("log", sample.log);
  assert.equal(r.score, 90);
  assert.equal(
    (await analyze("log", sample.log.split("\n").reverse().join("\n"))).score,
    50,
  );
});
test("manifest ZIP matches plain JSON and ignores other files", async () => {
  const z = zipSync({
    "manifest.json": strToU8(sample.extension),
    "ignored.txt": strToU8("other"),
  });
  const r = await analyze("extension", "", new File([z], "example.zip"));
  assert.equal(r.score, 85);
  assert.equal(r.score, (await analyze("extension", sample.extension)).score);
});
test("rejects invalid inputs", async () => {
  await assert.rejects(analyze("extension", "{}"));
  await assert.rejects(analyze("extension", "", new File(["bad"], "bad.zip")));
  await assert.rejects(analyze("email", "not an email"));
  await assert.rejects(analyze("file", "", new File([], "empty.txt")));
  await assert.rejects(analyze("log", "a".repeat(16385)));
});
test("catalog rejects bad records, sorts newest first", () => {
  assert.throws(() => catalog({}));
  const rows = catalog({
    vulnerabilities: [
      { cveID: "CVE-2020-1234", dateAdded: "2020-05-03" },
      { cveID: "bad", dateAdded: "1" },
      { cveID: "CVE-2022-7890", dateAdded: "2022-05-03" },
    ],
  });
  assert.equal(rows.length, 2);
  assert.equal(rows[0].id, "CVE-2022-7890");
});
test("chart bins sum to selected totals for all periods", () => {
  const now = Date.now(),
    rows = demo(now);
  for (let h of [24, 168, 720]) {
    const counts = stats(rows.filter((r) => r.time > now - h * hours));
    assert.equal(counts[1] + counts[3], counts[0]);
    assert.deepEqual(
      group(rows, h, now).reduce(
        (a, b) => a.map((v, i) => v + b.y[i]),
        [0, 0, 0, 0],
      ),
      counts,
    );
  }
});
test("local assistant explains findings and gracefully handles missing history", () => {
  assert.match(answer("explain my latest scan", []), /Run a scan/);
  assert.match(
    answer("explain latest", [inspectURL(sample.url)]),
    /Nested destination/,
  );
  assert.match(answer("what is dmarc", []), /DMARC/);
});
test("individual and multipage PDFs can be parsed", async () => {
  let rows = demo(Date.now()).slice(0, 70);
  assert.equal(
    (await PDFDocument.load(await report([rows[0]]))).getPageCount(),
    1,
  );
  assert.equal((await PDFDocument.load(await report(rows))).getPageCount(), 3);
});
import { enrich } from "../src/evidence.js";
test("optional evidence is bound to the scanned host", async () => {
  const row = inspectURL("https://example.org");
  const data = {
    host: "example.org",
    registered: "2022-01-01",
    validFrom: "2023-01-01",
    expires: "2024-01-01",
    matches: false,
  };
  await enrich(row, new Blob([JSON.stringify(data)]));
  assert.equal(row.score, 65);
  await assert.rejects(
    enrich(inspectURL("different.org"), new Blob([JSON.stringify(data)])),
  );
});
