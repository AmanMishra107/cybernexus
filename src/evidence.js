export async function enrich(r, attachment) {
  if (!attachment) return;
  if (attachment.size > 4096) throw Error("Choose a small evidence JSON.");
  const d = JSON.parse((await attachment.text()).replace(/^\uFEFF/, ""));
  const age = Math.floor((Date.now() - Date.parse(d.registered)) / 86400000);
  const exp = Date.parse(d.expires),
    start = Date.parse(d.validFrom);
  if (
    d.host !== r.target ||
    !Number.isFinite(age + exp + start) ||
    age < 0 ||
    typeof d.matches !== "boolean"
  )
    throw Error(
      "Evidence must contain matching host and valid registration and certificate metadata.",
    );
  Object.assign(r.facts, {
    "Domain age": age + " days",
    "Certificate expiry": new Date(exp).toISOString(),
    "Host matches": d.matches ? "Yes" : "No",
    Evidence: "User supplied. Certificate chain unverified.",
  });
  function flag(weight, title, detail, action) {
    r.findings.push({ weight, title, detail, action });
    r.score = Math.min(100, r.score + weight);
  }
  if (age < 30)
    flag(
      15,
      "Recent registration",
      "Domain under 30 days old.",
      "Check ownership and sourcing.",
    );
  if (!d.matches)
    flag(
      35,
      "Certificate name mismatch",
      "Supplied certificate does not match host.",
      "Check the approved asset inventory.",
    );
  if (exp < Date.now() || start > Date.now())
    flag(
      30,
      "Certificate outside validity period",
      "Review supplied dates.",
      "Check certificate renewal with the owner.",
    );
}
