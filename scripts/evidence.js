// Reads files supplied by the asset owner. Makes no network requests.
import fs from "node:fs";
import { X509Certificate } from "node:crypto";
const [hostname, rdap, certificate] = process.argv.slice(2);
if (!hostname || !rdap || !certificate)
  throw Error(
    "Usage: node scripts/evidence.js host registration.json certificate.pem",
  );
const obj = JSON.parse(fs.readFileSync(rdap, "utf8"));
const name = obj.ldhName.toLowerCase().replace(/\.$/, "");
if (!(hostname === name || hostname.endsWith("." + name)))
  throw Error("Registration and host do not match");
const created = obj.events.find(
  (e) => e.eventAction === "registration",
)?.eventDate;
if (!created) throw Error("No registration event");
const cert = new X509Certificate(fs.readFileSync(certificate));
console.log(
  JSON.stringify({
    host: hostname,
    registered: new Date(created).toISOString(),
    validFrom: new Date(cert.validFrom).toISOString(),
    expires: new Date(cert.validTo).toISOString(),
    matches: !!cert.checkHost(hostname),
  }),
);
