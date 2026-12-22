// Encryption at rest (AES-256-GCM), secret masking, IP hashing & SSRF guards
import {
  createCipheriv,
  createDecipheriv,
  createHash,
  randomBytes,
} from "node:crypto";

function deriveKey(raw) {
  if (!raw) return null;
  return createHash("sha256").update(String(raw)).digest();
}

export function encryptField(plaintext) {
  if (!plaintext) return plaintext;
  const key = deriveKey(process.env.ENCRYPTION_KEY);
  if (!key) return "plain:" + plaintext;
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const enc = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `enc:${iv.toString("base64")}:${tag.toString("base64")}:${enc.toString("base64")}`;
}

export function decryptField(stored) {
  if (!stored) return stored;
  if (stored.startsWith("plain:")) return stored.slice(6);
  if (!stored.startsWith("enc:")) return stored;
  const key = deriveKey(process.env.ENCRYPTION_KEY);
  if (!key) throw new Error("ENCRYPTION_KEY required to decrypt protected field");
  const [, ivB64, tagB64, dataB64] = stored.split(":");
  const decipher = createDecipheriv(
    "aes-256-gcm",
    key,
    Buffer.from(ivB64, "base64"),
  );
  decipher.setAuthTag(Buffer.from(tagB64, "base64"));
  return Buffer.concat([
    decipher.update(Buffer.from(dataB64, "base64")),
    decipher.final(),
  ]).toString("utf8");
}

export function maskSecret(value) {
  if (!value) return "";
  const s = String(value);
  if (s.length <= 6) return "••••••";
  return s.slice(0, 3) + "••••••" + s.slice(-3);
}

export function hashIp(ip) {
  if (!ip) return "";
  const salt = process.env.SESSION_SECRET || "cybernexus-ip-salt";
  return createHash("sha256").update(salt + ":" + ip).digest("hex").slice(0, 16);
}

export function isPrivateOrReservedIp(ip) {
  if (!ip || typeof ip !== "string") return true;
  const s = ip.trim().toLowerCase();
  if (s === "localhost" || s === "::1" || s.startsWith("fe80:") || s.startsWith("fc") || s.startsWith("fd")) {
    return true;
  }
  const m = s.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return true;
  const [a, b] = [Number(m[1]), Number(m[2])];
  if (a === 10 || a === 127 || a === 0 || a >= 224) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 192 && b === 0) return true;
  if (a === 198 && (b === 18 || b === 19 || b === 51)) return true;
  if (a === 203 && b === 0) return true;
  return false;
}

export function parseDeviceLabel(ua) {
  if (!ua) return "Unknown device";
  const browser = /edg/i.test(ua)
    ? "Edge"
    : /chrome|crios/i.test(ua)
      ? "Chrome"
      : /firefox|fxios/i.test(ua)
        ? "Firefox"
        : /safari/i.test(ua)
          ? "Safari"
          : "Browser";
  const os = /windows/i.test(ua)
    ? "Windows"
    : /mac os|macintosh/i.test(ua)
      ? "macOS"
      : /android/i.test(ua)
        ? "Android"
        : /iphone|ipad|ios/i.test(ua)
          ? "iOS"
          : /linux/i.test(ua)
            ? "Linux"
            : "OS";
  return `${browser} on ${os}`;
}

export function redactSensitiveText(text) {
  if (!text) return "";
  return String(text)
    .replace(/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, "[REDACTED_AWS_KEY]")
    .replace(/\bAIza[0-9A-Za-z\-_]{35}\b/g, "[REDACTED_GOOGLE_KEY]")
    .replace(/\bgh[pousr]_[A-Za-z0-9]{36,}\b/g, "[REDACTED_GITHUB_TOKEN]")
    .replace(/\bsk-[A-Za-z0-9\-_]{20,}\b/g, "[REDACTED_API_KEY]")
    .replace(/Bearer\s+[A-Za-z0-9\-_.~+/=]{20,}/gi, "Bearer [REDACTED_TOKEN]")
    .replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z]{2,}\b/gi, "[REDACTED_EMAIL]")
    .replace(/\b(?:\d[ -]*?){13,19}\b/g, "[REDACTED_CARD]");
}
