import { createHash, createHmac, generateKeyPairSync, sign } from "node:crypto";
import { execFileSync } from "node:child_process";
import { crc32 } from "node:zlib";

// Signs with node:crypto, separately from the code under test.
export const NOW = 1_700_000_000;
export const SECRETS = {
  stripe: "whsec_example_not_a_real_secret",
  github: "example-github-secret",
  shopify: "example-shopify-secret",
  razorpay: "example-razorpay-secret",
  slack: "example-slack-secret",
  // whsec_ and then base64 of made-up text. The decoded bytes are the key.
  standardwebhooks: `whsec_${Buffer.from("example standard webhooks key").toString("base64")}`,
  svix: `whsec_${Buffer.from("example svix key, not real").toString("base64")}`,
  paddle: "pdl_ntfset_example_not_a_real_secret",
  zoom: "example-zoom-token",
  line: "example-line-channel-secret",
  bitbucket: "example-bitbucket-secret",
  linear: "example-linear-secret",
  notion: "secret_example_not_real",
  dropbox: "example-dropbox-app-secret",
  meta: "example-meta-app-secret",
  generic: "example-generic-secret",
};
export const SCHEMES = Object.keys(SECRETS);
export const TIMED = ["stripe", "slack", "standardwebhooks", "svix", "paddle"];
/** Schemes that sign a message id, and the id used in these tests. */
export const WITH_ID = ["standardwebhooks", "svix"];
export const MESSAGE_ID = "msg_example1";
/** The key a provider makes from the secret. */
export const keyOf = (scheme, secret) => (WITH_ID.includes(scheme) && typeof secret === "string" && /^whsec_[A-Za-z0-9+/]+=*$/.test(secret) ? Buffer.from(secret.slice(6), "base64") : secret);
export const buf = (x) => (typeof x === "string" ? Buffer.from(x, "utf8") : Buffer.from(x));

export function mac({ key, message, algorithm = "sha256", encoding = "hex" }) {
  return createHmac(algorithm, key).update(message).digest(encoding);
}

export function message(scheme, body, t = NOW) {
  if (scheme === "stripe") return Buffer.concat([buf(`${t}.`), buf(body)]);
  if (scheme === "slack" || scheme === "zoom") return Buffer.concat([buf(`v0:${t}:`), buf(body)]);
  if (scheme === "paddle") return Buffer.concat([buf(`${t}:`), buf(body)]);
  if (WITH_ID.includes(scheme)) return Buffer.concat([buf(`${MESSAGE_ID}.${t}.`), buf(body)]);
  return buf(body);
}

const PREFIX = { github: "sha256=", slack: "v0=", zoom: "v0=", bitbucket: "sha256=", notion: "sha256=", meta: "sha256=" };
export const wrap = (scheme, digest) => (PREFIX[scheme] ?? "") + digest;
/** Schemes whose digest is written in base64. */
export const BASE64 = ["shopify", "line", ...WITH_ID];

/** Square and HubSpot sign the address together with the raw body. */
export const WITH_URL = { square: "example-square-key", hubspot: "example-hubspot-client-secret" };
export function urlHeaders(scheme, url, body, { key = WITH_URL[scheme], ms = NOW * 1000 } = {}) {
  const message = scheme === "square" ? [buf(url), buf(body)] : [buf(`POST${url}`), buf(body), buf(String(ms))];
  const digest = mac({ key, message: Buffer.concat(message), encoding: "base64" });
  return scheme === "square" ? { "X-Square-HmacSha256-Signature": digest } : { "X-HubSpot-Signature-v3": digest, "X-HubSpot-Request-Timestamp": String(ms) };
}

/** Twilio signs the address and the form fields, not the body, so it is not in the lists above. */
export const TWILIO = { secret: "example-twilio-token", url: "https://example.com/sms?a=1" };

/** Twilio's signature, worked out with node:crypto. `form` is a form body, or "" when only the address is signed. */
export function twilioSignature(url, form, { key = TWILIO.secret, algorithm = "sha1" } = {}) {
  const pairs = form.split("&").filter(Boolean).map((p) => p.split("=").map((x) => decodeURIComponent(x.replace(/\+/g, " "))));
  const unique = [...new Map(pairs.map((p) => [JSON.stringify(p), p])).values()].sort(([a, x], [b, y]) => (a < b ? -1 : a > b ? 1 : x < y ? -1 : 1));
  return createHmac(algorithm, key).update(url + unique.map(([k, v]) => k + v).join("")).digest("base64");
}

/** Senders that sign with a private key. The keys are made for each run and never leave it. */
export const ENDPOINT_ID = "endpoint-example";
const ed = [generateKeyPairSync("ed25519"), generateKeyPairSync("ed25519")];
const ec = generateKeyPairSync("ec", { namedCurve: "P-256" });
const rsa = execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=example.com", "-keyout", "-", "-out", "-"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
const spki = (pair) => pair.publicKey.export({ format: "der", type: "spki" });
export const KEYED = {
  discord: { public: spki(ed[0]).subarray(-32).toString("hex"), private: ed[0].privateKey },
  sendgrid: { public: spki(ec).toString("base64"), private: ec.privateKey },
  standardwebhookskey: { public: `whpk_${spki(ed[1]).subarray(-32).toString("base64")}`, private: ed[1].privateKey },
  paypal: { public: /-----BEGIN CERT[\s\S]+CERTIFICATE-----/.exec(rsa)[0], private: /-----BEGIN PRIV[\s\S]+PRIVATE KEY-----/.exec(rsa)[0] },
};
/** The signature header comes first, then the time. */
export function keyedHeaders(scheme, body, { t = NOW } = {}) {
  const key = KEYED[scheme].private;
  const time = scheme === "paypal" ? new Date(t * 1000).toISOString() : String(t);
  const plain = Buffer.concat([buf(time), buf(body)]);
  if (scheme === "discord") return { "X-Signature-Ed25519": sign(null, plain, key).toString("hex"), "X-Signature-Timestamp": time };
  if (scheme === "sendgrid") return { "X-Twilio-Email-Event-Webhook-Signature": sign("sha256", plain, key).toString("base64"), "X-Twilio-Email-Event-Webhook-Timestamp": time };
  if (scheme === "paypal")
    return { "Paypal-Transmission-Sig": sign("sha256", buf(`${MESSAGE_ID}|${time}|${ENDPOINT_ID}|${crc32(buf(body))}`), key).toString("base64"), "Paypal-Transmission-Time": time, "Paypal-Transmission-Id": MESSAGE_ID };
  const hash = createHash("sha256").update(`${ENDPOINT_ID}.${MESSAGE_ID}.${time}.`).update(buf(body)).digest();
  return { "Webhook-Signature": `v2a,${sign(null, hash, key).toString("base64")}`, "Webhook-Timestamp": time, "Webhook-Id": MESSAGE_ID };
}

/** The headers a provider would send for this body. */
export function headersFor(scheme, body, { key = SECRETS[scheme], t = NOW } = {}) {
  const digest = mac({ key: keyOf(scheme, key), message: message(scheme, body, t), encoding: BASE64.includes(scheme) ? "base64" : "hex" });
  switch (scheme) {
    case "stripe": return { "Stripe-Signature": `t=${t},v1=${digest}` };
    case "github": return { "X-Hub-Signature-256": `sha256=${digest}` };
    case "shopify": return { "X-Shopify-Hmac-Sha256": digest };
    case "razorpay": return { "X-Razorpay-Signature": digest };
    case "slack": return { "X-Slack-Signature": `v0=${digest}`, "X-Slack-Request-Timestamp": String(t) };
    case "standardwebhooks": return { "Webhook-Signature": `v1,${digest}`, "Webhook-Timestamp": String(t), "Webhook-Id": MESSAGE_ID };
    case "svix": return { "Svix-Signature": `v1,${digest}`, "Svix-Timestamp": String(t), "Svix-Id": MESSAGE_ID };
    case "paddle": return { "Paddle-Signature": `ts=${t};h1=${digest}` };
    case "zoom": return { "X-Zm-Signature": `v0=${digest}`, "X-Zm-Request-Timestamp": String(t) };
    case "line": return { "X-Line-Signature": digest };
    case "bitbucket": return { "X-Hub-Signature": `sha256=${digest}` };
    case "linear": return { "Linear-Signature": digest };
    case "notion": return { "X-Notion-Signature": `sha256=${digest}` };
    case "dropbox": return { "X-Dropbox-Signature": digest };
    case "meta": return { "X-Hub-Signature-256": `sha256=${digest}` };
    default: return { "X-Signature": digest };
  }
}
