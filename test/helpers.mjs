import { createHmac } from "node:crypto";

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
  if (scheme === "slack") return Buffer.concat([buf(`v0:${t}:`), buf(body)]);
  if (scheme === "paddle") return Buffer.concat([buf(`${t}:`), buf(body)]);
  if (WITH_ID.includes(scheme)) return Buffer.concat([buf(`${MESSAGE_ID}.${t}.`), buf(body)]);
  return buf(body);
}

export const wrap = (scheme, digest) => ({ github: "sha256=", slack: "v0=" })[scheme] ? { github: "sha256=", slack: "v0=" }[scheme] + digest : digest;

/** Twilio signs the address and the form fields, not the body, so it is not in the lists above. */
export const TWILIO = { secret: "example-twilio-token", url: "https://example.com/sms?a=1" };

/** Twilio's signature, worked out with node:crypto. `form` is a form body, or "" when only the address is signed. */
export function twilioSignature(url, form, { key = TWILIO.secret, algorithm = "sha1" } = {}) {
  const pairs = form.split("&").filter(Boolean).map((p) => p.split("=").map((x) => decodeURIComponent(x.replace(/\+/g, " "))));
  const unique = [...new Map(pairs.map((p) => [JSON.stringify(p), p])).values()].sort(([a, x], [b, y]) => (a < b ? -1 : a > b ? 1 : x < y ? -1 : 1));
  return createHmac(algorithm, key).update(url + unique.map(([k, v]) => k + v).join("")).digest("base64");
}

/** The headers a provider would send for this body. */
export function headersFor(scheme, body, { key = SECRETS[scheme], t = NOW } = {}) {
  const digest = mac({ key: keyOf(scheme, key), message: message(scheme, body, t), encoding: scheme === "shopify" || WITH_ID.includes(scheme) ? "base64" : "hex" });
  switch (scheme) {
    case "stripe": return { "Stripe-Signature": `t=${t},v1=${digest}` };
    case "github": return { "X-Hub-Signature-256": `sha256=${digest}` };
    case "shopify": return { "X-Shopify-Hmac-Sha256": digest };
    case "razorpay": return { "X-Razorpay-Signature": digest };
    case "slack": return { "X-Slack-Signature": `v0=${digest}`, "X-Slack-Request-Timestamp": String(t) };
    case "standardwebhooks": return { "Webhook-Signature": `v1,${digest}`, "Webhook-Timestamp": String(t), "Webhook-Id": MESSAGE_ID };
    case "svix": return { "Svix-Signature": `v1,${digest}`, "Svix-Timestamp": String(t), "Svix-Id": MESSAGE_ID };
    case "paddle": return { "Paddle-Signature": `ts=${t};h1=${digest}` };
    default: return { "X-Signature": digest };
  }
}
