import { createHmac } from "node:crypto";

// Signs with node:crypto, separately from the code under test.
export const NOW = 1_700_000_000;
export const SECRETS = {
  stripe: "whsec_example_not_a_real_secret",
  github: "example-github-secret",
  shopify: "example-shopify-secret",
  razorpay: "example-razorpay-secret",
  slack: "example-slack-secret",
  generic: "example-generic-secret",
};
export const SCHEMES = Object.keys(SECRETS);
export const TIMED = ["stripe", "slack"];
export const buf = (x) => (typeof x === "string" ? Buffer.from(x, "utf8") : Buffer.from(x));

export function mac({ key, message, algorithm = "sha256", encoding = "hex" }) {
  return createHmac(algorithm, key).update(message).digest(encoding);
}

export function message(scheme, body, t = NOW) {
  if (scheme === "stripe") return Buffer.concat([buf(`${t}.`), buf(body)]);
  if (scheme === "slack") return Buffer.concat([buf(`v0:${t}:`), buf(body)]);
  return buf(body);
}

export const wrap = (scheme, digest) => ({ github: "sha256=", slack: "v0=" })[scheme] ? { github: "sha256=", slack: "v0=" }[scheme] + digest : digest;

/** The headers a provider would send for this body. */
export function headersFor(scheme, body, { key = SECRETS[scheme], t = NOW } = {}) {
  const digest = mac({ key, message: message(scheme, body, t), encoding: scheme === "shopify" ? "base64" : "hex" });
  switch (scheme) {
    case "stripe": return { "Stripe-Signature": `t=${t},v1=${digest}` };
    case "github": return { "X-Hub-Signature-256": `sha256=${digest}` };
    case "shopify": return { "X-Shopify-Hmac-Sha256": digest };
    case "razorpay": return { "X-Razorpay-Signature": digest };
    case "slack": return { "X-Slack-Signature": `v0=${digest}`, "X-Slack-Request-Timestamp": String(t) };
    default: return { "X-Signature": digest };
  }
}
