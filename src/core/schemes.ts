import type { Algorithm } from "./hmac.js";

export type Encoding = "hex" | "base64";
export type SchemeId = "stripe" | "github" | "shopify" | "razorpay" | "slack" | "generic";

export interface Scheme {
  id: SchemeId;
  name: string;
  docs: { label: string; url: string }[];
  signatureHeader: string;
  /** Other headers the same provider sends that people pick up by mistake or by design. */
  otherHeaders: { name: string; algorithm?: Algorithm; mistake: boolean }[];
  timestampHeader?: string;
  algorithm: Algorithm;
  encoding: Encoding;
  /** Text in front of the digest, for example "sha256=". */
  prefix: string;
  /** What is signed. {timestamp} and {body} are filled in with the exact bytes. */
  template: string;
  toleranceSeconds?: number;
  secretName: string;
}

export const SCHEMES: Record<SchemeId, Scheme> = {
  stripe: {
    id: "stripe",
    name: "Stripe",
    docs: [
      { label: "Verify webhook signatures manually", url: "https://docs.stripe.com/webhooks#verify-manually" },
      { label: "Resolve signature verification errors", url: "https://docs.stripe.com/webhooks/signature" },
    ],
    signatureHeader: "stripe-signature",
    otherHeaders: [],
    algorithm: "sha256",
    encoding: "hex",
    prefix: "",
    template: "{timestamp}.{body}",
    toleranceSeconds: 300,
    secretName: "the endpoint signing secret, which starts with whsec_",
  },
  github: {
    id: "github",
    name: "GitHub",
    docs: [
      {
        label: "Validating webhook deliveries",
        url: "https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries",
      },
    ],
    signatureHeader: "x-hub-signature-256",
    otherHeaders: [{ name: "x-hub-signature", algorithm: "sha1", mistake: true }],
    algorithm: "sha256",
    encoding: "hex",
    prefix: "sha256=",
    template: "{body}",
    secretName: "the secret typed into the webhook's settings",
  },
  shopify: {
    id: "shopify",
    name: "Shopify",
    docs: [
      { label: "Verify webhook deliveries", url: "https://shopify.dev/docs/apps/build/webhooks/verify-deliveries" },
      { label: "Verify event deliveries", url: "https://shopify.dev/docs/apps/build/events/verify-deliveries" },
    ],
    signatureHeader: "x-shopify-hmac-sha256",
    otherHeaders: [{ name: "shopify-hmac-sha256", mistake: false }],
    algorithm: "sha256",
    encoding: "base64",
    prefix: "",
    template: "{body}",
    secretName: "the app's client secret",
  },
  razorpay: {
    id: "razorpay",
    name: "Razorpay",
    docs: [{ label: "Validate and test webhooks", url: "https://razorpay.com/docs/webhooks/validate-test/" }],
    signatureHeader: "x-razorpay-signature",
    otherHeaders: [],
    algorithm: "sha256",
    encoding: "hex",
    prefix: "",
    template: "{body}",
    secretName: "the webhook secret set in the dashboard, not the API key secret",
  },
  slack: {
    id: "slack",
    name: "Slack",
    docs: [
      {
        label: "Verifying requests from Slack",
        url: "https://docs.slack.dev/authentication/verifying-requests-from-slack",
      },
    ],
    signatureHeader: "x-slack-signature",
    otherHeaders: [],
    timestampHeader: "x-slack-request-timestamp",
    algorithm: "sha256",
    encoding: "hex",
    prefix: "v0=",
    template: "v0:{timestamp}:{body}",
    toleranceSeconds: 300,
    secretName: "the app's signing secret, not a bot token or client secret",
  },
  generic: {
    id: "generic",
    name: "Generic HMAC",
    docs: [{ label: "RFC 2104: HMAC", url: "https://www.rfc-editor.org/rfc/rfc2104" }],
    signatureHeader: "x-signature",
    otherHeaders: [],
    algorithm: "sha256",
    encoding: "hex",
    prefix: "",
    template: "{body}",
    secretName: "the shared secret",
  },
};

export interface GenericOptions {
  algorithm?: Algorithm;
  encoding?: Encoding;
  prefix?: string;
  template?: string;
  signatureHeader?: string;
  timestampHeader?: string;
  toleranceSeconds?: number;
}

export function resolveScheme(id: SchemeId, generic: GenericOptions = {}): Scheme {
  const base = SCHEMES[id];
  if (!base) throw new Error(`Unknown scheme "${id}". Use one of: ${Object.keys(SCHEMES).join(", ")}.`);
  if (id !== "generic") return base;
  const given = Object.fromEntries(Object.entries(generic).filter(([, v]) => v !== undefined));
  const scheme: Scheme = { ...base, ...given };
  if (scheme.template.split("{body}").length !== 2) throw new Error("The template must contain {body} exactly once.");
  scheme.signatureHeader = scheme.signatureHeader.toLowerCase();
  if (scheme.timestampHeader) scheme.timestampHeader = scheme.timestampHeader.toLowerCase();
  return scheme;
}

/** Picks a scheme from the header names, or undefined when none is recognised. */
export function detectScheme(headers: Record<string, string>): SchemeId | undefined {
  const names = new Set(Object.keys(headers).map((n) => n.toLowerCase()));
  for (const scheme of Object.values(SCHEMES)) {
    if (scheme.id === "generic") continue;
    if ([scheme.signatureHeader, ...scheme.otherHeaders.map((h) => h.name)].some((n) => names.has(n))) return scheme.id;
  }
  return undefined;
}
