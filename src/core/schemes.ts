import type { Algorithm } from "./hmac.js";

export type Encoding = "hex" | "base64";
export type SchemeId = "stripe" | "github" | "shopify" | "razorpay" | "slack" | "standardwebhooks" | "svix" | "paddle" | "twilio" | "generic";

/** How the signature header is laid out when it holds more than one digest. */
export type HeaderLayout =
  /** name=value pairs, as in "t=1700000000,v1=abc". */
  | { kind: "pairs"; separator: string; timestamp: string; signature: string }
  /** Entries separated by spaces, each a version, a comma and the digest, as in "v1,abc". */
  | { kind: "list"; version: string };

export interface Scheme {
  id: SchemeId;
  name: string;
  docs: { label: string; url: string }[];
  signatureHeader: string;
  /** Other headers the same provider sends that people pick up by mistake or by design. */
  otherHeaders: { name: string; algorithm?: Algorithm; mistake: boolean }[];
  timestampHeader?: string;
  /** The header with the message id, for schemes that sign the id as well. */
  idHeader?: string;
  /** Left out when the header value is the digest and nothing else. */
  layout?: HeaderLayout;
  /** "base64": the key is the secret decoded from base64, after whsec_ is removed. Otherwise the text of the secret. */
  secretKey?: "base64";
  algorithm: Algorithm;
  encoding: Encoding;
  /** Text in front of the digest, for example "sha256=". */
  prefix: string;
  /**
   * What is signed. {id}, {timestamp}, {url} and {body} are filled in with the exact bytes.
   * {params} stands for the form fields sorted by name, each name followed by its value.
   */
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
    layout: { kind: "pairs", separator: ",", timestamp: "t", signature: "v1" },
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
  standardwebhooks: {
    id: "standardwebhooks",
    name: "Standard Webhooks",
    docs: [
      { label: "Standard Webhooks specification", url: "https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md" },
      { label: "GitLab: webhook signing token", url: "https://docs.gitlab.com/user/project/integrations/webhooks/" },
    ],
    signatureHeader: "webhook-signature",
    otherHeaders: [],
    timestampHeader: "webhook-timestamp",
    idHeader: "webhook-id",
    layout: { kind: "list", version: "v1" },
    secretKey: "base64",
    algorithm: "sha256",
    encoding: "base64",
    prefix: "",
    template: "{id}.{timestamp}.{body}",
    toleranceSeconds: 300,
    secretName: "the signing secret, which starts with whsec_",
  },
  svix: {
    id: "svix",
    name: "Svix",
    docs: [{ label: "Verifying webhooks manually", url: "https://docs.svix.com/receiving/verifying-payloads/how-manual" }],
    signatureHeader: "svix-signature",
    otherHeaders: [],
    timestampHeader: "svix-timestamp",
    idHeader: "svix-id",
    layout: { kind: "list", version: "v1" },
    secretKey: "base64",
    algorithm: "sha256",
    encoding: "base64",
    prefix: "",
    template: "{id}.{timestamp}.{body}",
    toleranceSeconds: 300,
    secretName: "the endpoint's signing secret, which starts with whsec_",
  },
  paddle: {
    id: "paddle",
    name: "Paddle",
    docs: [{ label: "Verify webhook signatures", url: "https://developer.paddle.com/webhooks/signature-verification" }],
    signatureHeader: "paddle-signature",
    otherHeaders: [],
    layout: { kind: "pairs", separator: ";", timestamp: "ts", signature: "h1" },
    algorithm: "sha256",
    encoding: "hex",
    prefix: "",
    template: "{timestamp}:{body}",
    toleranceSeconds: 5,
    secretName: "the notification destination's secret key, which starts with pdl_ntfset_",
  },
  twilio: {
    id: "twilio",
    name: "Twilio",
    docs: [
      { label: "Secure webhooks", url: "https://www.twilio.com/docs/usage/webhooks/webhooks-security" },
      { label: "Webhook security", url: "https://www.twilio.com/docs/usage/security" },
    ],
    signatureHeader: "x-twilio-signature",
    otherHeaders: [],
    algorithm: "sha1",
    encoding: "base64",
    prefix: "",
    template: "{url}{params}",
    secretName: "the account's Auth Token, or the secret of the shared key when Twilio signs with one",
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
  idHeader?: string;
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
  if (scheme.idHeader) scheme.idHeader = scheme.idHeader.toLowerCase();
  return scheme;
}

const SETTINGS = "x-twilio-webhooks-signature-settings";

/**
 * Twilio names the algorithm in a header when it signs with a shared key. Returns the
 * scheme to use for these headers (names in lower case), and what the header said.
 */
export function schemeFor(scheme: Scheme, headers: Record<string, string>): { scheme: Scheme; settings: boolean; unknown?: string } {
  const text = scheme.id === "twilio" ? headers[SETTINGS] : undefined;
  if (!text) return { scheme, settings: false };
  const named = /(?:^|,)\s*algorithm\s*=\s*([^,\s]+)/.exec(text)?.[1]?.toUpperCase();
  if (named === "HMAC_SHA256") return { scheme: { ...scheme, algorithm: "sha256" }, settings: true };
  return { scheme, settings: true, ...(named && named !== "HMAC_SHA1" ? { unknown: named } : {}) };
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
