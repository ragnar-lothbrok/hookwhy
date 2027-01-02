import type { Scheme } from "./schemes.js";
import { go } from "./snippets-go.js";
import { php } from "./snippets-php.js";
import { ruby } from "./snippets-ruby.js";

export const FRAMEWORKS = {
  express: "Express",
  fastify: "Fastify",
  next: "Next.js route handler",
  lambda: "AWS Lambda (Node)",
  hono: "Hono",
  flask: "Flask",
  django: "Django",
  fastapi: "FastAPI",
  ruby: "Ruby on Rails or Rack",
  php: "PHP",
  go: "Go (net/http)",
} as const;

export type Framework = keyof typeof FRAMEWORKS;

export const ENV: Record<string, string> = {
  stripe: "STRIPE_WEBHOOK_SECRET",
  github: "GITHUB_WEBHOOK_SECRET",
  shopify: "SHOPIFY_CLIENT_SECRET",
  razorpay: "RAZORPAY_WEBHOOK_SECRET",
  slack: "SLACK_SIGNING_SECRET",
  standardwebhooks: "STANDARD_WEBHOOKS_SECRET",
  svix: "SVIX_WEBHOOK_SECRET",
  paddle: "PADDLE_WEBHOOK_SECRET",
  twilio: "TWILIO_AUTH_TOKEN",
  square: "SQUARE_SIGNATURE_KEY",
  hubspot: "HUBSPOT_CLIENT_SECRET",
  zoom: "ZOOM_WEBHOOK_SECRET_TOKEN",
  line: "LINE_CHANNEL_SECRET",
  bitbucket: "BITBUCKET_WEBHOOK_SECRET",
  linear: "LINEAR_WEBHOOK_SECRET",
  notion: "NOTION_VERIFICATION_TOKEN",
  dropbox: "DROPBOX_APP_SECRET",
  meta: "META_APP_SECRET",
  discord: "DISCORD_PUBLIC_KEY",
  sendgrid: "SENDGRID_VERIFICATION_KEY",
  standardwebhookskey: "STANDARD_WEBHOOKS_PUBLIC_KEY",
  paypal: "PAYPAL_CERTIFICATE",
  generic: "WEBHOOK_SECRET",
};

/** The id that the sender signs but does not send. */
export const ENDPOINT_ENV: Record<string, string> = { standardwebhookskey: "STANDARD_WEBHOOKS_ENDPOINT_ID", paypal: "PAYPAL_WEBHOOK_ID" };

export function snippet(scheme: Scheme, framework: Framework): { language: "js" | "python" | "ruby" | "php" | "go"; code: string } {
  if (framework === "ruby") return { language: "ruby", code: ruby(scheme) };
  if (framework === "php") return { language: "php", code: php(scheme) };
  if (framework === "go") return { language: "go", code: go(scheme) };
  const python = framework === "flask" || framework === "django" || framework === "fastapi";
  return python
    ? { language: "python", code: `${scheme.publicKey ? pythonVerifyKey(scheme) : pythonVerify(scheme)}\n\n${PYTHON[framework as "flask"](scheme)}` }
    : { language: "js", code: `${scheme.publicKey ? nodeVerifyKey(scheme) : nodeVerify(scheme)}\n\n${NODE[framework as "express"](scheme)}` };
}

const timed = (s: Scheme) => s.template.includes("{timestamp}");
const usesTimestampHeader = (s: Scheme) => timed(s) && s.layout?.kind !== "pairs";
const timestampHeader = (s: Scheme) => s.timestampHeader ?? "x-timestamp";
const usesId = (s: Scheme) => s.template.includes("{id}");
const idHeader = (s: Scheme) => s.idHeader ?? "x-id";
const usesUrl = (s: Scheme) => s.template.includes("{url}");
const usesFields = (s: Scheme) => s.template.includes("{params}");
/** The extra arguments after the signature header, in the order the functions take them. */
const extras = (s: Scheme, timestamp: string, id: string, url: string) => [...(usesTimestampHeader(s) ? [timestamp] : []), ...(usesId(s) ? [id] : []), ...(usesUrl(s) ? [url] : [])].map((a) => `, ${a}`).join("");
const q = (text: string) => JSON.stringify(text);

/** Splits the template into the text before and after the body, as code expressions. */
function around(scheme: Scheme, expression: (literal: string) => string): [string | undefined, string | undefined] {
  const [before = "", after = ""] = scheme.template.split(/\{body\}|\{params\}/);
  return [before ? expression(before) : undefined, after ? expression(after) : undefined];
}

function nodeVerify(s: Scheme): string {
  const [before, after] = around(s, (t) => t === "{url}" ? "url" : "`" + t.replace(/[`\\$]/g, "\\$&").replaceAll("{timestamp}", "${timestamp}").replaceAll("{id}", "${id}").replaceAll("{url}", "${url}") + "`");
  const layout = s.layout;
  const lines = [
    `import { ${usesFields(s) ? "createHash, " : ""}createHmac, timingSafeEqual } from "node:crypto";`,
    ``,
    `const secret = process.env.${ENV[s.id]};`,
    `if (!secret) throw new Error("${ENV[s.id]} is not set");`,
    ...(usesUrl(s)
      ? [
          `// The public start of your address as set at the sender, such as https://example.com`,
          `const origin = process.env.PUBLIC_ORIGIN;`,
          `if (!origin) throw new Error("PUBLIC_ORIGIN is not set");`,
        ]
      : []),
    ``,
    `function same(a, b) {`,
    `  const x = Buffer.from(a);`,
    `  const y = Buffer.from(b);`,
    `  return x.length === y.length && timingSafeEqual(x, y);`,
    `}`,
    ``,
    `// rawBody must be the bytes that arrived, as a Buffer.`,
    `function isValid(rawBody, header${extras(s, "timestamp", "id", "url")}) {`,
  ];
  if (s.secretKey === "base64")
    lines.splice(4, 0, `// The key is the bytes behind the secret, not its text.`, `const key = Buffer.from(secret.trim().replace(/^whsec_/, ""), "base64");`);
  if (layout?.kind === "pairs") {
    lines.push(
      `  const parts = String(header ?? "").split(${q(layout.separator)}).map((p) => p.trim().split("="));`,
      `  const timestamp = parts.find(([k]) => k === ${q(layout.timestamp)})?.[1];`,
      `  const signatures = parts.filter(([k, v]) => k === ${q(layout.signature)} && v).map(([, v]) => v);`,
    );
  } else if (layout) {
    lines.push(
      `  if (!header${usesId(s) ? " || !id" : ""}) return false;`,
      `  const signatures = String(header).split(" ").filter((v) => v.startsWith(${q(`${layout.version},`)})).map((v) => v.slice(${layout.version.length + 1}));`,
    );
  } else {
    lines.push(`  if (!header${usesId(s) ? " || !id" : ""}) return false;`);
  }
  if (timed(s) && s.toleranceSeconds)
    lines.push(`  if (!(Math.abs(Date.now() / 1000 - Number(timestamp)${s.milliseconds ? " / 1000" : ""}) <= ${s.toleranceSeconds})) return false;`);
  if (usesFields(s))
    lines.push(
      `  let signed = "";`,
      `  const bodyHash = new URL(url).searchParams.get("bodySHA256");`,
      `  if (bodyHash !== null) {`,
      `    // A JSON body is covered by the hash in the address.`,
      `    if (!same(bodyHash.toLowerCase(), createHash("sha256").update(rawBody).digest("hex"))) return false;`,
      `  } else {`,
      `    // Form fields: sorted by name, each name followed by its value, repeats once.`,
      `    const fields = new URLSearchParams(rawBody.toString("utf8"));`,
      `    for (const name of [...new Set(fields.keys())].sort())`,
      `      for (const value of [...new Set(fields.getAll(name))].sort()) signed += name + value;`,
      `  }`,
    );
  lines.push(`  const digest = createHmac("${s.algorithm}", ${s.secretKey === "base64" ? "key" : "secret"})`);
  if (before) lines.push(`    .update(${before})`);
  lines.push(`    .update(${usesFields(s) ? "signed" : "rawBody"})`);
  if (after) lines.push(`    .update(${after})`);
  lines.push(`    .digest("${s.encoding}");`);
  lines.push(layout ? `  return signatures.some((v) => same(v, digest));` : `  return same(header, ${s.prefix ? `${q(s.prefix)} + digest` : "digest"});`, `}`);
  return lines.join("\n");
}

/** The same check for senders that sign with a private key. */
function nodeVerifyKey(s: Scheme): string {
  const name = ENV[s.id]!;
  const endpoint = ENDPOINT_ENV[s.id];
  const crc = s.template.includes("{crc32}");
  const list = s.layout?.kind === "list" ? s.layout.version : undefined;
  const text = s.template.replace("{body}", "").replaceAll("{timestamp}", "${timestamp}").replaceAll("{id}", "${id}").replaceAll("{endpoint}", "${endpointId}").replace("{crc32}", "${crc32(rawBody)}");
  const key =
    s.publicKey === "ed25519"
      ? [
          `// The same few bytes come in front of every Ed25519 key.`,
          `const start = Buffer.from("302a300506032b6570032100", "hex");`,
          `const keyBytes = Buffer.from(${list ? `publicKey.replace(/^whpk_/, ""), "base64"` : `publicKey, "hex"`});`,
          `const key = createPublicKey({ key: Buffer.concat([start, keyBytes]), format: "der", type: "spki" });`,
        ]
      : s.publicKey === "p256"
        ? [`const key = createPublicKey({ key: Buffer.from(publicKey, "base64"), format: "der", type: "spki" });`]
        : [
            `// The certificate from the address in the paypal-cert-url header, as PEM text.`,
            `// If your code downloads it, accept only https addresses on paypal.com.`,
            `const key = createPublicKey(publicKey.replace(/\\\\n/g, "\\n"));`,
          ];
  const how = s.publicKey === "ed25519" ? "null" : `"sha256"`;
  const check = (value: string) => `verify(${how}, message, key, Buffer.from(${value}, "${s.encoding}"))`;
  return [
    `import { ${s.hashFirst ? "createHash, " : ""}createPublicKey, verify } from "node:crypto";`,
    ...(crc ? [`import { crc32 } from "node:zlib";`] : []),
    ``,
    `const publicKey = process.env.${name};`,
    `if (!publicKey) throw new Error("${name} is not set");`,
    ...(endpoint ? [`// From the webhook's settings. It is signed, but it is not in the request.`, `const endpointId = process.env.${endpoint};`, `if (!endpointId) throw new Error("${endpoint} is not set");`] : []),
    ...key,
    ``,
    `// rawBody must be the bytes that arrived, as a Buffer.`,
    `function isValid(rawBody, header${extras(s, "timestamp", "id", "url")}) {`,
    `  if (!header || !timestamp${usesId(s) ? " || !id" : ""}) return false;`,
    ...(s.toleranceSeconds ? [`  if (!(Math.abs(Date.now() / 1000 - Number(timestamp)) <= ${s.toleranceSeconds})) return false;`] : []),
    ...(crc
      ? [`  const message = Buffer.from(\`${text}\`);`]
      : s.hashFirst
        ? [`  // The sender signs the SHA-256 hash of the message.`, `  const message = createHash("sha256").update(\`${text}\`).update(rawBody).digest();`]
        : [`  const message = Buffer.concat([Buffer.from(\`${text}\`), rawBody]);`]),
    ...(list
      ? [
          `  const signatures = String(header).split(" ").filter((v) => v.startsWith("${list},")).map((v) => v.slice(${list.length + 1}));`,
          `  return signatures.some((v) => ${check("v")});`,
        ]
      : [`  return ${check("String(header)")};`]),
    `}`,
  ].join("\n");
}

const nodeArgs = (s: Scheme, get: (name: string) => string, url: string) => get(s.signatureHeader) + extras(s, get(timestampHeader(s)), get(idHeader(s)), url);

const NODE: Record<"express" | "fastify" | "next" | "lambda" | "hono", (s: Scheme) => string> = {
  express: (s) => `import express from "express";

const app = express();

// Put this route before app.use(express.json()).
app.post("/webhook", express.raw({ type: "*/*" }), (req, res) => {
  // req.body is a Buffer here. An empty request leaves it undefined.
  const rawBody = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
  if (!isValid(rawBody, ${nodeArgs(s, (h) => `req.get(${q(h)})`, "origin + req.originalUrl")})) {
    return res.status(401).send("bad signature");
  }
  // Parse rawBody here, after the check.
  res.sendStatus(200);
});

app.use(express.json());`,
  fastify: (s) => `import Fastify from "fastify";

const app = Fastify();

// Keep bodies as bytes for the routes in this plugin only.
app.register(async (hooks) => {
  hooks.removeAllContentTypeParsers();
  hooks.addContentTypeParser("*", { parseAs: "buffer" }, (req, body, done) => done(null, body));
  hooks.post("/webhook", async (request, reply) => {
    const rawBody = request.body ?? Buffer.alloc(0);
    if (!isValid(rawBody, ${nodeArgs(s, (h) => `request.headers[${q(h)}]`, "origin + request.url")})) {
      return reply.code(401).send("bad signature");
    }
    // Parse rawBody here, after the check.
    return reply.code(200).send();
  });
});`,
  next: (s) => `// app/webhook/route.js
export async function POST(request) {${usesUrl(s) ? "\n  const { pathname, search } = new URL(request.url);" : ""}
  // Do not call request.json() first. The body can be read only once.
  const rawBody = Buffer.from(await request.arrayBuffer());
  if (!isValid(rawBody, ${nodeArgs(s, (h) => `request.headers.get(${q(h)})`, "origin + pathname + search")})) {
    return new Response("bad signature", { status: 401 });
  }
  // Parse rawBody here, after the check.
  return new Response(null, { status: 200 });
}`,
  lambda: (s) => `export async function handler(event) {
  // API Gateway may hand over the body as base64.
  const rawBody = Buffer.from(event.body ?? "", event.isBase64Encoded ? "base64" : "utf8");
  const headers = Object.fromEntries(
    Object.entries(event.headers ?? {}).map(([name, value]) => [name.toLowerCase(), value]),
  );
${usesUrl(s) ? `  // rawPath and rawQueryString are in HTTP API events and function URLs (payload format 2.0).
  const path = event.rawPath + (event.rawQueryString ? \`?\${event.rawQueryString}\` : "");
` : ""}  if (!isValid(rawBody, ${nodeArgs(s, (h) => `headers[${q(h)}]`, "origin + path")})) {
    return { statusCode: 401, body: "bad signature" };
  }
  // Parse rawBody here, after the check.
  return { statusCode: 200, body: "" };
}`,
  hono: (s) => `import { Hono } from "hono";

const app = new Hono();

app.post("/webhook", async (c) => {${usesUrl(s) ? "\n  const { pathname, search } = new URL(c.req.url);" : ""}
  // Take the bytes before anything calls c.req.json().
  const rawBody = Buffer.from(await c.req.arrayBuffer());
  if (!isValid(rawBody, ${nodeArgs(s, (h) => `c.req.header(${q(h)})`, "origin + pathname + search")})) {
    return c.text("bad signature", 401);
  }
  // Parse rawBody here, after the check.
  return c.body(null, 200);
});

export default app;`,
};

/** What the other languages need to know about a scheme. */
export const facts = (s: Scheme) => ({ timed: timed(s), timestampHeader: usesTimestampHeader(s) ? timestampHeader(s) : undefined, idHeader: usesId(s) ? idHeader(s) : undefined, url: usesUrl(s), fields: usesFields(s) });

/** Cuts a template at its placeholders: plain text as it is, and the name for each placeholder. */
export const pieces = (template: string): { text?: string; name?: string }[] =>
  template.split(/(\{(?:body|params|timestamp|id|url|endpoint|crc32)\})/).filter(Boolean).map((t) => (/^\{(?:body|params|timestamp|id|url|endpoint|crc32)\}$/.test(t) ? { name: t.slice(1, -1) } : { text: t }));

function pythonVerify(s: Scheme): string {
  const [before, after] = around(s, (t) => {
    if (t === "{url}") return "url.encode()";
    const literal = q(t).replace(/\\u007f/g, "\\x7f");
    return `${literal}${t.includes("{id}") ? `.replace("{id}", message_id)` : ""}${t.includes("{timestamp}") ? `.replace("{timestamp}", timestamp)` : ""}${t.includes("{url}") ? `.replace("{url}", url)` : ""}.encode()`;
  });
  const layout = s.layout;
  const based = s.secretKey === "base64";
  const message = [before, usesFields(s) ? "signed.encode()" : "raw_body", after].filter(Boolean).join(" + ");
  const lines = [
    ...(s.encoding === "base64" || based ? ["import base64"] : []),
    `import hashlib`,
    `import hmac`,
    `import os`,
    ...(timed(s) && s.toleranceSeconds ? ["import time"] : []),
    ...(usesFields(s) ? ["from urllib.parse import parse_qs, parse_qsl, urlsplit"] : []),
    ``,
    `SECRET = os.environ["${ENV[s.id]}"]`,
    `if not SECRET:`,
    `    raise RuntimeError("${ENV[s.id]} is empty")`,
    ...(based ? [`# The key is the bytes behind the secret, not its text.`, `KEY = base64.b64decode(SECRET.strip().removeprefix("whsec_"))`] : []),
    ...(usesUrl(s) ? [`# The public start of your address as set at the sender, such as https://example.com`, `ORIGIN = os.environ["PUBLIC_ORIGIN"]`, `if not ORIGIN:`, `    raise RuntimeError("PUBLIC_ORIGIN is empty")`] : []),
    ``,
    ``,
    `def same(a, b):`,
    `    return hmac.compare_digest(a.encode(), b.encode())`,
    ``,
    ``,
    `# raw_body must be the bytes that arrived.`,
    `def is_valid(raw_body, header${extras(s, "timestamp", "message_id", "url")}):`,
    `    if not header${usesId(s) ? " or not message_id" : ""}:`,
    `        return False`,
  ];
  if (layout?.kind === "pairs") {
    lines.push(
      `    parts = [p.strip().split("=", 1) for p in header.split(${q(layout.separator)}) if "=" in p]`,
      `    timestamp = next((v for k, v in parts if k == ${q(layout.timestamp)}), "")`,
      `    signatures = [v for k, v in parts if k == ${q(layout.signature)}]`,
    );
  } else if (layout) {
    lines.push(`    signatures = [v[${layout.version.length + 1}:] for v in header.split(" ") if v.startswith(${q(`${layout.version},`)})]`);
  }
  if (timed(s)) {
    lines.push(`    if not (timestamp and timestamp.isascii() and timestamp.isdigit()):`, `        return False`);
    if (s.toleranceSeconds) lines.push(`    if abs(time.time() - int(timestamp)${s.milliseconds ? " / 1000" : ""}) > ${s.toleranceSeconds}:`, `        return False`);
  }
  if (usesFields(s))
    lines.push(
      `    body_hash = parse_qs(urlsplit(url).query).get("bodySHA256")`,
      `    if body_hash:`,
      `        # A JSON body is covered by the hash in the address.`,
      `        if not same(body_hash[0].lower(), hashlib.sha256(raw_body).hexdigest()):`,
      `            return False`,
      `        signed = ""`,
      `    else:`,
      `        # Form fields: sorted by name, each name followed by its value, repeats once.`,
      `        fields = parse_qsl(raw_body.decode("utf-8", "replace"), keep_blank_values=True)`,
      `        signed = "".join(name + value for name, value in sorted(set(fields)))`,
    );
  lines.push(`    mac = hmac.new(${based ? "KEY" : "SECRET.encode()"}, ${message}, hashlib.${s.algorithm})`);
  lines.push(s.encoding === "hex" ? `    digest = mac.hexdigest()` : `    digest = base64.b64encode(mac.digest()).decode()`);
  lines.push(layout ? `    return any(same(v, digest) for v in signatures)` : `    return same(header, ${s.prefix ? `${q(s.prefix)} + digest` : "digest"})`);
  return lines.join("\n");
}

function pythonVerifyKey(s: Scheme): string {
  const name = ENV[s.id]!;
  const endpoint = ENDPOINT_ENV[s.id];
  const crc = s.template.includes("{crc32}");
  const list = s.layout?.kind === "list" ? s.layout.version : undefined;
  const text = s.template.replace("{body}", "").replace("{id}", "{message_id}").replace("{endpoint}", "{ENDPOINT_ID}").replace("{crc32}", "{zlib.crc32(raw_body)}");
  const verify = { ed25519: "KEY.verify(signature, message)", p256: "KEY.verify(signature, message, ec.ECDSA(hashes.SHA256()))", rsa: "KEY.verify(signature, message, padding.PKCS1v15(), hashes.SHA256())" }[s.publicKey!];
  return [
    `# Needs: pip install cryptography`,
    ...(s.encoding === "base64" ? ["import base64"] : []),
    ...(s.hashFirst ? ["import hashlib"] : []),
    `import os`,
    ...(s.toleranceSeconds ? ["import time"] : []),
    ...(crc ? ["import zlib"] : []),
    ``,
    ...(s.publicKey === "rsa" ? ["from cryptography import x509"] : []),
    `from cryptography.exceptions import InvalidSignature`,
    ...(s.publicKey === "ed25519"
      ? ["from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey"]
      : s.publicKey === "p256"
        ? ["from cryptography.hazmat.primitives import hashes", "from cryptography.hazmat.primitives.asymmetric import ec", "from cryptography.hazmat.primitives.serialization import load_der_public_key"]
        : ["from cryptography.hazmat.primitives import hashes", "from cryptography.hazmat.primitives.asymmetric import padding"]),
    ``,
    `PUBLIC_KEY = os.environ["${name}"]`,
    ...(endpoint ? [`# From the webhook's settings. It is signed, but it is not in the request.`, `ENDPOINT_ID = os.environ["${endpoint}"]`, `if not ENDPOINT_ID:`, `    raise RuntimeError("${endpoint} is empty")`] : []),
    ...(s.publicKey === "ed25519"
      ? [`KEY = Ed25519PublicKey.from_public_bytes(${list ? `base64.b64decode(PUBLIC_KEY.removeprefix("whpk_"))` : "bytes.fromhex(PUBLIC_KEY)"})`]
      : s.publicKey === "p256"
        ? [`KEY = load_der_public_key(base64.b64decode(PUBLIC_KEY))`]
        : [
            `# The certificate from the address in the paypal-cert-url header, as PEM text.`,
            `# If your code downloads it, accept only https addresses on paypal.com.`,
            `KEY = x509.load_pem_x509_certificate(PUBLIC_KEY.replace("\\\\n", "\\n").encode()).public_key()`,
          ]),
    ``,
    ``,
    `# raw_body must be the bytes that arrived.`,
    `def is_valid(raw_body, header${extras(s, "timestamp", "message_id", "url")}):`,
    `    if not header or not timestamp${usesId(s) ? " or not message_id" : ""}:`,
    `        return False`,
    ...(s.toleranceSeconds
      ? [`    if not (timestamp.isascii() and timestamp.isdigit()):`, `        return False`, `    if abs(time.time() - int(timestamp)) > ${s.toleranceSeconds}:`, `        return False`]
      : []),
    `    message = f"${text}".encode()${crc ? "" : " + raw_body"}`,
    ...(s.hashFirst ? [`    # The sender signs the SHA-256 hash of the message.`, `    message = hashlib.sha256(message).digest()`] : []),
    `    for text in ${list ? `[v[${list.length + 1}:] for v in header.split(" ") if v.startswith("${list},")]` : "[header]"}:`,
    `        try:`,
    `            signature = ${s.encoding === "hex" ? "bytes.fromhex(text)" : "base64.b64decode(text)"}`,
    `            ${verify}`,
    `            return True`,
    `        except (InvalidSignature, ValueError):`,
    `            continue`,
    `    return False`,
  ].join("\n");
}

const PYTHON: Record<"flask" | "django" | "fastapi", (s: Scheme) => string> = {
  flask: (s) => `
from flask import Flask, request

app = Flask(__name__)


@app.post("/webhook")
def webhook():
    # Read the bytes before request.json or request.form.
    raw_body = request.get_data()
${usesUrl(s) ? `    query = request.query_string.decode()
    path = request.path + (f"?{query}" if query else "")
` : ""}    if not is_valid(raw_body, ${nodeArgs(s, (h) => `request.headers.get(${q(h)})`, "ORIGIN + path")}):
        return "bad signature", 401
    # Parse raw_body here, after the check.
    return "", 200`,
  django: (s) => `
from django.http import HttpResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST


@csrf_exempt
@require_POST
def webhook(request):
    # Read request.body before request.POST.
    raw_body = request.body
    if not is_valid(raw_body, ${nodeArgs(s, (h) => `request.headers.get(${q(h)})`, "ORIGIN + request.get_full_path()")}):
        return HttpResponse("bad signature", status=401)
    # Parse raw_body here, after the check.
    return HttpResponse(status=200)`,
  fastapi: (s) => `
from fastapi import FastAPI, Request, Response

app = FastAPI()


@app.post("/webhook")
async def webhook(request: Request):
    # Take the Request itself, not a Pydantic model.
    raw_body = await request.body()
${usesUrl(s) ? `    query = request.url.query
    path = request.url.path + (f"?{query}" if query else "")
` : ""}    if not is_valid(raw_body, ${nodeArgs(s, (h) => `request.headers.get(${q(h)})`, "ORIGIN + path")}):
        return Response("bad signature", status_code=401)
    # Parse raw_body here, after the check.
    return Response(status_code=200)`,
};
