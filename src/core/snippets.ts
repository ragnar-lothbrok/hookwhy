import type { Scheme } from "./schemes.js";

export const FRAMEWORKS = {
  express: "Express",
  fastify: "Fastify",
  next: "Next.js route handler",
  lambda: "AWS Lambda (Node)",
  flask: "Flask",
  django: "Django",
  fastapi: "FastAPI",
} as const;

export type Framework = keyof typeof FRAMEWORKS;

const ENV: Record<string, string> = {
  stripe: "STRIPE_WEBHOOK_SECRET",
  github: "GITHUB_WEBHOOK_SECRET",
  shopify: "SHOPIFY_CLIENT_SECRET",
  razorpay: "RAZORPAY_WEBHOOK_SECRET",
  slack: "SLACK_SIGNING_SECRET",
  generic: "WEBHOOK_SECRET",
};

export function snippet(scheme: Scheme, framework: Framework): { language: "js" | "python"; code: string } {
  const python = framework === "flask" || framework === "django" || framework === "fastapi";
  return python
    ? { language: "python", code: `${pythonVerify(scheme)}\n\n${PYTHON[framework as "flask"](scheme)}` }
    : { language: "js", code: `${nodeVerify(scheme)}\n\n${NODE[framework as "express"](scheme)}` };
}

const timed = (s: Scheme) => s.template.includes("{timestamp}");
const usesTimestampHeader = (s: Scheme) => timed(s) && s.id !== "stripe";
const timestampHeader = (s: Scheme) => s.timestampHeader ?? "x-timestamp";
const q = (text: string) => JSON.stringify(text);

/** Splits the template into the text before and after the body, as code expressions. */
function around(scheme: Scheme, expression: (literal: string) => string): [string | undefined, string | undefined] {
  const [before = "", after = ""] = scheme.template.split("{body}");
  return [before ? expression(before) : undefined, after ? expression(after) : undefined];
}

function nodeVerify(s: Scheme): string {
  const [before, after] = around(s, (t) => "`" + t.replace(/[`\\$]/g, "\\$&").replaceAll("{timestamp}", "${timestamp}") + "`");
  const lines = [
    `import { createHmac, timingSafeEqual } from "node:crypto";`,
    ``,
    `const secret = process.env.${ENV[s.id]};`,
    `if (!secret) throw new Error("${ENV[s.id]} is not set");`,
    ``,
    `function same(a, b) {`,
    `  const x = Buffer.from(a);`,
    `  const y = Buffer.from(b);`,
    `  return x.length === y.length && timingSafeEqual(x, y);`,
    `}`,
    ``,
    `// rawBody must be the bytes that arrived, as a Buffer.`,
    `function isValid(rawBody, header${usesTimestampHeader(s) ? ", timestamp" : ""}) {`,
  ];
  if (s.id === "stripe") {
    lines.push(
      `  const parts = String(header ?? "").split(",").map((p) => p.trim().split("="));`,
      `  const timestamp = parts.find(([k]) => k === "t")?.[1];`,
      `  const signatures = parts.filter(([k, v]) => k === "v1" && v).map(([, v]) => v);`,
    );
  } else {
    lines.push(`  if (!header) return false;`);
  }
  if (timed(s) && s.toleranceSeconds)
    lines.push(`  if (!(Math.abs(Date.now() / 1000 - Number(timestamp)) <= ${s.toleranceSeconds})) return false;`);
  lines.push(`  const digest = createHmac("${s.algorithm}", secret)`);
  if (before) lines.push(`    .update(${before})`);
  lines.push(`    .update(rawBody)`);
  if (after) lines.push(`    .update(${after})`);
  lines.push(`    .digest("${s.encoding}");`);
  lines.push(s.id === "stripe" ? `  return signatures.some((v) => same(v, digest));` : `  return same(header, ${s.prefix ? `${q(s.prefix)} + digest` : "digest"});`, `}`);
  return lines.join("\n");
}

const nodeArgs = (s: Scheme, get: (name: string) => string) => [get(s.signatureHeader), ...(usesTimestampHeader(s) ? [get(timestampHeader(s))] : [])].join(", ");

const NODE: Record<"express" | "fastify" | "next" | "lambda", (s: Scheme) => string> = {
  express: (s) => `import express from "express";

const app = express();

// Put this route before app.use(express.json()).
app.post("/webhook", express.raw({ type: "*/*" }), (req, res) => {
  // req.body is a Buffer here. An empty request leaves it undefined.
  const rawBody = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
  if (!isValid(rawBody, ${nodeArgs(s, (h) => `req.get(${q(h)})`)})) {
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
    if (!isValid(rawBody, ${nodeArgs(s, (h) => `request.headers[${q(h)}]`)})) {
      return reply.code(401).send("bad signature");
    }
    // Parse rawBody here, after the check.
    return reply.code(200).send();
  });
});`,
  next: (s) => `// app/webhook/route.js
export async function POST(request) {
  // Do not call request.json() first. The body can be read only once.
  const rawBody = Buffer.from(await request.arrayBuffer());
  if (!isValid(rawBody, ${nodeArgs(s, (h) => `request.headers.get(${q(h)})`)})) {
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
  if (!isValid(rawBody, ${nodeArgs(s, (h) => `headers[${q(h)}]`)})) {
    return { statusCode: 401, body: "bad signature" };
  }
  // Parse rawBody here, after the check.
  return { statusCode: 200, body: "" };
}`,
};

function pythonVerify(s: Scheme): string {
  const [before, after] = around(s, (t) => {
    const literal = q(t).replace(/\\u007f/g, "\\x7f");
    return t.includes("{timestamp}") ? `${literal}.replace("{timestamp}", timestamp).encode()` : `${literal}.encode()`;
  });
  const message = [before, "raw_body", after].filter(Boolean).join(" + ");
  const lines = [
    ...(s.encoding === "base64" ? ["import base64"] : []),
    `import hashlib`,
    `import hmac`,
    `import os`,
    ...(timed(s) && s.toleranceSeconds ? ["import time"] : []),
    ``,
    `SECRET = os.environ["${ENV[s.id]}"]`,
    `if not SECRET:`,
    `    raise RuntimeError("${ENV[s.id]} is empty")`,
    ``,
    ``,
    `def same(a, b):`,
    `    return hmac.compare_digest(a.encode(), b.encode())`,
    ``,
    ``,
    `# raw_body must be the bytes that arrived.`,
    `def is_valid(raw_body, header${usesTimestampHeader(s) ? ", timestamp" : ""}):`,
    `    if not header:`,
    `        return False`,
  ];
  if (s.id === "stripe") {
    lines.push(
      `    parts = [p.strip().split("=", 1) for p in header.split(",") if "=" in p]`,
      `    timestamp = next((v for k, v in parts if k == "t"), "")`,
      `    signatures = [v for k, v in parts if k == "v1"]`,
    );
  }
  if (timed(s)) {
    lines.push(`    if not (timestamp and timestamp.isascii() and timestamp.isdigit()):`, `        return False`);
    if (s.toleranceSeconds) lines.push(`    if abs(time.time() - int(timestamp)) > ${s.toleranceSeconds}:`, `        return False`);
  }
  lines.push(`    mac = hmac.new(SECRET.encode(), ${message}, hashlib.${s.algorithm})`);
  lines.push(s.encoding === "hex" ? `    digest = mac.hexdigest()` : `    digest = base64.b64encode(mac.digest()).decode()`);
  lines.push(s.id === "stripe" ? `    return any(same(v, digest) for v in signatures)` : `    return same(header, ${s.prefix ? `${q(s.prefix)} + digest` : "digest"})`);
  return lines.join("\n");
}

const PYTHON: Record<"flask" | "django" | "fastapi", (s: Scheme) => string> = {
  flask: (s) => `
from flask import Flask, request

app = Flask(__name__)


@app.post("/webhook")
def webhook():
    # Read the bytes before request.json or request.form.
    raw_body = request.get_data()
    if not is_valid(raw_body, ${nodeArgs(s, (h) => `request.headers.get(${q(h)})`)}):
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
    if not is_valid(raw_body, ${nodeArgs(s, (h) => `request.headers.get(${q(h)})`)}):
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
    if not is_valid(raw_body, ${nodeArgs(s, (h) => `request.headers.get(${q(h)})`)}):
        return Response("bad signature", status_code=401)
    # Parse raw_body here, after the check.
    return Response(status_code=200)`,
};
