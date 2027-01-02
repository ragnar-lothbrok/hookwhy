import assert from "node:assert/strict";
import { execFile, execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { createHash } from "node:crypto";
import { mkdir, rm, writeFile } from "node:fs/promises";
import { after, test } from "node:test";
import { promisify } from "node:util";
import { FRAMEWORKS, resolveScheme, snippet } from "../dist/core/index.js";
import { headersFor, SCHEMES as BODY_SCHEMES, SECRETS, TIMED, TWILIO, twilioSignature, WITH_ID } from "./helpers.mjs";

const SCHEMES = [...BODY_SCHEMES, "twilio"];

// Runs the printed code as it is, inside the real frameworks.
const dir = new URL("../node_modules/.cache/hookwhy-test/", import.meta.url);
await rm(dir, { recursive: true, force: true });
await mkdir(dir, { recursive: true });
after(() => rm(dir, { recursive: true, force: true }));

const ENV = { stripe: "STRIPE_WEBHOOK_SECRET", github: "GITHUB_WEBHOOK_SECRET", shopify: "SHOPIFY_CLIENT_SECRET", razorpay: "RAZORPAY_WEBHOOK_SECRET", slack: "SLACK_SIGNING_SECRET", standardwebhooks: "STANDARD_WEBHOOKS_SECRET", svix: "SVIX_WEBHOOK_SECRET", paddle: "PADDLE_WEBHOOK_SECRET", generic: "WEBHOOK_SECRET", twilio: "TWILIO_AUTH_TOKEN" };
const BODY = '{ "name": "Zoë",\r\n "n": 1.0 }\n';
assert.deepEqual(Object.keys(ENV), SCHEMES);
for (const [scheme, name] of Object.entries(ENV)) process.env[name] = SECRETS[scheme] ?? TWILIO.secret;
process.env.PUBLIC_ORIGIN = "https://example.com";

/** Twilio signs the address and the form fields, so its requests are built on their own. */
function twilioRequests() {
  const path = "/webhook?a=1&b=two%20words";
  const url = `https://example.com${path}`;
  const form = "To=%2B15550100&Body=caf%C3%A9+au+lait&From=%2B15550199&Empty=&Tag=b&Tag=a&Tag=b";
  const json = '{ "name": "Zoë" }';
  const hash = createHash("sha256").update(json).digest("hex");
  const jsonPath = `/webhook?a=1&bodySHA256=${hash}`;
  const one = (name, status, { signature, body = form, type = "application/x-www-form-urlencoded", at = path }) => ({
    name, status, body, path: at, headers: { "Content-Type": type, ...(signature ? { "X-Twilio-Signature": signature } : {}) },
  });
  const good = twilioSignature(url, form);
  const jsonGood = twilioSignature(`https://example.com${jsonPath}`, "");
  const asJson = { type: "application/json", at: jsonPath, signature: jsonGood };
  return [
    one("good form", 200, { signature: good }),
    one("no query string", 200, { signature: twilioSignature("https://example.com/webhook", form), at: "/webhook" }),
    one("changed field", 401, { signature: good, body: form.replace("lait", "the") }),
    one("empty field dropped", 401, { signature: good, body: form.replace("&Empty=", "") }),
    one("other query string", 401, { signature: good, at: "/webhook?a=2&b=two%20words" }),
    one("wrong secret", 401, { signature: twilioSignature(url, form, { key: "other" }) }),
    one("no signature", 401, {}),
    one("good JSON", 200, { ...asJson, body: json }),
    one("changed JSON", 401, { ...asJson, body: json.replace("Zoë", "Eve") }),
  ];
}

// Signed with the time of the call. Paddle allows only 5 seconds, so ask for the list just before sending.
function requests(scheme, now = Math.floor(Date.now() / 1000)) {
  if (scheme === "twilio") return twilioRequests();
  const good = headersFor(scheme, BODY, { t: now });
  const list = [
    ["good", good, BODY, 200],
    ["changed body", good, BODY.trim(), 401],
    ["wrong secret", headersFor(scheme, BODY, { t: now, key: "other" }), BODY, 401],
    ["no headers", {}, BODY, 401],
  ];
  if (TIMED.includes(scheme)) {
    const [timeHeader] = Object.keys(good).filter((name) => name.endsWith("Timestamp"));
    const odd = { stripe: { "Stripe-Signature": "t=abc,v1=abc" }, paddle: { "Paddle-Signature": "ts=abc;h1=abc" } }[scheme] ?? { ...good, [timeHeader]: "abc" };
    list.push(["expired", headersFor(scheme, BODY, { t: now - 900 }), BODY, 401]);
    list.push(["from the future", headersFor(scheme, BODY, { t: now + 900 }), BODY, 401]);
    list.push(["odd timestamp", odd, BODY, 401]);
  }
  if (WITH_ID.includes(scheme)) {
    const [idHeader] = Object.keys(good).filter((name) => name.endsWith("Id"));
    const [signatureHeader] = Object.keys(good).filter((name) => name.endsWith("Signature"));
    const { [idHeader]: _, ...noId } = good;
    list.push(["other message id", { ...good, [idHeader]: "msg_other" }, BODY, 401]);
    list.push(["no message id", noId, BODY, 401]);
    // A sender that is changing its secret sends one entry for each secret.
    list.push(["two entries, second is right", { ...good, [signatureHeader]: `v1,${"A".repeat(43)}= ${good[signatureHeader]}` }, BODY, 200]);
    list.push(["only an entry of another kind", { ...good, [signatureHeader]: good[signatureHeader].replace("v1,", "v2a,") }, BODY, 401]);
  }
  return list.map(([name, headers, body, status]) => ({ name, headers: { "Content-Type": "application/json", ...headers }, body, status, path: "/webhook" }));
}

async function load(framework, scheme) {
  const file = new URL(`${framework}-${scheme}.mjs`, dir);
  const extra = framework === "express" || framework === "fastify" ? "\nexport { app };" : "";
  await writeFile(file, snippet(resolveScheme(scheme), framework).code + extra);
  return import(file);
}

const senders = {
  async express({ app }) {
    const server = app.listen(0, "127.0.0.1");
    await new Promise((r) => server.once("listening", r));
    const url = `http://127.0.0.1:${server.address().port}`;
    return { send: async (q) => (await fetch(url + q.path, { method: "POST", headers: q.headers, body: q.body })).status, close: () => server.close() };
  },
  async fastify({ app }) {
    return { send: async (q) => (await app.inject({ method: "POST", url: q.path, headers: q.headers, payload: q.body })).statusCode, close: () => app.close() };
  },
  async next({ POST }) {
    return { send: async (q) => (await POST(new Request(`http://localhost${q.path}`, { method: "POST", headers: q.headers, body: q.body }))).status, close() {} };
  },
  async lambda({ handler }) {
    return {
      async send(q) {
        const [rawPath, rawQueryString = ""] = q.path.split("?");
        const plain = await handler({ rawPath, rawQueryString, headers: q.headers, body: q.body, isBase64Encoded: false });
        const encoded = await handler({ rawPath, rawQueryString, headers: q.headers, body: Buffer.from(q.body).toString("base64"), isBase64Encoded: true });
        assert.equal(plain.statusCode, encoded.statusCode);
        return plain.statusCode;
      },
      close() {},
    };
  },
};

for (const framework of Object.keys(senders)) {
  test(`${FRAMEWORKS[framework]} code works for every scheme`, async () => {
    for (const scheme of SCHEMES) {
      const { send, close } = await senders[framework](await load(framework, scheme));
      for (const q of requests(scheme)) assert.equal(await send(q), q.status, `${scheme}: ${q.name}`);
      await close();
    }
  });
}

const venv = new URL("../.venv/bin/python", import.meta.url).pathname;
const python = process.env.PYTHON ?? (existsSync(venv) ? venv : "python3");

const DRIVERS = {
  flask: `client = app.test_client()
def send(q):
    return client.post(q["path"], data=q["body"].encode(), headers=q["headers"]).status_code`,
  fastapi: `from fastapi.testclient import TestClient
client = TestClient(app)
def send(q):
    return client.post(q["path"], content=q["body"].encode(), headers=q["headers"]).status_code`,
  django: `import django
from django.conf import settings
settings.configure(ALLOWED_HOSTS=["*"])
django.setup()
from django.test import RequestFactory
def send(q):
    headers = dict(q["headers"])
    kind = headers.pop("Content-Type")
    return webhook(RequestFactory().post(q["path"], data=q["body"].encode(), content_type=kind, headers=headers)).status_code`,
};

for (const framework of Object.keys(DRIVERS)) {
  let missing = false;
  try {
    execFileSync(python, ["-c", `import ${framework}`], { stdio: "ignore" });
  } catch {
    missing = true;
  }
  // CI sets this so that a missing framework is a failure there, not a skip.
  const skip = missing && !process.env.REQUIRE_PYTHON_FRAMEWORKS ? `${framework} is not installed` : false;
  test(`${FRAMEWORKS[framework]} code works for every scheme`, { skip }, async () => {
    await Promise.all(
      SCHEMES.map(async (scheme) => {
        const file = new URL(`${framework}_${scheme}.py`, dir).pathname;
        // Python takes a while to start, so the printed code is given the clock the requests were signed with.
        const at = Math.floor(Date.now() / 1000);
        const list = requests(scheme, at);
        const clock = TIMED.includes(scheme) ? `\nimport time\ntime.time = lambda: ${at}.0\n` : "";
        const code = `${snippet(resolveScheme(scheme), framework).code}\n${clock}\nimport json, sys\n${DRIVERS[framework]}\nprint(json.dumps([send(q) for q in json.loads(sys.argv[1])]))\n`;
        await writeFile(file, code);
        const { stdout } = await promisify(execFile)(python, [file, JSON.stringify(list)]);
        assert.deepEqual(JSON.parse(stdout.trim().split("\n").at(-1)), list.map((q) => q.status), scheme);
      }),
    );
  });
}

test("a generic template with text around the body", async () => {
  const now = Math.floor(Date.now() / 1000);
  const scheme = resolveScheme("generic", { template: 'a`$"{timestamp}\\{body}|end', timestampHeader: "X-Time", toleranceSeconds: 60 });
  const { mac } = await import("./helpers.mjs");
  const signature = mac({ key: SECRETS.generic, message: `a\`$"${now}\\hi|end` });
  await writeFile(new URL("template.mjs", dir), snippet(scheme, "next").code);
  const { POST } = await import(new URL("template.mjs", dir));
  const post = (time) => POST(new Request("http://localhost/", { method: "POST", body: "hi", headers: { "X-Signature": signature, "X-Time": String(time) } }));
  assert.equal((await post(now)).status, 200);
  assert.equal((await post(now + 1)).status, 401);
});
