import assert from "node:assert/strict";
import { execFile, execFileSync, spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { createHash } from "node:crypto";
import { mkdir, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:net";
import { after, test } from "node:test";
import { promisify } from "node:util";
import { FRAMEWORKS, resolveScheme, snippet } from "../dist/core/index.js";
import { ENDPOINT_ID, headersFor, KEYED, keyedHeaders, SCHEMES as BODY_SCHEMES, SECRETS, TIMED, TWILIO, twilioSignature, urlHeaders, WITH_ID, WITH_URL } from "./helpers.mjs";

const SCHEMES = [...BODY_SCHEMES, "twilio", ...Object.keys(WITH_URL), ...Object.keys(KEYED)];

// Runs the printed code as it is, inside the real frameworks.
const dir = new URL("../node_modules/.cache/hookwhy-test/", import.meta.url);
await rm(dir, { recursive: true, force: true });
await mkdir(dir, { recursive: true });
after(() => rm(dir, { recursive: true, force: true }));

const ENV = { stripe: "STRIPE_WEBHOOK_SECRET", github: "GITHUB_WEBHOOK_SECRET", shopify: "SHOPIFY_CLIENT_SECRET", razorpay: "RAZORPAY_WEBHOOK_SECRET", slack: "SLACK_SIGNING_SECRET", standardwebhooks: "STANDARD_WEBHOOKS_SECRET", svix: "SVIX_WEBHOOK_SECRET", paddle: "PADDLE_WEBHOOK_SECRET", zoom: "ZOOM_WEBHOOK_SECRET_TOKEN", line: "LINE_CHANNEL_SECRET", bitbucket: "BITBUCKET_WEBHOOK_SECRET", linear: "LINEAR_WEBHOOK_SECRET", notion: "NOTION_VERIFICATION_TOKEN", dropbox: "DROPBOX_APP_SECRET", meta: "META_APP_SECRET", generic: "WEBHOOK_SECRET", twilio: "TWILIO_AUTH_TOKEN", square: "SQUARE_SIGNATURE_KEY", hubspot: "HUBSPOT_CLIENT_SECRET", discord: "DISCORD_PUBLIC_KEY", sendgrid: "SENDGRID_VERIFICATION_KEY", standardwebhookskey: "STANDARD_WEBHOOKS_PUBLIC_KEY", paypal: "PAYPAL_CERTIFICATE" };
const BODY = '{ "name": "Zoë",\r\n "n": 1.0 }\n';
assert.deepEqual(Object.keys(ENV), SCHEMES);
for (const [scheme, name] of Object.entries(ENV)) process.env[name] = SECRETS[scheme] ?? WITH_URL[scheme] ?? KEYED[scheme]?.public ?? TWILIO.secret;
process.env.STANDARD_WEBHOOKS_ENDPOINT_ID = process.env.PAYPAL_WEBHOOK_ID = ENDPOINT_ID;
process.env.PUBLIC_ORIGIN = "https://example.com";

/** Twilio signs the address and the form fields, so its requests are built on their own. */
function twilioRequests() {
  const path = "/webhook?a=1&b=two%20words";
  const url = `https://example.com${path}`;
  const form = "To=%2B15550100&Body=caf%C3%A9+au+lait&From=%2B15550199&Empty=&Tag=b&Tag=a&Tag=b&N=1&N=01&N=1";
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

/** Square and HubSpot sign the address and the raw body. */
function urlRequests(scheme, ms) {
  const path = "/webhook?a=1&b=2";
  const url = `https://example.com${path}`;
  const good = urlHeaders(scheme, url, BODY, { ms });
  const one = (name, headers, status, body = BODY, at = path) => ({ name, headers: { "Content-Type": "application/json", ...headers }, body, status, path: at });
  return [
    one("good", good, 200),
    one("changed body", good, 401, BODY.trim()),
    one("other query string", good, 401, BODY, "/webhook?a=2&b=2"),
    one("wrong secret", urlHeaders(scheme, url, BODY, { ms, key: "other" }), 401),
    one("no headers", {}, 401),
    ...(scheme === "hubspot" ? [one("expired", urlHeaders(scheme, url, BODY, { ms: ms - 900_000 }), 401), one("from the future", urlHeaders(scheme, url, BODY, { ms: ms + 900_000 }), 401), one("odd timestamp", { ...good, "X-HubSpot-Request-Timestamp": "abc" }, 401)] : []),
  ];
}

/** Senders that sign with a private key. */
function keyedRequests(scheme, now) {
  const good = keyedHeaders(scheme, BODY, { t: now });
  const [signature, time] = Object.keys(good);
  const one = (name, headers, status, body = BODY) => ({ name, headers: { "Content-Type": "application/json", ...headers }, body, status, path: "/webhook" });
  return [
    one("good", good, 200),
    one("changed body", good, 401, BODY.trim()),
    one("other time", { ...good, [time]: scheme === "paypal" ? "2020-01-01T00:00:00Z" : String(now - 1) }, 401),
    one("no headers", {}, 401),
    one("no time", { ...good, [time]: "" }, 401),
    one("not a signature", { ...good, [signature]: "abc" }, 401),
    ...(scheme === "standardwebhookskey" ? [one("expired", keyedHeaders(scheme, BODY, { t: now - 900 }), 401), one("odd timestamp", { ...good, [time]: "abc" }, 401), one("two entries, second is right", { ...good, [signature]: `v1,AAAA v2a,AAAA ${good[signature]}` }, 200)] : []),
  ];
}

// Signed with the time of the call. Paddle allows only 5 seconds, so ask for the list just before sending.
function requests(scheme, now = Math.floor(Date.now() / 1000)) {
  if (scheme === "twilio") return twilioRequests();
  if (scheme in KEYED) return keyedRequests(scheme, now);
  if (scheme in WITH_URL) return urlRequests(scheme, now * 1000);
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
  async hono({ default: app }) {
    return { send: async (q) => (await app.request(q.path, { method: "POST", headers: q.headers, body: q.body })).status, close() {} };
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

/** Runs a program with the requests as its last argument, and reads one list of statuses back. */
const statuses = async (command, args, list, options = {}) => JSON.parse((await promisify(execFile)(command, [...args, JSON.stringify(list)], options)).stdout.trim().split("\n").at(-1));
/** CI sets this so that a missing language is a failure there, not a skip. */
const missing = (command, args) => {
  try {
    execFileSync(command, args, { stdio: "ignore" });
    return false;
  } catch {
    return process.env.REQUIRE_LANGUAGES ? false : `${command} is not installed`;
  }
};

const RUBY = `require "json"
require "stringio"
out = JSON.parse(ARGV[0]).map do |q|
  path, query = q["path"].split("?", 2)
  env = { "rack.input" => StringIO.new(q["body"].b), "PATH_INFO" => path, "SCRIPT_NAME" => "", "QUERY_STRING" => query.to_s }
  q["headers"].each { |name, value| env["HTTP_" + name.upcase.tr("-", "_")] = value }
  Webhook.call(env)[0]
end
puts JSON.dump(out)
`;

test("Ruby code works for every scheme", { skip: missing("ruby", ["-e", 'exit RUBY_VERSION >= "3.1"']) }, async () => {
  await Promise.all(
    SCHEMES.map(async (scheme) => {
      const file = new URL(`${scheme}.rb`, dir).pathname;
      const at = Math.floor(Date.now() / 1000);
      const list = requests(scheme, at);
      const clock = TIMED.includes(scheme) ? `\nTime.define_singleton_method(:now) { Time.at(${at}) }\n` : "";
      await writeFile(file, `${snippet(resolveScheme(scheme), "ruby").code}\n${clock}\n${RUBY}`);
      assert.deepEqual(await statuses("ruby", [file], list), list.map((q) => q.status), scheme);
    }),
  );
});

test("PHP code works for every scheme", { skip: missing("php", ["-r", "exit(PHP_VERSION_ID >= 80000 ? 0 : 1);"]) }, async () => {
  // PHP's own web server, with one file for each scheme. The clock cannot be set, so the lists are made just before sending.
  for (const scheme of SCHEMES) await writeFile(new URL(`${scheme}.php`, dir), snippet(resolveScheme(scheme), "php").code);
  await writeFile(new URL("router.php", dir), "<?php\nrequire __DIR__ . '/' . $_SERVER['HTTP_X_TEST_SCHEME'] . '.php';\n");
  const probe = createServer();
  await new Promise((r) => probe.listen(0, "127.0.0.1", r));
  const { port } = probe.address();
  await new Promise((r) => probe.close(r));
  const server = spawn("php", ["-S", `127.0.0.1:${port}`, new URL("router.php", dir).pathname], { stdio: ["ignore", "ignore", "pipe"] });
  let log = "";
  server.stderr.on("data", (d) => (log += d));
  try {
    for (let i = 0; i < 400 && !log.includes("started"); i++) await new Promise((r) => setTimeout(r, 25));
    for (const scheme of SCHEMES)
      for (const q of requests(scheme)) {
        const answer = await fetch(`http://127.0.0.1:${port}${q.path}`, { method: "POST", headers: { ...q.headers, "X-Test-Scheme": scheme, Connection: "close" }, body: q.body });
        assert.equal(answer.status, q.status, `${scheme}: ${q.name}\n${log.slice(-600)}`);
      }
    // A warning would reach the sender, or the log, in a real project.
    assert.doesNotMatch(log, /PHP (?:Warning|Deprecated|Notice|Fatal)/);
  } finally {
    server.kill("SIGTERM");
  }
});

test("Go code works for every scheme", { skip: missing("go", ["version"]) }, async () => {
  const root = new URL("go/", dir);
  await mkdir(root, { recursive: true });
  await writeFile(new URL("go.mod", root), "module example.com/hookwhy\n\ngo 1.22\n");
  for (const scheme of SCHEMES) {
    const folder = new URL(`${scheme}/`, root);
    await mkdir(folder, { recursive: true });
    await writeFile(new URL("main.go", folder), `${snippet(resolveScheme(scheme), "go").code}\n`);
  }
  await promisify(execFile)("go", ["vet", "./..."], { cwd: root.pathname });
  const unformatted = (await promisify(execFile)("gofmt", ["-l", "."], { cwd: root.pathname })).stdout;
  assert.equal(unformatted, "", "gofmt would change the printed code");
  const driver = `package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestPrinted(t *testing.T) {
	var list []struct {
		Name, Path, Body string
		Headers map[string]string
		Status int
	}
	data, err := os.ReadFile("requests.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &list); err != nil || len(list) == 0 {
		t.Fatal("no requests", err)
	}
	for _, q := range list {
		r := httptest.NewRequest("POST", q.Path, strings.NewReader(q.Body))
		for name, value := range q.Headers {
			r.Header.Set(name, value)
		}
		w := httptest.NewRecorder()
		webhook(w, r)
		if w.Code != q.Status {
			t.Errorf("%s: got %d, want %d", q.Name, w.Code, q.Status)
		}
	}
}
`;
  for (const scheme of SCHEMES) await writeFile(new URL(`${scheme}/printed_test.go`, root), driver);
  // Compiled first, so that the short time Paddle allows is not spent on the compiler.
  await promisify(execFile)("go", ["test", "-c", "-o", "bin/", "./..."], { cwd: root.pathname });
  await Promise.all(
    SCHEMES.map(async (scheme) => {
      const folder = new URL(`${scheme}/`, root);
      await writeFile(new URL("requests.json", folder), JSON.stringify(requests(scheme)));
      await promisify(execFile)(new URL(`bin/${scheme}.test`, root).pathname, [], { cwd: folder.pathname }).catch((error) => assert.fail(`${scheme}: ${error.stdout}${error.stderr}`));
    }),
  );
});

test("the printed code keeps odd characters of a template as text in every language", async () => {
  const scheme = resolveScheme("generic", { template: "a`$\"#{x}'\\{timestamp}|{body}\\n|end", timestampHeader: "X-Time", toleranceSeconds: 60 });
  const now = Math.floor(Date.now() / 1000);
  const { mac } = await import("./helpers.mjs");
  const signature = mac({ key: SECRETS.generic, message: `a\`$"#{x}'\\${now}|hi\\n|end` });
  const list = [{ path: "/", body: "hi", headers: { "X-Signature": signature, "X-Time": String(now) } }, { path: "/", body: "hi", headers: { "X-Signature": signature, "X-Time": String(now + 1) } }];
  const code = (language) => snippet(scheme, language).code;
  assert.ok(code("php").includes(`'a\`$"#{x}\\'\\\\' . $timestamp`), code("php"));
  assert.ok(code("go").includes(`"a\`$\\"#{x}'\\\\" + timestamp`), code("go"));
  if (missing("ruby", ["-v"])) return;
  const file = new URL("odd.rb", dir).pathname;
  await writeFile(file, `${code("ruby")}\n${RUBY}`);
  assert.deepEqual(await statuses("ruby", [file], list), [200, 401]);
});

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
