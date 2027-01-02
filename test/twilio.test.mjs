import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { detectScheme, explain, guessUrl, resolveScheme, SCHEMES, schemeFor, sign, utf8 } from "../dist/core/index.js";
import { KEYED, mac, SCHEMES as BODY_SCHEMES, TWILIO, twilioSignature, WITH_URL } from "./helpers.mjs";

const { secret, url } = TWILIO;
const FORM = "To=%2B15550100&Body=caf%C3%A9+au+lait&From=%2B15550199&Empty=&Tag=b&Tag=a&Tag=b";
const check = (input) => explain({ scheme: "twilio", secret, url, body: utf8(FORM), ...input, headers: { "X-Twilio-Signature": input.signature ?? twilioSignature(url, FORM), ...input.headers } });
const ids = (r) => r.explanation?.causes.map((c) => c.id);

test("every scheme in the code is covered by the test lists", () => {
  assert.deepEqual(Object.keys(SCHEMES).sort(), [...BODY_SCHEMES, ...Object.keys(WITH_URL), ...Object.keys(KEYED), "twilio"].sort());
});

test("the values from the tests of Twilio's own Node library match", async () => {
  const form = utf8("Digits=1234&To=%2B18005551212&From=%2B14158675309&Caller=%2B14158675309&CallSid=CA1234567890ABCDE");
  const base = { scheme: "twilio", secret: "12345" };
  const address = "https://mycompany.com/myapp.php?foo=1&bar=2";
  assert.equal((await explain({ ...base, url: address, body: form, signature: "RSOYDt4T1cUTdK1PDd93/VVr8B8=" })).status, "valid");
  const hash = "0a1ff7634d9ab3b95db5c9a2dfe9416e41502b283a80c7cf19632632f96e6620";
  const json = utf8('{"property": "value", "boolean": true}');
  assert.equal((await explain({ ...base, url: `${address}&bodySHA256=${hash}`, body: json, signature: "a9nBmqA0ju/hNViExpshrM61xv4=" })).status, "valid");
});

test("a right request matches, with repeated, empty and non-ASCII fields", async () => {
  const r = await check({});
  assert.equal(r.status, "valid");
  assert.equal(new TextDecoder().decode(r.explanation.signedBytes), `${url}Bodycafé au laitEmptyFrom+15550199TagaTagbTo+15550100`);
  assert.equal(r.expected.signature, twilioSignature(url, FORM));
});

for (const [name, given, label, hosts] of [
  ["http behind a proxy", "http://example.com/sms?a=1", /https instead of http/],
  ["a port added", "https://example.com:443/sms?a=1", /the port 443 removed/],
  ["a slash at the end", "https://example.com/sms/?a=1", /the slash at the end of the path removed/],
  ["a local address, real host in a header", "http://127.0.0.1:3000/sms?a=1", /https instead of http, the host example.com from the x-forwarded-host header/, { "X-Forwarded-Host": "example.com" }],
]) {
  test(`the address cause: ${name}`, async () => {
    const r = await check({ url: given, headers: hosts });
    assert.equal(r.status, "explained");
    assert.deepEqual(ids(r), ["address"]);
    assert.match(r.explanation.causes[0].change, label);
    assert.ok(r.explanation.causes[0].change.endsWith(url), "says which address was signed");
  });
}

test("a sender that signed without the query string", async () => {
  const r = await check({ signature: twilioSignature("https://example.com/sms", FORM) });
  assert.deepEqual(ids(r), ["address"]);
  assert.match(r.explanation.causes[0].change, /the query string removed/);
});

test("mistakes in the developer's own code are named", async () => {
  const own = async (message) => {
    const r = await check({ computed: mac({ key: secret, message, algorithm: "sha1", encoding: "base64" }) });
    assert.equal(r.status, "valid");
    return r.computed.explanation?.causes.map((c) => [c.id, c.change]);
  };
  const arrived = "To+15550100Bodycafé au laitFrom+15550199EmptyTagbTagaTagb";
  assert.deepEqual(await own(url + arrived), [["message-format", "the form fields in the order they arrived, not sorted by name"]]);
  assert.deepEqual(await own(url), [["message-format", "only the address signed, without the form fields"]]);
  assert.deepEqual(await own(url + FORM), [["message-format", "the raw body added after the address, not the form fields"]]);
  assert.deepEqual(await own(`${url}Bodycafé au laitFrom+15550199TagaTagbTo+15550100`), [["form-reencoded", "form fields with an empty value left out"]]);
  assert.deepEqual(await own(`${url}Bodycafé au laitEmptyFrom+15550199TagaTagbTagbTo+15550100`), [["message-format", "repeated form fields kept"]]);
  assert.deepEqual((await own("Bodycafé au laitEmptyFrom+15550199TagaTagbTo+15550100"))[0], ["message-format", "only the form fields signed, without the address"]);
});

test("a secret with a newline, hex output and a second secret are still found", async () => {
  assert.deepEqual(ids(await check({ secret: `${secret}\n` })), ["secret-whitespace"]);
  const r = await check({ secret: "new-made-up", otherSecrets: [secret] });
  assert.equal(r.explanation.secretIndex, 1);
  const wrong = await check({ secret: "wrong" });
  assert.equal(wrong.status, "unexplained");
  assert.match(wrong.remaining.join("\n"), /A different address/);
});

const JSON_BODY = '{"b": 1, "name": "Zoë"}';
const HASH = createHash("sha256").update(JSON_BODY).digest("hex");
const jsonUrl = `${url}&bodySHA256=${HASH}`;
const json = (input) => check({ url: jsonUrl, body: utf8(JSON_BODY), signature: twilioSignature(jsonUrl, ""), ...input, headers: { "Content-Type": "application/json", ...input.headers } });

test("a JSON body is checked through the hash in the address", async () => {
  assert.equal((await json({})).status, "valid");
  const parsed = await json({ body: utf8('{"b":1,"name":"Zoë"}') });
  assert.equal(parsed.status, "explained");
  assert.deepEqual(ids(parsed), ["json-reserialised"]);
  assert.equal(new TextDecoder().decode(parsed.explanation.signedBody), JSON_BODY);
  assert.equal(parsed.explanation.bodyDiffersAt, 5);
  const other = await json({ body: utf8('{"b":2}') });
  assert.equal(other.status, "unexplained");
  assert.equal(other.explanation, undefined);
  assert.match(other.notes.join("\n"), /is not the hash of this body/);
});

test("a JSON request whose address was given without the hash", async () => {
  const r = await json({ url });
  assert.deepEqual(ids(r), ["address"]);
  assert.match(r.explanation.causes[0].change, /the bodySHA256 part added to the query string/);
  // The address alone was signed: the match says nothing about the body, and the report says so.
  const bare = await json({ url, signature: twilioSignature(url, "") });
  assert.match(bare.notes.join("\n"), /says nothing about whether the body was changed/);
});

test("a shared key with HMAC-SHA256 is read from the settings header", async () => {
  const headers = { "X-Twilio-Webhooks-Signature-Settings": "key=webhooks_sharedkey_1,algorithm=HMAC_SHA256" };
  const r = await check({ headers, signature: twilioSignature(url, FORM, { algorithm: "sha256" }) });
  assert.equal(r.status, "valid");
  assert.equal(r.scheme.algorithm, "sha256");
  assert.match(r.notes.join("\n"), /shared key signed this request/);
  const unknown = await check({ headers: { "X-Twilio-Webhooks-Signature-Settings": "key=k,algorithm=HMAC_SHA512" } });
  assert.equal(unknown.status, "cannot-check");
  assert.match(unknown.problem, /HMAC_SHA512/);
  assert.equal(SCHEMES.twilio.algorithm, "sha1", "the shared definition is not changed");
  assert.equal(schemeFor(SCHEMES.github, { "x-twilio-webhooks-signature-settings": "algorithm=HMAC_SHA256" }).scheme, SCHEMES.github);
});

test("what is missing is said", async () => {
  const none = await check({ url: undefined });
  assert.equal(none.status, "cannot-check");
  assert.match(none.problem, /The address is missing/);
  assert.match((await check({ url: "example.com/sms" })).problem, /not a full address/);
  const sid = await check({ secret: `AC${"0".repeat(32)}` });
  assert.match(sid.notes.join("\n"), /looks like a Twilio SID/);
});

test("sign() makes what Twilio would send, and needs the address", async () => {
  const headers = await sign(SCHEMES.twilio, secret, utf8(FORM), undefined, undefined, url);
  assert.deepEqual(headers, { "x-twilio-signature": twilioSignature(url, FORM) });
  await assert.rejects(sign(SCHEMES.twilio, secret, utf8(FORM)), /address is needed/);
  assert.equal(detectScheme(headers), "twilio");
});

test("guessUrl trusts the forwarded headers first", () => {
  assert.equal(guessUrl({ Host: "127.0.0.1:4400", "X-Forwarded-Host": "example.com, inner", "X-Forwarded-Proto": "https,http" }, "/a?b=1"), "https://example.com/a?b=1");
  assert.equal(guessUrl({ host: "example.com" }, "/"), "https://example.com/");
  assert.equal(guessUrl({}, "/"), undefined);
});

test("a generic sender that signs the address and the body", async () => {
  const generic = { template: "{url}{body}", encoding: "base64" };
  const signature = mac({ key: "s", message: `${url}{}`, encoding: "base64" });
  const at = (u) => explain({ scheme: "generic", generic, secret: "s", body: utf8("{}"), signature, url: u });
  assert.equal((await at(url)).status, "valid");
  assert.deepEqual(ids(await at(url.replace("https", "http"))), ["address"]);
  assert.match((await at(undefined)).problem, /The address is missing/);
  assert.equal(resolveScheme("generic", generic).template, "{url}{body}");
});

const MAIN = new URL("../dist/cli/main.js", import.meta.url).pathname;
const cli = (args) =>
  new Promise((resolve) => execFile(process.execPath, [MAIN, ...args], { env: { ...process.env, TOKEN: secret } }, (error, stdout, stderr) => resolve({ code: error?.code ?? 0, stdout, stderr })));

test("the command line: --url, a saved request, and signing again for a local address", async () => {
  const dir = await mkdtemp(join(tmpdir(), "hookwhy-twilio-"));
  let seen;
  const server = createServer(async (req, res) => {
    let body = "";
    for await (const chunk of req) body += chunk;
    seen = { signature: req.headers["x-twilio-signature"], body };
    res.end();
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  try {
    await writeFile(join(dir, "form"), FORM);
    const args = ["verify", "--body-file", join(dir, "form"), "--secret-env", "TOKEN", "-H", `X-Twilio-Signature: ${twilioSignature(url, FORM)}`];
    assert.equal((await cli([...args, "--url", url])).code, 0);
    const wrong = await cli([...args, "--url", url.replace("https", "http")]);
    assert.equal(wrong.code, 1);
    assert.match(wrong.stdout, /The address is not the one that was signed/);
    assert.equal((await cli(args)).code, 3);

    const capture = {
      version: 1, id: "20260101T000000Z-abcdef", receivedAt: "2026-01-01T00:00:00.000Z", method: "POST", path: "/sms?a=1",
      headers: [["Host", "127.0.0.1:4400"], ["X-Forwarded-Host", "example.com"], ["Content-Type", "application/x-www-form-urlencoded"], ["X-Twilio-Signature", twilioSignature(url, FORM)]],
      bodyBase64: Buffer.from(FORM).toString("base64"),
    };
    await writeFile(join(dir, `${capture.id}.json`), JSON.stringify(capture));
    const saved = await cli(["verify", "--capture", "latest", "--dir", dir, "--secret-env", "TOKEN"]);
    assert.equal(saved.code, 0, saved.stdout);
    assert.match(saved.stdout, /The address was worked out from the saved headers: https:\/\/example\.com\/sms\?a=1/);

    const to = `http://127.0.0.1:${server.address().port}/hook`;
    const replay = (...more) => cli(["replay", "latest", "--dir", dir, "--to", to, "--resign", "--secret-env", "TOKEN", ...more]);
    assert.equal((await replay()).code, 0);
    assert.deepEqual(seen, { signature: twilioSignature(to, FORM), body: FORM });
    await replay("--url", url);
    assert.equal(seen.signature, twilioSignature(url, FORM));
  } finally {
    server.close();
    await rm(dir, { recursive: true, force: true });
  }
});
