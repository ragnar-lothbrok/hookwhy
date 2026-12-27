import assert from "node:assert/strict";
import { test } from "node:test";
import { explain, resolveScheme } from "../dist/core/index.js";
import { buf, headersFor, keyOf, mac, message, NOW, SCHEMES, SECRETS, TIMED, WITH_ID, wrap } from "./helpers.mjs";

const JSON_BODY = '{"id":"evt_example","amount":1.0,"name":"Zoë","url":"https://example.com/a","tags":[],"list":[1,{"k":null}]}';
const pretty = `{
  "id": "evt_example",
  "amount": 1.0,
  "name": "Zoë",
  "url": "https://example.com/a",
  "tags": [],
  "list": [
    1,
    {
      "k": null
    }
  ]
}`;
const python = '{"id": "evt_example", "amount": 1.0, "name": "Zo\\u00eb", "url": "https://example.com/a", "tags": [], "list": [1, {"k": null}]}';
const php = JSON_BODY.replace("ë", "\\u00eb").replaceAll("/", "\\/");

const ids = (e) => e.causes.map((c) => c.id);

/** The sender signs `signed` with `key`; the user has `body` and `secret`. */
async function received(scheme, { signed, body = signed, key = SECRETS[scheme], secret = key }, expected, name) {
  const r = await explain({ scheme, secret, body: new Uint8Array(buf(body)), headers: headersFor(scheme, signed, { key }), now: NOW });
  assert.equal(r.status, "explained", `${scheme}: ${name}`);
  assert.deepEqual(ids(r.explanation), expected, `${scheme}: ${name}`);
  assert.deepEqual(Buffer.from(r.explanation.signedBytes), message(scheme, signed), `${scheme}: ${name}: signed bytes`);
}

const BODY_CASES = {
  "pretty JSON, compact signed": [{ signed: JSON_BODY, body: pretty }, ["json-reserialised"]],
  "compact JSON, pretty signed": [{ signed: pretty, body: JSON_BODY }, ["json-reserialised"]],
  "Python style signed": [{ signed: python, body: JSON_BODY }, ["json-reserialised"]],
  "PHP style signed": [{ signed: php, body: JSON_BODY }, ["json-reserialised"]],
  "Go style signed": [{ signed: '{"a":"\\u003cb\\u003e \\u0026"}', body: '{"a":"<b> &"}' }, ["json-reserialised"]],
  "newline added": [{ signed: JSON_BODY, body: `${JSON_BODY}\n` }, ["newline"]],
  "newline lost": [{ signed: `${JSON_BODY}\n`, body: JSON_BODY }, ["newline"]],
  "CRLF became LF": [{ signed: pretty.replaceAll("\n", "\r\n"), body: pretty }, ["newline"]],
  "LF became CRLF": [{ signed: pretty, body: pretty.replaceAll("\n", "\r\n") }, ["newline"]],
  "JSON and newline together": [{ signed: `${JSON_BODY}\n`, body: pretty }, ["json-reserialised", "newline"]],
  "Latin-1 signed": [{ signed: Buffer.from("name=Zoë", "latin1"), body: "name=Zoë" }, ["charset"]],
  "UTF-8 read as Latin-1": [{ signed: "Zoë", body: Buffer.from(Buffer.from("Zoë").toString("latin1")) }, ["charset"]],
  "UTF-8 read as Windows-1252": [{ signed: "price 5 €", body: "price 5 â‚¬" }, ["charset"]],
  "Unicode form changed": [{ signed: "caf\u00e9", body: "cafe\u0301" }, ["charset"]],
  "byte order mark added": [{ signed: "{}", body: "\ufeff{}" }, ["charset"]],
  "base64 from a gateway": [{ signed: JSON_BODY, body: Buffer.from(JSON_BODY).toString("base64") }, ["body-encoding"]],
  "JSON put into a string": [{ signed: JSON_BODY, body: JSON.stringify(JSON_BODY) }, ["body-encoding"]],
  "form encoded again": [{ signed: "a=x%20y&b=%2f", body: "a=x+y&b=%2f" }, ["form-reencoded"]],
  "payload field instead of form": [{ signed: new URLSearchParams({ payload: JSON_BODY }).toString(), body: JSON_BODY }, ["form-reencoded"]],
  "empty body signed": [{ signed: "", body: JSON_BODY }, ["body-lost"]],
};

// Here the key is the secret decoded from base64, so whitespace around it does no harm and other mistakes are possible.
const decodedSecretCases = (s) => ({
  "quotes around secret": [{ secret: `"${s}"` }, ["secret-quotes"]],
  "variable name in secret": [{ secret: `WEBHOOK_SECRET=${s}` }, ["secret-prefix"]],
  "sender used the text as the key": [{ secret: s, key: Buffer.from(s) }, ["secret-decoding"]],
  "sender used the text after whsec_": [{ secret: s, key: Buffer.from(s.slice(6)) }, ["secret-decoding"]],
  "empty secret at the sender": [{ secret: s, key: "" }, ["secret-missing"]],
});

const secretCases = (s) => ({
  "newline after secret": [{ secret: `${s}\n` }, ["secret-whitespace"]],
  "spaces around secret": [{ secret: ` ${s} ` }, ["secret-whitespace"]],
  "sender has the newline": [{ secret: s, key: `${s}\n` }, ["secret-whitespace"]],
  "quotes around secret": [{ secret: `"${s}"` }, ["secret-quotes"]],
  "variable name in secret": [{ secret: `WEBHOOK_SECRET=${s}` }, ["secret-prefix"]],
  "whsec_ added or lost": s.startsWith("whsec_") ? [{ secret: s.slice(6) }, ["secret-prefix"]] : [{ secret: `whsec_${s}` }, ["secret-prefix"]],
  "secret decoded from hex": [{ secret: "00ff10203040", key: Buffer.from("00ff10203040", "hex") }, ["secret-decoding"]],
  "secret decoded from base64": [{ secret: "AP8QIDBAUGA=", key: Buffer.from("AP8QIDBAUGA=", "base64") }, ["secret-decoding"]],
  "empty secret at the sender": [{ secret: s, key: "" }, ["secret-missing"]],
});

for (const scheme of SCHEMES) {
  test(`${scheme}: body causes`, async () => {
    for (const [name, [input, expected]] of Object.entries(BODY_CASES)) await received(scheme, input, expected, name);
  });

  test(`${scheme}: secret causes`, async () => {
    const decoded = WITH_ID.includes(scheme);
    for (const [name, [input, expected]] of Object.entries((decoded ? decodedSecretCases : secretCases)(SECRETS[scheme]))) {
      await received(scheme, { signed: JSON_BODY, key: SECRETS[scheme], ...input }, expected, name);
    }
    if (decoded) {
      await received(scheme, { signed: JSON_BODY, body: pretty, key: SECRETS[scheme], secret: `'${SECRETS[scheme]}'` }, ["json-reserialised", "secret-quotes"], "body and secret together");
      const spaced = await explain({ scheme, secret: ` ${SECRETS[scheme]}\n`, body: new Uint8Array(buf(JSON_BODY)), headers: headersFor(scheme, JSON_BODY), now: NOW });
      assert.equal(spaced.status, "valid", "whitespace around a base64 secret is dropped when it is decoded");
      return;
    }
    await received(scheme, { signed: JSON_BODY, body: pretty, key: SECRETS[scheme], secret: `${SECRETS[scheme]}\n` }, ["json-reserialised", "secret-whitespace"], "body and secret together");
  });

  test(`${scheme}: mistakes in the user's own code`, async () => {
    const key = keyOf(scheme, SECRETS[scheme]);
    const own = async (computed, expected, name, body = JSON_BODY) => {
      const r = await explain({ scheme, secret: SECRETS[scheme], body: new Uint8Array(buf(body)), headers: headersFor(scheme, body), computed, now: NOW });
      assert.equal(r.status, "valid", `${scheme}: ${name}`);
      assert.equal(r.computed.status, expected.length ? "explained" : "same", `${scheme}: ${name}`);
      assert.deepEqual(ids(r.computed.explanation), expected, `${scheme}: ${name}`);
    };
    const right = scheme === "shopify" || WITH_ID.includes(scheme) ? "base64" : "hex";
    const swapped = right === "hex" ? "base64" : "hex";
    const digest = (m, k = key, encoding = right) => wrap(scheme, mac({ key: k, message: m, encoding }));
    await own(digest(message(scheme, JSON_BODY)), [], "correct");
    await own(digest(message(scheme, JSON_BODY), key, swapped), ["signature-encoding"], "other encoding");
    await own(digest(message(scheme, JSON.stringify(JSON.parse(pretty)))), ["json-reserialised"], "JSON.stringify(req.body)", pretty);
    await own(digest(message(scheme, "[object Object]")), ["body-lost"], "object as text");
    await own(digest(message(scheme, "")), ["body-lost"], "body already read");
    await own(digest(message(scheme, JSON_BODY), ""), ["secret-missing"], "empty secret");
    await own(digest(message(scheme, JSON_BODY), "undefined"), ["secret-missing"], "undefined secret");
    if (WITH_ID.includes(scheme)) {
      await own(digest(message(scheme, JSON_BODY), SECRETS[scheme]), ["secret-decoding"], "secret used as text");
      await own(digest(Buffer.concat([buf(`${NOW}.`), buf(JSON_BODY)])), ["message-format"], "message id left out");
    }
    if (right === "hex") {
      await own(wrap(scheme, mac({ key, message: message(scheme, JSON_BODY) }).toUpperCase()), ["signature-case"], "upper case");
    }
    await own(wrap(scheme, mac({ key, message: message(scheme, JSON_BODY), algorithm: "sha512", encoding: right })), ["algorithm"], "SHA-512");
    if (wrap(scheme, "")) await own(mac({ key, message: message(scheme, JSON_BODY) }), ["signature-part"], "prefix missing");
    if (TIMED.includes(scheme)) {
      await own(digest(buf(JSON_BODY)), ["message-format"], "timestamp left out");
      await own(digest(Buffer.concat([buf(String(NOW)), buf(JSON_BODY)])), ["message-format"], "separator left out");
      await own(digest(message(scheme, JSON_BODY, NOW + 4)), ["timestamp-value"], "own clock");
      await own(digest(message(scheme, JSON_BODY, `${NOW}000`)), ["timestamp-value"], "milliseconds");
      const dated = '{"created":1600000000,"event_time":1600000000}';
      await own(digest(message(scheme, dated, 1600000000)), ["timestamp-value"], "time from the body", dated);
    }
  });

  test(`${scheme}: says so when nothing reproduces the signature`, async () => {
    for (const changed of [
      { secret: "a completely different secret" },
      { body: JSON_BODY.replace("evt_example", "evt_examplf") },
      { body: JSON_BODY.slice(0, -5) },
    ]) {
      const r = await explain({ scheme, secret: SECRETS[scheme], body: new Uint8Array(buf(changed.body ?? JSON_BODY)), headers: headersFor(scheme, JSON_BODY), now: NOW, ...(changed.secret ? changed : {}) });
      assert.equal(r.status, "unexplained");
      assert.equal(r.explanation, undefined);
      assert.match(r.remaining[0], /wrong secret/);
      assert.ok(r.tried.combinations > 100);
    }
  });
}

test("timed schemes: expired, future and wrong timestamps", async () => {
  for (const scheme of TIMED) {
    const base = { scheme, secret: SECRETS[scheme], body: new Uint8Array(buf(JSON_BODY)), headers: headersFor(scheme, JSON_BODY) };
    // Paddle's own libraries allow 5 seconds. The others allow 5 minutes.
    const limit = scheme === "paddle" ? 5 : 300;
    assert.equal(resolveScheme(scheme).toleranceSeconds, limit);
    for (const [now, status] of [[NOW + limit, "valid"], [NOW + limit + 1, "outside-tolerance"], [NOW - limit - 1, "outside-tolerance"]])
      assert.equal((await explain({ ...base, now })).status, status, `${scheme} at ${now - NOW}`);
    const both = await explain({ ...base, body: new Uint8Array(buf(pretty)), now: NOW + 86400 * 3 });
    assert.equal(both.status, "explained");
    assert.deepEqual(ids(both.explanation), ["json-reserialised", "timestamp-expired"]);
    assert.match(both.explanation.causes[1].change, /3 days old/);
  }
  const slack = headersFor("slack", JSON_BODY);
  const r = await explain({ scheme: "slack", secret: SECRETS.slack, body: new Uint8Array(buf(JSON_BODY)), headers: { ...slack, "X-Slack-Request-Timestamp": String(NOW + 2) }, now: NOW });
  assert.deepEqual(ids(r.explanation), ["timestamp-value"]);
  assert.match(r.explanation.causes[0].change, /2 seconds earlier/);
});

test("wrong part of the header", async () => {
  const body = new Uint8Array(buf(JSON_BODY));
  const check = async (input, expected) => {
    const r = await explain({ body, now: NOW, ...input });
    assert.equal(r.status, "explained", JSON.stringify(input));
    assert.deepEqual(ids(r.explanation), expected);
  };
  const sha1 = `sha1=${mac({ key: SECRETS.github, message: JSON_BODY, algorithm: "sha1" })}`;
  await check({ scheme: "github", secret: SECRETS.github, headers: { "X-Hub-Signature": sha1 } }, ["signature-part"]);
  await check({ scheme: "github", secret: SECRETS.github, signature: sha1 }, ["signature-part"]);
  await check({ scheme: "github", secret: SECRETS.github, signature: `X-Hub-Signature: ${sha1}` }, ["signature-part"]);

  const digest = mac({ key: SECRETS.stripe, message: message("stripe", JSON_BODY) });
  await check({ scheme: "stripe", secret: SECRETS.stripe, signature: digest, timestamp: String(NOW) }, ["signature-part"]);
  await check({ scheme: "stripe", secret: SECRETS.stripe, signature: `t=${NOW},v0=${digest}` }, ["signature-part"]);

  const base64 = mac({ key: SECRETS.shopify, message: "+/+/", encoding: "base64" });
  const safe = base64.replaceAll("+", "-").replaceAll("/", "_").replace("=", "");
  const r = await explain({ scheme: "shopify", secret: SECRETS.shopify, body: new Uint8Array(buf("+/+/")), signature: safe });
  assert.deepEqual(ids(r.explanation), ["signature-encoding"]);
});

test("input that cannot be checked", async () => {
  const body = new Uint8Array(buf(JSON_BODY));
  assert.equal((await explain({ scheme: "github", secret: "x", body })).status, "cannot-check");
  assert.equal((await explain({ scheme: "github", secret: "x", body, signature: "sha256=abc" })).status, "cannot-check");
  assert.equal((await explain({ scheme: "stripe", secret: "x", body, signature: "t=1" })).status, "cannot-check");
  const noTime = await explain({ scheme: "slack", secret: "x", body, signature: `v0=${"a".repeat(64)}` });
  assert.equal(noTime.status, "unexplained");
  assert.match(noTime.notes.join(), /no timestamp/);
});

test("Stripe's unsigned header entries are only ever hints", async () => {
  const { createHash } = await import("node:crypto");
  const payload = createHash("sha256").update(JSON_BODY).digest("hex").slice(-8);
  const signature = `t=${NOW},v1=${"0".repeat(64)},secret=whsec_***wxyz,payload=${payload}`;
  const same = await explain({ scheme: "stripe", secret: SECRETS.stripe, body: new Uint8Array(buf(JSON_BODY)), signature, now: NOW });
  assert.equal(same.status, "unexplained");
  assert.match(same.notes.join(), /body is intact and the secret is wrong/);
  assert.match(same.notes.join(), /ends in wxyz, but your secret does not/);
  const changed = await explain({ scheme: "stripe", secret: SECRETS.stripe, body: new Uint8Array(buf(pretty)), signature, now: NOW });
  assert.equal(changed.explanation, undefined);
  assert.match(changed.notes.join(), /matches your body with: compact JSON/);
});

test("generic settings: template, prefix, encoding", async () => {
  const generic = { template: "{timestamp}.{body}", prefix: "sig=", encoding: "base64", algorithm: "sha512", toleranceSeconds: 60 };
  const signature = `sig=${mac({ key: "k", message: `${NOW}.hi`, algorithm: "sha512", encoding: "base64" })}`;
  const input = { scheme: "generic", secret: "k", body: new Uint8Array(buf("hi")), signature, timestamp: String(NOW), generic };
  assert.equal((await explain({ ...input, now: NOW })).status, "valid");
  assert.equal((await explain({ ...input, now: NOW + 61 })).status, "outside-tolerance");
  await assert.rejects(explain({ ...input, generic: { template: "nothing" } }), /\{body\}/);
});

test("a large body is still checked", async () => {
  const big = JSON.stringify({ text: "x".repeat(1_200_000) });
  const r = await explain({ scheme: "github", secret: SECRETS.github, body: new Uint8Array(buf(`${big}\n`)), headers: headersFor("github", big) });
  assert.deepEqual(ids(r.explanation), ["newline"]);
});
