import assert from "node:assert/strict";
import { test } from "node:test";
import { compare, explain, resolveScheme, sign, utf8 } from "../dist/core/index.js";
import { buf, headersFor, keyOf, mac, message, MESSAGE_ID, NOW, SCHEMES, SECRETS, WITH_ID } from "./helpers.mjs";

const BODY = '{"id":"evt_example","amount":1.0,"name":"Zoë"}';
const bytes = (x) => new Uint8Array(buf(x));
const ids = (e) => e.causes.map((c) => c.id);
const text = (b) => Buffer.from(b).toString();

// ----- which of two secrets signed the request -----

for (const scheme of SCHEMES) {
  test(`${scheme}: says which of several secrets signed the request`, async () => {
    const old = scheme === "paddle" ? "pdl_ntfset_example_old_secret" : WITH_ID.includes(scheme) ? `whsec_${Buffer.from("the old example key").toString("base64")}` : "example-old-secret";
    const signedWithOld = headersFor(scheme, BODY, { key: old });
    const base = { scheme, body: bytes(BODY), now: NOW };

    // The main secret is the new one, the request was signed with the old one.
    const rotated = await explain({ ...base, secret: SECRETS[scheme], otherSecrets: ["a made-up secret that signed nothing", old], headers: signedWithOld });
    assert.equal(rotated.status, "explained");
    assert.deepEqual(ids(rotated.explanation), ["secret-other"]);
    assert.equal(rotated.explanation.secretIndex, 2);
    assert.match(rotated.explanation.causes[0].change, /other secret 2/);
    assert.equal(rotated.explanation.secretChanged, true);
    assert.deepEqual(Buffer.from(rotated.explanation.signedBytes), message(scheme, BODY));

    // Without the old secret the same request is not explained, and the tool says what to try.
    const alone = await explain({ ...base, secret: SECRETS[scheme], headers: signedWithOld });
    assert.equal(alone.status, "unexplained");
    assert.match(alone.remaining.join("\n"), /Give the old and the new secret together/);

    // The main secret signed it: a match, and the other secret is not blamed.
    const current = await explain({ ...base, secret: SECRETS[scheme], otherSecrets: [old], headers: headersFor(scheme, BODY) });
    assert.equal(current.status, "valid");
    assert.equal(current.explanation.secretIndex, 0);
    assert.deepEqual(ids(current.explanation), []);

    // Neither secret signed it. Nothing is claimed.
    const neither = await explain({ ...base, secret: SECRETS[scheme], otherSecrets: [old], headers: headersFor(scheme, BODY, { key: "a third made-up secret" }) });
    assert.equal(neither.status, "unexplained");
    assert.equal(neither.explanation, undefined);
    assert.doesNotMatch(neither.remaining.join("\n"), /Give the old and the new secret together/);

    // The other secret and a changed body at once.
    const both = await explain({ ...base, body: bytes(`${BODY}\n`), secret: SECRETS[scheme], otherSecrets: [old], headers: signedWithOld });
    assert.deepEqual(ids(both.explanation), ["secret-other", "newline"]);

    // The request is right, but the user's code still holds the old secret.
    const digest = mac({ key: keyOf(scheme, old), message: message(scheme, BODY), encoding: resolveScheme(scheme).encoding });
    const own = await explain({ ...base, secret: SECRETS[scheme], otherSecrets: [old], headers: headersFor(scheme, BODY), computed: resolveScheme(scheme).prefix + digest });
    assert.equal(own.status, "valid");
    assert.equal(own.computed.status, "explained");
    assert.deepEqual(ids(own.computed.explanation), ["secret-other"]);
    assert.equal(own.computed.explanation.secretIndex, 1);
  });

  test(`${scheme}: headers made by sign() check out, and a replayed id is kept`, async () => {
    const s = resolveScheme(scheme);
    // The same headers as the separate signer in the test helpers makes.
    const lower = (h) => Object.fromEntries(Object.entries(h).map(([k, v]) => [k.toLowerCase(), v]));
    assert.deepEqual(await sign(s, SECRETS[scheme], bytes(BODY), NOW, MESSAGE_ID), lower(scheme === "generic" ? { "x-signature": headersFor(scheme, BODY)["X-Signature"] } : headersFor(scheme, BODY)));
    const headers = await sign(s, SECRETS[scheme], bytes(BODY), NOW, "msg_kept");
    const r = await explain({ scheme, secret: SECRETS[scheme], body: bytes(BODY), headers, now: NOW });
    assert.equal(r.status, "valid", JSON.stringify(headers));
    if (s.idHeader) assert.equal(headers[s.idHeader], "msg_kept");
    else assert.ok(!Object.values(headers).includes("msg_kept"));
  });
}

// ----- senders that sign a message id and use a decoded key -----

for (const scheme of WITH_ID) {
  test(`${scheme}: message id, list of signatures and entries that cannot be checked`, async () => {
    const good = headersFor(scheme, BODY);
    const s = resolveScheme(scheme);
    const name = (suffix) => Object.keys(good).find((k) => k.endsWith(suffix));
    const base = { scheme, secret: SECRETS[scheme], body: bytes(BODY), now: NOW };
    const signature = good[name("Signature")];

    // Two entries: the sender is changing its secret. Either one may match.
    const two = await explain({ ...base, headers: { ...good, [name("Signature")]: `v1,${"A".repeat(43)}= ${signature}` } });
    assert.equal(two.status, "valid");

    // The id is part of what is signed.
    const otherId = await explain({ ...base, headers: { ...good, [name("Id")]: "msg_other" } });
    assert.equal(otherId.status, "unexplained");
    const { [name("Id")]: _, ...withoutId } = good;
    const noId = await explain({ ...base, headers: withoutId });
    assert.equal(noId.status, "unexplained");
    assert.equal(noId.expected, undefined);
    assert.match(noId.notes.join("\n"), new RegExp(`There is no message id.*${s.idHeader}`));
    assert.equal((await explain({ ...base, headers: withoutId, id: MESSAGE_ID })).status, "valid");

    // A sender that left the id out of the message.
    const short = mac({ key: keyOf(scheme, SECRETS[scheme]), message: `${NOW}.${BODY}`, encoding: "base64" });
    const leftOut = await explain({ ...base, headers: { ...good, [name("Signature")]: `v1,${short}` } });
    assert.deepEqual(ids(leftOut.explanation), ["message-format"]);
    assert.match(leftOut.explanation.causes[0].change, /message id left out/);

    // Only the digest pasted, or written in hex.
    const bare = await explain({ ...base, headers: { ...good, [name("Signature")]: signature.slice(3) } });
    assert.deepEqual(ids(bare.explanation), ["signature-part"]);
    const hex = mac({ key: keyOf(scheme, SECRETS[scheme]), message: message(scheme, BODY) });
    assert.deepEqual(ids((await explain({ ...base, headers: { ...good, [name("Signature")]: `v1,${hex}` } })).explanation), ["signature-encoding"]);

    // Entries made with a private key are named as out of reach, not as a mismatch.
    const asymmetric = await explain({ ...base, headers: { ...good, [name("Signature")]: `v2a,${"B".repeat(86)}==` } });
    assert.equal(asymmetric.status, "cannot-check");
    assert.match(asymmetric.problem, /only has v2a entries.*private key/);

    // A secret that is not base64 is used as text, and the report says so.
    const plain = await explain({ ...base, secret: "not base64 at all!", headers: headersFor(scheme, BODY, { key: "not base64 at all!" }) });
    assert.equal(plain.status, "valid");
    assert.match(plain.notes.join("\n"), /cannot be decoded from base64/);

    // An id that looks like a placeholder is signed as it is.
    const odd = await sign(s, SECRETS[scheme], bytes(BODY), NOW, "{timestamp}{body}");
    assert.equal((await explain({ ...base, headers: odd })).status, "valid");
  });
}

test("GitLab's plain secret token is named as something that is not a signature", async () => {
  const r = await explain({ scheme: "standardwebhooks", secret: "x", body: bytes(BODY), headers: { "X-Gitlab-Token": "x", "webhook-id": "1", "webhook-timestamp": String(NOW) } });
  assert.equal(r.status, "cannot-check");
  assert.match(r.problem, /X-Gitlab-Token.*not a signature/);
});

test("Paddle: parts of the header, the secret's look, and a made-up layout", async () => {
  const base = { scheme: "paddle", secret: SECRETS.paddle, body: bytes(BODY), now: NOW };
  const digest = mac({ key: SECRETS.paddle, message: message("paddle", BODY) });
  const bare = await explain({ ...base, signature: digest, timestamp: String(NOW) });
  assert.deepEqual(ids(bare.explanation), ["signature-part"]);
  assert.match(bare.explanation.causes[0].change, /without the ts= and h1= parts/);
  assert.equal((await explain({ ...base, signature: `h1=${digest}` })).status, "unexplained");
  assert.match((await explain({ ...base, signature: `h1=${digest}` })).notes.join("\n"), /no ts= part/);
  assert.equal((await explain({ ...base, signature: "ts=1" })).status, "cannot-check");
  // Stripe's separator in a Paddle header is one entry that cannot be read as a digest.
  assert.equal((await explain({ ...base, signature: `ts=${NOW},h1=${digest}` })).status, "cannot-check");
  const dotted = mac({ key: SECRETS.paddle, message: `${NOW}.${BODY}` });
  assert.deepEqual(ids((await explain({ ...base, signature: `ts=${NOW};h1=${dotted}` })).explanation), ["message-format"]);
  const wrongKind = await explain({ ...base, secret: "pdl_live_apikey_example", signature: `ts=${NOW};h1=${digest}` });
  assert.match(wrongKind.notes.join("\n"), /start with pdl_ntfset_/);
  assert.doesNotMatch((await explain({ ...base, signature: `ts=${NOW};h1=${digest}` })).notes.join("\n"), /pdl_ntfset_/);
});

test("generic: a message id can be part of the template", async () => {
  const generic = { template: "{id}|{timestamp}|{body}", idHeader: "X-Event-Id", timestampHeader: "X-Time", encoding: "base64" };
  const signature = mac({ key: "k", message: `evt_9|${NOW}|hi`, encoding: "base64" });
  const headers = { "X-Signature": signature, "X-Time": String(NOW), "x-event-id": "evt_9" };
  assert.equal((await explain({ scheme: "generic", secret: "k", body: bytes("hi"), headers, generic, now: NOW })).status, "valid");
  assert.equal((await explain({ scheme: "generic", secret: "k", body: bytes("hi"), headers: { ...headers, "x-event-id": "evt_8" }, generic, now: NOW })).status, "unexplained");
  assert.deepEqual(await sign(resolveScheme("generic", generic), "k", bytes("hi"), NOW, "evt_9"), { "x-signature": signature, "x-time": String(NOW), "x-event-id": "evt_9" });
});

// ----- compare two copies of a body -----

/** Puts the differences back into the sender's copy. The result must be the received copy. */
function rebuild(sent, c) {
  const out = [];
  let at = 0;
  for (const d of c.differences) {
    out.push(sent.subarray(at, d.sentAt), d.received);
    assert.deepEqual(Buffer.from(sent.subarray(d.sentAt, d.sentAt + d.sent.length)), Buffer.from(d.sent), "the sender's bytes are where the difference says");
    assert.equal(Buffer.concat(out).length - d.received.length, d.receivedAt, "the offset in the received copy");
    at = d.sentAt + d.sent.length;
  }
  out.push(sent.subarray(at));
  return Buffer.concat(out);
}

test("compare: equal copies, and every difference in copies that are not", () => {
  const same = compare(bytes(BODY), bytes(BODY));
  assert.deepEqual({ same: same.same, differences: same.differences, explainedBy: same.explainedBy }, { same: true, differences: [], explainedBy: [] });
  assert.equal(compare(bytes(""), bytes("")).same, true);

  const pairs = [
    ["abcdef", "abXdeYf"], ["", "abc"], ["abc", ""], ["abc", "xyz"], ["aaaa", "aa"], ["hello world", "hello, wide world!"], [BODY, BODY.replace("1.0", "1")],
    [BODY, `\ufeff${BODY}\r\n`], ["a\nb\nc\n", "a\r\nb\r\nc\r\n"], [Buffer.from([0, 255, 1, 2]), Buffer.from([255, 0, 2, 1, 2])], ["x".repeat(5000), `${"x".repeat(2500)}y${"x".repeat(2499)}`],
  ];
  for (const [a, b] of pairs) {
    const c = compare(bytes(a), bytes(b));
    assert.equal(c.same, false);
    assert.equal(c.aligned, true);
    assert.ok(c.differences.length >= 1);
    assert.deepEqual(rebuild(bytes(a), c), Buffer.from(bytes(b)), `${a} -> ${b}`);
    for (const d of c.differences) assert.ok(d.sent.length + d.received.length > 0);
  }
  const two = compare(bytes("abcdef"), bytes("abXdeYf"));
  assert.deepEqual(two.differences.map((d) => [d.sentAt, d.receivedAt, text(d.sent), text(d.received)]), [[2, 2, "c", "X"], [5, 5, "", "Y"]]);
  assert.deepEqual([two.sentLength, two.receivedLength], [6, 7]);
  // The fewest changes: one byte put in, nothing else touched.
  const one = compare(bytes("x".repeat(5000)), bytes(`${"x".repeat(2500)}y${"x".repeat(2499)}`));
  assert.equal(one.differences.reduce((n, d) => n + d.sent.length + d.received.length, 0), 2);
});

test("compare: names the known change, in the direction it happened, and claims none when there is none", () => {
  const pretty = JSON.stringify(JSON.parse(BODY.replace("1.0", "1")), null, 2);
  const cases = [
    [BODY, `${BODY}\n`, "newline", "received", /trailing newline removed/],
    [`${BODY}\n`, BODY, "newline", "received", /trailing newline \(LF\) added/],
    ["a\r\nb", "a\nb", "newline", "received", /CRLF/],
    [BODY.replace("1.0", "1"), pretty, "json-reserialised", "received", /compact/],
    ["Zoë", Buffer.from("Zoë", "latin1"), "charset", "received", /./],
    [BODY, Buffer.from(BODY).toString("base64"), "body-encoding", "received", /decoded from base64/],
    ["a=x%20y", "a=x+y", "form-reencoded", "received", /./],
  ];
  for (const [sent, received, id, appliedTo, words] of cases) {
    const c = compare(bytes(sent), bytes(received));
    assert.equal(c.same, false);
    assert.equal(c.explainedBy[0]?.id, id, `${text(bytes(sent))} -> ${text(bytes(received))}`);
    assert.equal(c.explainedBy[0].appliedTo, appliedTo);
    assert.match(c.explainedBy[0].change, words);
    assert.ok(c.explainedBy[0].title && c.explainedBy[0].fix);
  }
  // Keys put in alphabetical order is a known change. Any other reordering is not, and neither is a changed value.
  assert.equal(compare(bytes('{"a":1,"b":2}'), bytes('{"b":2,"a":1}')).explainedBy[0].id, "json-reserialised");
  for (const [sent, received] of [['{"b":1,"a":2,"c":3}', '{"c":3,"b":1,"a":2}'], [BODY, BODY.replace("evt_example", "evt_examplf")], ["abc", "abd"]]) {
    assert.deepEqual(compare(bytes(sent), bytes(received)).explainedBy, []);
  }
});

test("compare: copies too different to line up are shown as one block, and still add up", () => {
  const a = Buffer.alloc(3000, "a");
  const b = Buffer.alloc(3000, "b");
  const c = compare(bytes(Buffer.concat([buf("start"), a, buf("end")])), bytes(Buffer.concat([buf("start"), b, buf("end")])));
  assert.equal(c.aligned, false);
  assert.equal(c.differences.length, 1);
  assert.deepEqual([c.differences[0].sentAt, c.differences[0].sent.length, c.differences[0].received.length], [5, 3000, 3000]);
  assert.deepEqual(rebuild(bytes(Buffer.concat([buf("start"), a, buf("end")])), c), Buffer.concat([buf("start"), b, buf("end")]));
});
