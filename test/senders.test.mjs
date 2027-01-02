import assert from "node:assert/strict";
import { test } from "node:test";
import { detectScheme, explain, resolveScheme, SCHEMES, sign } from "../dist/core/index.js";
import { buf, headersFor, NOW, SECRETS, urlHeaders, WITH_URL } from "./helpers.mjs";

const bytes = (text) => new Uint8Array(buf(text));
const lower = (headers) => Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v]));

// Complete examples printed in each sender's own documentation.
const PUBLISHED = [
  ["square", "asdf1234", '{"hello":"world"}', { "x-square-hmacsha256-signature": "2kRE5qRU2tR+tBGlDwMEw2avJ7QM4ikPYD/PJ3bd9Og=" }, "https://example.com/webhook"],
  ["line", "8c570fa6dd201bb328f1c1eac23a96d8", '{"destination":"U8e742f61d673b39c7fff3cecb7536ef0","events":[]}', { "x-line-signature": "GhRKmvmHys4Pi8DxkF4+EayaH0OqtJtaZxgTD9fMDLs=" }],
  ["bitbucket", "It's a Secret to Everybody", "Hello World!", { "x-hub-signature": "sha256=a4771c39fbe90f317c7824e83ddef3caae9cb3d976c214ace1f2937e133263c9" }],
  ["bitbucket", "It's a Secret to Everybody", '{"hello":"world","webhook":"secret"}', { "x-hub-signature": "sha256=c48e50b1d349b665dd7bf48bd243f22d5a22758c3f86714f0774aac3cab8fc5e" }],
];
test("the examples the senders publish match, and one changed byte does not", async () => {
  for (const [scheme, secret, body, headers, url] of PUBLISHED) {
    assert.equal(detectScheme(headers), scheme);
    assert.equal((await explain({ scheme, secret, body: bytes(body), headers, url })).status, "valid", scheme);
    assert.equal((await explain({ scheme, secret, body: bytes(body.replace(/o/, "0")), headers, url })).status, "unexplained", scheme);
  }
});

test("the sender is found from its headers", () => {
  for (const scheme of Object.keys(SECRETS)) if (scheme !== "generic" && scheme !== "meta") assert.equal(detectScheme(headersFor(scheme, "{}")), scheme);
  for (const scheme of Object.keys(WITH_URL)) assert.equal(detectScheme(urlHeaders(scheme, "https://example.com/", "{}")), scheme);
  assert.equal(detectScheme({ ...headersFor("meta", "{}"), "User-Agent": "facebookexternalua" }), "meta");
  // The same header name is GitHub's when it holds SHA-1, and when nothing says Meta.
  assert.equal(detectScheme({ "X-Hub-Signature": `sha1=${"0".repeat(40)}` }), "github");
  assert.equal(detectScheme({ "X-Hub-Signature-256": "sha256=00", "User-Agent": "GitHub-Hookshot/abc" }), "github");
});

test("a body with an address in front of it is explained like any other", async () => {
  const signed = '{"a":1,"b":"Zoë"}';
  const url = "https://example.com/hooks?a=1";
  for (const [scheme, secret] of Object.entries(WITH_URL)) {
    const input = { scheme, secret, body: bytes(signed), headers: urlHeaders(scheme, url, signed), url, now: NOW };
    const ids = async (change) => {
      const r = await explain({ ...input, ...change });
      return [r.status, ...(r.explanation?.causes.map((c) => c.id) ?? [])];
    };
    assert.deepEqual(await ids({}), ["valid"], scheme);
    assert.deepEqual(await ids({ body: bytes('{"a": 1, "b": "Zoë"}') }), ["explained", "json-reserialised"], scheme);
    assert.deepEqual(await ids({ url: url.replace("https", "http") }), ["explained", "address"], scheme);
    assert.deepEqual(await ids({ secret: `${secret}\n` }), ["explained", "secret-whitespace"], scheme);
    assert.deepEqual(await ids({ url: undefined }), ["cannot-check"], scheme);
  }
});

test("HubSpot's time is in milliseconds, for the age and when signing again", async () => {
  const url = "https://example.com/hooks";
  const input = { scheme: "hubspot", secret: WITH_URL.hubspot, body: bytes("[]"), url };
  const old = await explain({ ...input, headers: urlHeaders("hubspot", url, "[]"), now: NOW + 301 });
  assert.equal(old.status, "outside-tolerance");
  assert.match(old.explanation.causes[0].change, /5 minutes old/);
  const seconds = await explain({ ...input, headers: { ...urlHeaders("hubspot", url, "[]"), "X-HubSpot-Request-Timestamp": String(NOW) }, now: NOW });
  assert.deepEqual(seconds.explanation.causes.map((c) => c.id), ["timestamp-value"]);
  const headers = await sign(resolveScheme("hubspot"), input.secret, input.body, NOW, undefined, url);
  assert.deepEqual(headers, lower(urlHeaders("hubspot", url, "[]")));
});

test("every scheme has a document to read and words for its secret", () => {
  for (const s of Object.values(SCHEMES)) {
    assert.ok(s.docs.length && s.docs.every((d) => d.url.startsWith("https://")), s.id);
    assert.ok(s.secretName, s.id);
  }
});
