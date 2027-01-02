import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { mkdtemp, readdir, rm, writeFile } from "node:fs/promises";
import { request } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { addressVariants, bodyHashIn, isForm, joinFields, withBodyHash } from "../dist/core/address.js";
import { concat, decodeUtf8, equal, firstDifference, fromBase64, fromHex, latin1ToString, stringToLatin1, toBase64, toHex, utf8, visible } from "../dist/core/bytes.js";
import { DIGEST_LENGTH, Hmac } from "../dist/core/hmac.js";
import { ESCAPINGS, LAYOUTS, print, sortKeys, tokenize } from "../dist/core/json.js";
import { fillTemplate } from "../dist/core/variants.js";
import { explain } from "../dist/core/index.js";
import { printReport } from "../dist/cli/print.js";
import { listen, MAX_BODY } from "../dist/cli/listen.js";

const all = Uint8Array.from({ length: 256 }, (_, i) => i);

test("bytes: hex and base64 agree with Node and refuse what is not exact", () => {
  assert.equal(toHex(all), Buffer.from(all).toString("hex"));
  assert.equal(toBase64(all), Buffer.from(all).toString("base64"));
  assert.deepEqual(fromHex(toHex(all).toUpperCase()), all);
  assert.deepEqual(fromBase64(toBase64(all)), all);
  for (const bad of ["", "abc", "zz", " ab"]) assert.equal(fromHex(bad), undefined, bad);
  // No padding, wrong alphabet, and stray bits in the last character.
  for (const bad of ["", "YQ", "YQ=", "Y-==", "YR==", "YQ==\n"]) assert.equal(fromBase64(bad), undefined, bad);
});

test("bytes: text conversions keep every byte or say they cannot", () => {
  assert.equal(decodeUtf8(new Uint8Array([0xff])), undefined);
  assert.equal(decodeUtf8(utf8("\ufeffa")), "\ufeffa");
  assert.deepEqual(stringToLatin1(latin1ToString(all)), all);
  assert.equal(stringToLatin1("€"), undefined);
  assert.equal(latin1ToString(new Uint8Array(20000)).length, 20000);
  assert.deepEqual(concat(utf8("a"), new Uint8Array(), utf8("b")), utf8("ab"));
});

test("bytes: equality and the first difference", () => {
  assert.ok(equal(utf8("ab"), utf8("ab")));
  assert.ok(!equal(utf8("ab"), utf8("aB")));
  assert.ok(!equal(utf8("ab"), utf8("abc")));
  assert.equal(firstDifference(utf8("ab"), utf8("ab")), undefined);
  assert.equal(firstDifference(utf8("ab"), utf8("aB")), 1);
  assert.equal(firstDifference(utf8("ab"), utf8("abc")), 2);
});

test("bytes: visible() spells out what cannot be seen", () => {
  assert.equal(visible(utf8("a\r\n\t\0\\é")), "a\\r\\n\\t\\x00\\\\é");
  assert.equal(visible(utf8("\ufeff\u200b\u00a0")), "\\ufeff\\u200b\\u00a0");
  assert.equal(visible(new Uint8Array([0x61, 0xff, 0x5c])), "a\\xff\\\\");
  assert.equal(visible(utf8("abcdef"), 2), "ab… (4 more bytes)");
});

test("hmac: every algorithm agrees with node:crypto, also for an empty and a long key", async () => {
  for (const key of ["", "k", "k".repeat(300)]) {
    const hmac = new Hmac(utf8(key));
    for (const [algorithm, length] of Object.entries(DIGEST_LENGTH)) {
      const digest = await hmac.digest(algorithm, utf8("message"));
      assert.equal(digest.length, length);
      assert.equal(toHex(digest), createHmac(algorithm, key).update("message").digest("hex"));
    }
  }
});

test("json: numbers, key order and repeated keys survive a rewrite", () => {
  const source = '{ "b": 1.0, "a": 12345678901234567890, "a": [ ], "c": [1e3, {}, "x:,y"] }';
  const tokens = tokenize(source);
  assert.equal(print(tokens, LAYOUTS[0], ESCAPINGS[0]), '{"b":1.0,"a":12345678901234567890,"a":[],"c":[1e3,{},"x:,y"]}');
  assert.equal(tokenize("{bad"), undefined);
});

test("json: indented layouts print what JSON.stringify prints", () => {
  const value = { a: [1, { b: [] }], c: {}, d: "x" };
  const tokens = tokenize(JSON.stringify(value));
  for (const [i, indent] of [[2, 2], [3, 4], [4, "\t"]]) assert.equal(print(tokens, LAYOUTS[i], ESCAPINGS[0]), JSON.stringify(value, null, indent));
});

test("json: escapes of PHP and Go, and sorted keys", () => {
  const print1 = (text, label) => print(tokenize(text), LAYOUTS[0], ESCAPINGS.find((e) => e.label.includes(label)));
  assert.equal(print1('"é/"', "PHP"), '"\\u00e9\\/"');
  assert.equal(print1('"<&>"', "Go"), '"\\u003c\\u0026\\u003e"');
  assert.equal(JSON.stringify(sortKeys({ b: 1, a: [{ d: 1, c: null }] })), '{"a":[{"c":null,"d":1}],"b":1}');
});

test("address: an address keeps every character, and each variant is a different one", () => {
  const given = "https://user:pw@Example.com/a%2Fb/?q=it's";
  const list = addressVariants(given, [{ name: "host", value: "other.test:81" }]);
  const urls = list.map((v) => v.url);
  assert.equal(new Set(urls).size, urls.length);
  assert.ok(!urls.includes(given));
  for (const expected of ["http://user:pw@Example.com/a%2Fb/?q=it's", "https://user:pw@other.test:81/a%2Fb/?q=it's", "https://Example.com/a%2Fb/?q=it's", "https://user:pw@example.com/a%2Fb/?q=it's", "https://user:pw@Example.com:443/a%2Fb?q=it's"])
    assert.ok(urls.includes(expected), expected);
  const changes = list.map((v) => v.label.split(", ").length);
  assert.deepEqual(changes, [...changes].sort((a, b) => a - b), "fewest changes first");
  assert.deepEqual(addressVariants("not an address"), []);
  assert.ok(addressVariants("http://[::1]:8080/").some((v) => v.url === "http://[::1]/"), "an IPv6 host keeps its brackets");
});

test("address: form fields and the body hash", () => {
  assert.equal(joinFields([["b", "2"], ["a", "z"], ["a", "y"], ["a", "z"], ["B", ""]]), "Bayazb2");
  assert.equal(bodyHashIn("https://example.com/?a=1&bodySHA256=ff"), "ff");
  assert.equal(bodyHashIn("https://example.com/"), undefined);
  assert.equal(withBodyHash("https://example.com/a", "ff"), "https://example.com/a?bodySHA256=ff");
  assert.equal(withBodyHash("https://example.com/a?b=1", "ff"), "https://example.com/a?b=1&bodySHA256=ff");
  assert.ok(isForm(utf8("a=1"), "https://example.com/"));
  assert.ok(!isForm(utf8(' {"a":1}'), "https://example.com/"));
  assert.ok(!isForm(utf8("a=1"), "https://example.com/?bodySHA256=ff"));
  assert.ok(isForm(utf8("{=1"), "https://example.com/", "application/x-www-form-urlencoded"));
});

test("template: text inside a value is never read as a placeholder", () => {
  assert.deepEqual(fillTemplate("{id}.{timestamp}.{body}!", { id: "{body}{timestamp}", timestamp: "1" }), ["{body}{timestamp}.1.", "!"]);
  assert.equal(fillTemplate("{url}{body}", {}), undefined);
});

test("print: each answer about the signature your code calculated", async () => {
  const body = utf8("hi");
  const key = "made-up";
  const good = createHmac("sha256", key).update("hi").digest("hex");
  const text = async (signature, computed) => {
    const report = await explain({ scheme: "razorpay", secret: key, body, signature, computed });
    return printReport(report, body, false);
  };
  assert.match(await text(good, good), /It is right for this secret[\s\S]*look at how your code compares/);
  assert.match(await text("0".repeat(64), good), /So your calculation is fine/);
  assert.match(await text(good, "not a digest"), /cannot be read as a hex or base64 digest/);
  assert.match(await text(good, "1".repeat(64)), /No known mistake reproduces it/);
  assert.match(await text(good, Buffer.from(good, "hex").toString("base64")), /Found what reproduces it/);
});

test("listen: a body over the limit is refused and not saved, and a failed save answers 500", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "hookwhy-listen-"));
  const errors = t.mock.method(console, "error", () => {});
  const post = (server, size) =>
    new Promise((resolve, reject) => {
      let status;
      const req = request({ host: "127.0.0.1", port: server.address().port, method: "POST" }, (res) => {
        status = res.statusCode;
        res.resume();
        resolve(status);
      });
      // The server closes the connection while the rest is still being sent.
      req.on("error", (error) => (status ? undefined : reject(error)));
      req.end(Buffer.alloc(size));
    });
  const seen = [];
  const big = await listen({ port: 0, dir, onCapture: (c) => void seen.push(c) });
  const file = join(dir, "a-file");
  await writeFile(file, "");
  const broken = await listen({ port: 0, dir: file, onCapture: (c) => void seen.push(c) });
  try {
    assert.equal(await post(broken, 1), 500);
    assert.equal(errors.mock.callCount(), 1);
    assert.equal(await post(big, 3), 200);
    assert.equal(seen.length, 1);
    assert.equal(await post(big, MAX_BODY + 1).catch((e) => e.code), 413);
    assert.equal(seen.length, 1);
    assert.equal((await readdir(dir)).filter((f) => f.endsWith(".json")).length, 1);
  } finally {
    for (const server of [big, broken]) {
      server.close();
      server.closeAllConnections();
    }
    await rm(dir, { recursive: true, force: true });
  }
});
