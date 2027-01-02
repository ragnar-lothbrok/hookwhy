import assert from "node:assert/strict";
import { test } from "node:test";
import { build } from "esbuild";

// The seal draws with the browser's document. A small stand-in is enough to read what it drew.
class Node {
  constructor(tag) {
    this.tag = tag;
    this.attributes = {};
    this.children = [];
  }
  setAttribute(name, value) {
    this.attributes[name] = value;
  }
  append(...children) {
    this.children.push(...children);
  }
  all() {
    return [this, ...this.children.flatMap((c) => c.all())];
  }
}
globalThis.document = { createElementNS: (_, tag) => new Node(tag) };
const built = await build({ entryPoints: [new URL("../web/seal.ts", import.meta.url).pathname], bundle: true, format: "esm", write: false });
const { digestIn, seal } = await import(`data:text/javascript;base64,${Buffer.from(built.outputFiles[0].contents).toString("base64")}`);
const marks = (root, name) => root.all().filter((n) => n.attributes.class === name).map((n) => n.attributes.d);

test("digestIn reads hex and base64 digests out of a header", () => {
  const digest = Buffer.from(Array.from({ length: 32 }, (_, i) => i * 7));
  for (const header of [`t=1700000000,v1=${digest.toString("hex")}`, `sha256=${digest.toString("hex")}`, digest.toString("base64"), `v1,${digest.toString("base64")}`])
    assert.deepEqual(Buffer.from(digestIn(header)), digest, header);
  assert.equal(digestIn(digest.subarray(0, 20).toString("base64")).length, 20);
  for (const text of ["", "v1=abc", "t=1700000000"]) assert.equal(digestIn(text), undefined, text);
});

test("one mark is drawn for each byte, and the two rings differ when the digests do", () => {
  const sender = Uint8Array.from({ length: 32 }, (_, i) => i * 8);
  const yours = Uint8Array.from({ length: 32 }, (_, i) => 255 - i);
  const broken = seal("broken", "label", sender, yours);
  assert.equal(marks(broken, "mark")[0].match(/M/g).length, 32);
  assert.notEqual(marks(broken, "mark given")[0], marks(broken, "mark applied")[0]);
  const whole = seal("whole", "label", sender, sender);
  assert.equal(marks(whole, "mark given")[0], marks(whole, "mark applied")[0]);
  assert.equal(whole.attributes["aria-label"], "label");
});

test("each state has its own shape", () => {
  const digest = new Uint8Array(32).fill(9);
  const count = (state, tag) => seal(state, "x", digest, digest).all().filter((n) => n.tag === tag).length;
  assert.equal(count("whole", "clipPath"), 0);
  assert.equal(count("broken", "clipPath"), 2);
  assert.equal(count("lost", "clipPath"), 3);
  assert.equal(marks(seal("aged", "x", digest, digest), "hairline").length, 1);
  assert.equal(marks(seal("none", "x"), "wax").length, 0);
});
