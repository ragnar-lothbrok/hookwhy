import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { test } from "node:test";

const html = await readFile(new URL("../site/index.html", import.meta.url), "utf8");
const csp = /http-equiv="Content-Security-Policy" content="([^"]+)"/.exec(html)[1];
const between = (open, close) => html.slice(html.indexOf(open) + open.length, html.lastIndexOf(close));
const script = between("<script>", "</script>");
const style = between("<style>", "</style>");
const hash = (text) => createHash("sha256").update(text).digest("base64");

test("the security policy allows this script and style only, and no requests", () => {
  assert.match(csp, /default-src 'none'/);
  assert.match(csp, /connect-src 'none'/);
  assert.match(csp, /form-action 'none'/);
  assert.ok(csp.includes(`script-src 'sha256-${hash(script)}';`));
  assert.ok(csp.includes(`style-src 'sha256-${hash(style)}';`));
  assert.doesNotMatch(csp, /unsafe|\*|https?:|'self'/);
  assert.ok(html.indexOf("Content-Security-Policy") < html.indexOf("<style>"));
});

test("the page loads nothing and stores nothing", () => {
  assert.doesNotMatch(html, /<(?:script|img|iframe|link)[^>]+(?:src|href)="(?!data:)/);
  assert.doesNotMatch(html, /<form|\son\w+="|%(?:CSP|STYLE|SCRIPT)%/);
  assert.doesNotMatch(script, /localStorage|sessionStorage|indexedDB|document\.cookie|fetch\(|XMLHttpRequest|sendBeacon|WebSocket|EventSource|innerHTML|history\.|location\.(?:hash|href|search)/);
});

test("the page has the two-secret field, the capture loader and the body comparison, and clears them on leaving", async () => {
  for (const id of ["other-secret", "capture", "message-id", "url", "sent", "received", "compare-go", "compare-result"]) assert.ok(html.includes(`id="${id}"`), id);
  assert.match(html, /<textarea id="other-secret" class="masked"/);
  const source = await readFile(new URL("../web/app.ts", import.meta.url), "utf8");
  const leaving = source.slice(source.indexOf('addEventListener("pagehide"'));
  assert.match(leaving, /for \(const field of \[secret, signature, body, computed, otherSecret, sent, received\]\) field\.value = ""/);
  for (const cleared of ["messageId.value", "capture.value", "timestamp.value", "address.value"]) assert.ok(leaving.includes(`${cleared} = ""`), cleared);
  // A loaded capture never fills the secret, and nothing is read from a file except through the two file inputs.
  const loader = source.slice(source.indexOf("async function loadCaptureFile"), source.indexOf("function runCompare"));
  assert.doesNotMatch(loader, /secret\.value|otherSecret\.value/);
  assert.equal(html.match(/type="file"/g).length, 2);
});
