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
