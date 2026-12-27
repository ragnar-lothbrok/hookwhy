import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { readdir, readFile } from "node:fs/promises";
import { test } from "node:test";
import * as core from "../dist/core/index.js";

// Fails when the reference pages in docs/ and the code drift apart.
const dir = new URL("../docs/", import.meta.url);
const read = (name) => readFile(new URL(name, dir), "utf8");
const pages = (await readdir(dir)).filter((f) => f.endsWith(".html"));
const html = Object.fromEntries(await Promise.all(pages.map(async (p) => [p, await read(p)])));
const decode = (s) => s.replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&#x27;/g, "'").replace(/&amp;/g, "&");
const text = (page) => decode(html[page].replace(/<[^>]+>/g, " "));
const codes = (page) => new Set([...html[page].matchAll(/<td><code>([^<]+)<\/code>/g)].map((m) => m[1].replace(/&quot;/g, '"')));
const MAIN = new URL("../dist/cli/main.js", import.meta.url).pathname;

test("the pages load nothing from outside and their links work", () => {
  assert.deepEqual(pages.sort(), ["cli.html", "formats.html", "index.html", "library.html"]);
  for (const [name, page] of Object.entries(html)) {
    assert.doesNotMatch(page, /<script|<iframe|<img|<form|\son\w+=|style=|@import|url\(/i, name);
    assert.match(page, /Content-Security-Policy" content="default-src 'none'; style-src 'self';/, name);
    assert.deepEqual([...page.matchAll(/<link[^>]+href="([^"]+)"/g)].map((m) => m[1]), ["style.css"], name);
    for (const [, href] of page.matchAll(/<a href="([^"]+)"/g)) {
      if (href === "../" || href.startsWith("https://")) continue;
      const [file, anchor] = href.split("#");
      assert.ok(existsSync(new URL(file, dir)), `${name}: ${href}`);
      if (anchor) assert.ok(html[file].includes(`id="${anchor}"`), `${name}: ${href}`);
    }
  }
});

test("the command line page lists every option and exit code, and none that is made up", async () => {
  const source = await readFile(new URL("../src/cli/main.ts", import.meta.url), "utf8");
  const options = /options: \{([\s\S]*?)\n    \},/.exec(source)[1];
  const real = new Set([...options.matchAll(/(?:^|[\s,])"?([a-z][a-z-]*)"?: (?:text|flag|\{)/g)].map((m) => `--${m[1]}`));
  const page = text("cli.html");
  const listed = new Set([...codes("cli.html")].flatMap((c) => c.match(/--[a-z][a-z-]+/g) ?? []));
  for (const option of real) assert.ok(listed.has(option), `${option} has a row`);
  for (const [option] of page.matchAll(/--[a-z][a-z-]+/g)) assert.ok(real.has(option), `${option} exists`);
  for (const framework of Object.keys(core.FRAMEWORKS)) assert.ok(page.includes(framework), framework);
  for (const scheme of Object.keys(core.SCHEMES)) assert.ok(page.includes(scheme), scheme);
  assert.match(page, /3\s+Cannot check/);
});

test("the overview lists every scheme as the code defines it", () => {
  const page = text("index.html").toLowerCase();
  for (const scheme of Object.values(core.SCHEMES)) {
    assert.ok(page.includes(scheme.name.toLowerCase()), scheme.name);
    assert.ok(page.includes(scheme.signatureHeader), scheme.signatureHeader);
    assert.ok(page.includes(scheme.template), scheme.template);
    if (scheme.timestampHeader) assert.ok(page.includes(scheme.timestampHeader), scheme.timestampHeader);
  }
});

test("the formats page matches a real capture, a real report and the list of causes", async () => {
  const fields = codes("formats.html");
  const { saveCapture } = await import("../dist/cli/capture.js");
  const { mkdtemp, rm, writeFile } = await import("node:fs/promises");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const tmp = await mkdtemp(join(tmpdir(), "hookwhy-docs-"));
  try {
    const capture = await saveCapture(tmp, { method: "POST", path: "/", headers: [], bodyBase64: "" });
    for (const key of Object.keys(capture)) assert.ok(fields.has(key), `capture field ${key}`);
    const example = JSON.parse(decode(/<pre><code>(\{\s+&quot;version[\s\S]*?)<\/code>/.exec(html["formats.html"])[1]));
    assert.deepEqual(Object.keys(example), Object.keys(capture));
    assert.match(example.id, /^\d{8}T\d{6}Z-[0-9a-f]{6}$/);

    // One run that fills in every optional part of the report.
    await writeFile(join(tmp, "body"), "Hello, World!\n");
    const run = (args) => {
      try {
        return execFileSync(process.execPath, [MAIN, "verify", "--body-file", join(tmp, "body"), "--secret", "It's a Secret to Everybody", "--json", ...args], { encoding: "utf8" });
      } catch (error) {
        return error.stdout;
      }
    };
    const header = "X-Hub-Signature-256: sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17";
    const explained = JSON.parse(run(["-H", header, "--computed", "abc", "--fix", "flask"]));
    const unreadable = JSON.parse(run(["--scheme", "github", "--signature", "sha256=abc"]));
    for (const report of [explained, unreadable]) for (const key of Object.keys(report)) assert.ok(fields.has(key), `report field ${key}`);
    const page = text("formats.html");
    for (const key of [...Object.keys(explained.explanation), ...Object.keys(explained.explanation.causes[0]), ...Object.keys(explained.expected), ...Object.keys(explained.tried), ...Object.keys(explained.fix)])
      assert.ok(page.includes(key), `nested field ${key}`);
    for (const status of [explained.status, unreadable.status, explained.computed.status, "valid", "outside-tolerance", "unexplained", "same"]) assert.ok(page.includes(status), status);
  } finally {
    await rm(tmp, { recursive: true, force: true });
  }

  const advice = await readFile(new URL("../src/core/advice.ts", import.meta.url), "utf8");
  const ids = [...advice.matchAll(/case "([a-z-]+)":/g)].map((m) => m[1]);
  assert.equal(ids.length, 18);
  const section = html["formats.html"].split('id="causes"')[1];
  assert.deepEqual([...section.matchAll(/<td><code>([a-z-]+)<\/code>/g)].map((m) => m[1]).sort(), ids.sort());
});

test("the module page names every export and its example works", () => {
  const page = text("library.html");
  for (const name of Object.keys(core)) assert.ok(page.includes(name), `export ${name}`);
  // The first cell of each row holds the export names.
  const firstCells = [...html["library.html"].split('id="others"')[1].matchAll(/<tr><td>(.*?)<\/td>/g)].map((m) => m[1]).join(" ");
  const named = [...firstCells.matchAll(/<code>([A-Za-z0-9]+)/g)].map((m) => m[1]);
  assert.ok(named.length >= 10);
  for (const name of named) assert.ok(name in core, `${name} is exported`);
  const example = decode(/<pre><code>(import \{ explain[\s\S]*?)<\/code>/.exec(html["library.html"])[1]);
  const script = example.replace(/^report\.([\w.[\]]+);.*$/gm, "console.log(report.$1);");
  const cwd = new URL("..", import.meta.url).pathname;
  assert.equal(execFileSync(process.execPath, ["--input-type=module", "-e", script], { cwd, encoding: "utf8" }), "explained\nthe trailing newline removed\n");
});
