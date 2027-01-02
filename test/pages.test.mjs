import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { readdir, readFile } from "node:fs/promises";
import { test } from "node:test";
import * as core from "../dist/core/index.js";

// What search engines, link previews and the theme switch need, on every published page.
const ROOT = "https://ragnar-lothbrok.github.io/hookwhy/";
const site = new URL("../site/", import.meta.url);
const read = (name) => readFile(new URL(name, site), "utf8");
const files = ["index.html", ...(await readdir(new URL("docs/", site))).filter((f) => f.endsWith(".html")).map((f) => `docs/${f}`)];
const pages = await Promise.all(files.map(async (file) => ({ file, html: await read(file), url: ROOT + file.replace(/index\.html$/, "") })));
const one = (html, pattern) => {
  const found = [...html.matchAll(pattern)];
  assert.equal(found.length, 1, `exactly one ${pattern}`);
  return found[0][1];
};
const meta = (html, name) => one(html, new RegExp(`<meta (?:name|property)="${name}" content="([^"]*)"`, "g"));

test("every page has its own title, description, address and preview", () => {
  assert.equal(pages.length, 5);
  for (const { file, html, url } of pages) {
    const title = one(html, /<title>([^<]*)<\/title>/g);
    const description = meta(html, "description");
    assert.ok(title.length <= 60, `${file}: ${title.length}`);
    assert.match(title, /webhook/i, file);
    assert.ok(description.length >= 120 && description.length <= 155, `${file}: ${description.length}`);
    assert.equal(one(html, /<link rel="canonical" href="([^"]*)"/g), url);
    assert.equal(meta(html, "og:url"), url);
    assert.equal(meta(html, "og:title"), title);
    assert.equal(meta(html, "og:description"), description);
    assert.equal(meta(html, "og:image"), `${ROOT}preview.png`);
    assert.ok(meta(html, "og:image:alt"));
    assert.equal(meta(html, "twitter:card"), "summary_large_image");
    assert.match(html, /<html lang="en">/);
  }
  for (const pick of [(p) => one(p.html, /<title>([^<]*)</g), (p) => meta(p.html, "description")]) assert.equal(new Set(pages.map(pick)).size, pages.length);
});

test("headings start at one h1 and skip no level", () => {
  for (const { file, html } of pages) {
    const levels = [...html.replace(/<script[\s\S]*?<\/script>/g, "").matchAll(/<h([1-6])/g)].map((m) => Number(m[1]));
    assert.equal(levels[0], 1, file);
    assert.equal(levels.filter((l) => l === 1).length, 1, file);
    levels.forEach((level, i) => assert.ok(i === 0 || level <= levels[i - 1] + 1, `${file}: h${level} after h${levels[i - 1]}`));
  }
});

test("the preview picture is a 1200 by 630 PNG", async () => {
  const png = await readFile(new URL("preview.png", site));
  assert.equal(png.subarray(1, 4).toString("latin1"), "PNG");
  assert.deepEqual([png.readUInt32BE(16), png.readUInt32BE(20)], [1200, 630]);
  assert.ok(existsSync(new URL("icon.svg", site)));
});

test("the sitemap lists the published pages and robots.txt points to it", async () => {
  const listed = [...(await read("sitemap.xml")).matchAll(/<loc>([^<]*)<\/loc>/g)].map((m) => m[1]);
  assert.deepEqual(listed.sort(), pages.map((p) => p.url).sort());
  assert.match(await read("robots.txt"), new RegExp(`^User-agent: \\*\\nAllow: /\\nSitemap: ${ROOT}sitemap\\.xml\\n$`));
});

test("the structured facts are valid and claim nothing that cannot be shown", () => {
  const facts = JSON.parse(one(pages[0].html, /<script type="application\/ld\+json">([\s\S]*?)<\/script>/g));
  assert.equal(facts["@type"], "WebApplication");
  assert.equal(facts.url, ROOT);
  assert.equal(facts.description, meta(pages[0].html, "description"));
  assert.equal(facts.offers.price, "0");
  for (const key of ["aggregateRating", "review", "interactionStatistic"]) assert.ok(!(key in facts), key);
});

test("the tool page says in plain text what it does and names every sender", () => {
  const text = pages[0].html.replace(/<(script|style)[\s\S]*?<\/\1>/g, "").replace(/<[^>]+>/g, " ");
  for (const scheme of Object.values(core.SCHEMES)) assert.ok(text.includes(scheme.name), scheme.name);
  for (const heading of ["How to find the cause", "Questions people ask", "Is it safe to paste my webhook secret here?"]) assert.ok(text.includes(heading), heading);
});

test("every page has the theme switch, and it works without a script", async () => {
  for (const { file, html } of pages) {
    const ids = [...html.matchAll(/<input type="radio" name="theme" id="(theme-\w+)"/g)].map((m) => m[1]);
    assert.deepEqual(ids, ["theme-auto", "theme-light", "theme-dark"], file);
    assert.match(html, /id="theme-auto"[^>]* checked>/, file);
  }
  const theme = await read("docs/theme.css");
  assert.match(theme, /:root:has\(#theme-light:checked\)\{color-scheme:light\}/);
  assert.match(theme, /:root:has\(#theme-dark:checked\)\{color-scheme:dark\}/);
  assert.match(theme, /prefers-reduced-motion:reduce\)\{:root\{--quick:0s\}/);
  // Everything else takes its colours from here.
  for (const name of ["../docs/style.css", "../web/style.css"]) {
    const css = await readFile(new URL(name, import.meta.url), "utf8");
    assert.deepEqual([...new Set(css.match(/#[0-9a-f]{3,8}\b/gi) ?? [])], [], name);
  }
});

test("text colours have enough contrast on every surface in both themes", async () => {
  const theme = await read("docs/theme.css");
  const colour = (name, dark) => {
    const pair = new RegExp(`--${name}:(?:light-dark\\((#[0-9a-f]{6}),(#[0-9a-f]{6})\\)|(#[0-9a-f]{6}))`).exec(theme);
    return pair[3] ?? pair[dark ? 2 : 1];
  };
  const light = (hex) => {
    const [r, g, b] = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  };
  const contrast = (a, b) => (Math.max(light(a), light(b)) + 0.05) / (Math.min(light(a), light(b)) + 0.05);
  for (const dark of [false, true]) {
    for (const surface of ["desk", "desk-line", "sheet", "well"]) {
      for (const text of ["ink", "soft", "wax-text", "good"]) assert.ok(contrast(colour(text, dark), colour(surface, dark)) >= 4.5, `${text} on ${surface}, dark ${dark}`);
      for (const edge of ["edge", "brass"]) assert.ok(contrast(colour(edge, dark), colour(surface, dark)) >= 3, `${edge} on ${surface}, dark ${dark}`);
    }
    for (const wax of ["wax", "wax-deep"]) assert.ok(contrast(colour("on-wax", dark), colour(wax, dark)) >= 4.5, `on ${wax}`);
    assert.ok(contrast(colour("ink", dark), colour("brass-lit", dark)) >= 4.5);
  }
});
