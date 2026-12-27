// Builds one self-contained HTML file. The security policy allows only this exact
// script and style, by hash, so the page cannot load or send anything.
import { createHash } from "node:crypto";
import { cp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { build } from "esbuild";

const bundle = async (entry) => {
  const out = await build({ entryPoints: [entry], bundle: true, minify: true, write: false, format: "iife", target: "es2022", charset: "utf8" });
  return out.outputFiles[0].text.trim();
};
const script = (await bundle("web/app.ts")).replace(/<\/script/gi, "<\\/script").replace(/<!--/g, "<\\!--");
const style = await bundle("web/style.css");
const hash = (text) => `'sha256-${createHash("sha256").update(text).digest("base64")}'`;

const csp = [
  "default-src 'none'",
  `script-src ${hash(script)}`,
  `style-src ${hash(style)}`,
  "img-src data:",
  "connect-src 'none'",
  "form-action 'none'",
  "base-uri 'none'",
  "require-trusted-types-for 'script'",
  "trusted-types 'none'",
].join("; ");

const html = (await readFile("web/index.html", "utf8"))
  .replace("%CSP%", () => csp)
  .replace("%STYLE%", () => style)
  .replace("%SCRIPT%", () => script);
await mkdir("site", { recursive: true });
await writeFile("site/index.html", html);
await writeFile("site/.nojekyll", "");
// The reference pages are plain files. They are served next to the tool, under /docs/.
await rm("site/docs", { recursive: true, force: true });
await cp("docs", "site/docs", { recursive: true });
console.log(`site/index.html ${(html.length / 1024).toFixed(1)} KB`);
