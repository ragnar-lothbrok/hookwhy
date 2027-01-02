// Builds one self-contained HTML file. The security policy allows only this exact
// script and style, by hash, so the page cannot load or send anything.
import { createHash } from "node:crypto";
import { cp, mkdir, readdir, readFile, rm, writeFile } from "node:fs/promises";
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

// The words search engines and link previews show. The documents in docs/ carry their own.
const URL_ROOT = "https://ragnar-lothbrok.github.io/hookwhy/";
const TITLE = "Webhook signature does not match? Find out why · hookwhy";
const DESCRIPTION = "Paste a failing Stripe, GitHub, Shopify, Slack or Twilio webhook and see why its signature does not match. Free, private, runs in your browser.";
const facts = {
  "@context": "https://schema.org",
  "@type": "WebApplication",
  name: "hookwhy",
  url: URL_ROOT,
  description: DESCRIPTION,
  applicationCategory: "DeveloperApplication",
  operatingSystem: "Any",
  browserRequirements: "Needs JavaScript and Web Crypto",
  isAccessibleForFree: true,
  license: "https://opensource.org/license/mit",
  offers: { "@type": "Offer", price: "0", priceCurrency: "USD" },
};
const icon = (await readFile("web/icon.svg", "utf8")).trim();

const html = (await readFile("web/index.html", "utf8"))
  .replaceAll("%TITLE%", () => TITLE)
  .replaceAll("%DESCRIPTION%", () => DESCRIPTION)
  .replaceAll("%URL%", () => URL_ROOT)
  .replace("%ICON%", () => `data:image/svg+xml,${encodeURIComponent(icon)}`)
  // A block of data, not a script: browsers never run it, so the security policy stays as it is.
  .replace("%FACTS%", () => JSON.stringify(facts).replace(/</g, "\\u003c"))
  .replace("%CSP%", () => csp)
  .replace("%STYLE%", () => style)
  .replace("%SCRIPT%", () => script);
await mkdir("site", { recursive: true });
await writeFile("site/index.html", html);
await writeFile("site/.nojekyll", "");
// The reference pages are plain files. They are served next to the tool, under /docs/.
await rm("site/docs", { recursive: true, force: true });
await cp("docs", "site/docs", { recursive: true });
await cp("web/preview.png", "site/preview.png");
await cp("web/icon.svg", "site/icon.svg");
const pages = ["", ...(await readdir("docs")).filter((f) => f.endsWith(".html")).sort().map((f) => `docs/${f === "index.html" ? "" : f}`)];
await writeFile("site/sitemap.xml", `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${pages.map((p) => `<url><loc>${URL_ROOT}${p}</loc></url>`).join("\n")}\n</urlset>\n`);
await writeFile("site/robots.txt", `User-agent: *\nAllow: /\nSitemap: ${URL_ROOT}sitemap.xml\n`);
console.log(`site/index.html ${(html.length / 1024).toFixed(1)} KB`);
