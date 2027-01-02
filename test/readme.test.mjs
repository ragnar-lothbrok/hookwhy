import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

// Keeps the README and the tool in step.
const readme = await readFile(new URL("../README.md", import.meta.url), "utf8");
const MAIN = new URL("../dist/cli/main.js", import.meta.url).pathname;
const source = await readFile(new URL("../src/cli/main.ts", import.meta.url), "utf8");
const help = execFileSync(process.execPath, [MAIN, "--help"], { encoding: "utf8" });
const section = (title) => readme.split(`${title}\n`)[1].split(/\n##+ /)[0];
const block = (title, language) => new RegExp("```" + language + "\\n([\\s\\S]*?)```").exec(section(title))[1];

test("every option is in the README and in --help, and none is made up", () => {
  const options = /options: \{([\s\S]*?)\n    \},/.exec(source)[1];
  const real = new Set([...options.matchAll(/(?:^|[\s,])"?([a-z][a-z-]*)"?: (?:text|flag|\{)/g)].map((m) => `--${m[1]}`));
  assert.ok(real.size > 25);
  const tables = readme.slice(readme.indexOf("## Options"), readme.indexOf("## Exit codes"));
  for (const option of real) {
    assert.ok(tables.includes(`${option} `) || tables.includes(`${option}\``), `${option} in the README`);
    if (option !== "--help" && option !== "--version") assert.ok(help.includes(option), `${option} in --help`);
  }
  for (const [option] of `${tables}${help}`.matchAll(/--[a-z][a-z-]+/g)) assert.ok(real.has(option), `${option} exists`);
});

test("the generic example gives the answer the README says", async () => {
  const dir = await mkdtemp(join(tmpdir(), "hookwhy-readme-"));
  try {
    const script = `hookwhy() { "${process.execPath}" "${MAIN}" "$@"; }\n${block("### Check a sender that is not listed", "bash")}`;
    const r = spawnSync("bash", ["-c", script], { cwd: dir, encoding: "utf8" });
    assert.equal(r.status, 1, r.stderr);
    assert.match(r.stdout, /Reproduced with: the trailing newline removed\n/);
    assert.equal(r.stdout.match(/Reproduced with/g).length, 1);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("the module example gives the answer the README says", () => {
  // Node resolves the package's own name through its exports.
  const cwd = new URL("..", import.meta.url).pathname;
  const out = execFileSync(process.execPath, ["--input-type=module", "-e", block("## Use it from code", "js")], { cwd, encoding: "utf8" });
  assert.equal(out, "explained\nthe trailing newline removed\n");
});

test("the two-secret and compare examples print what the README shows", async () => {
  const { writeFile } = await import("node:fs/promises");
  const dir = await mkdtemp(join(tmpdir(), "hookwhy-readme-"));
  // The block with no language after a heading is the output the README shows.
  const shown = (title) => [...section(title).matchAll(/```(\w*)\n([\s\S]*?)```/g)].find((m) => m[1] === "")[2].split("\n").filter((line) => line.trim());
  const run = (command, env) => spawnSync("bash", ["-c", `hookwhy() { "${process.execPath}" "${MAIN}" "$@"; }\n${command}`], { cwd: dir, encoding: "utf8", env: { ...process.env, ...env } });
  try {
    await writeFile(join(dir, "body.txt"), "Hello, World!");
    const rotated = run(block("### The secret was changed, and I have both", "bash"), { NEW_SECRET: "a-new-made-up-secret", OLD_SECRET: "It's a Secret to Everybody" });
    assert.equal(rotated.status, 1, rotated.stderr);
    const lines = shown("### The secret was changed, and I have both");
    assert.ok(lines.length >= 4);
    for (const line of lines) assert.ok(rotated.stdout.includes(line), line);

    await writeFile(join(dir, "sent.txt"), "Hello, World!");
    await writeFile(join(dir, "received.txt"), "Hello, World!\n");
    const compared = run(block("### See how two copies of a body differ", "bash"));
    assert.equal(compared.status, 1, compared.stderr);
    const expected = shown("### See how two copies of a body differ");
    assert.ok(expected.length >= 8);
    for (const line of expected) assert.ok(compared.stdout.includes(line), line);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("the Twilio example prints what the README shows", async () => {
  const dir = await mkdtemp(join(tmpdir(), "hookwhy-readme-"));
  const title = "### Check a sender that signs the address, such as Twilio";
  try {
    const r = spawnSync("bash", ["-c", `hookwhy() { "${process.execPath}" "${MAIN}" "$@"; }\n${block(title, "bash")}`], { cwd: dir, encoding: "utf8" });
    assert.equal(r.status, 1, r.stderr);
    const shown = [...section(title).matchAll(/```(\w*)\n([\s\S]*?)```/g)].find((m) => m[1] === "")[2].split("\n").filter((line) => line.trim());
    assert.equal(shown.length, 3);
    for (const line of shown) assert.ok(r.stdout.includes(line), line);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("links inside the README lead to a heading, and linked files exist", () => {
  const slug = (h) => h.toLowerCase().replace(/[`,.:()]/g, "").trim().replace(/ /g, "-");
  const prose = readme.replace(/```[\s\S]*?```/g, "");
  const headings = new Set([...prose.matchAll(/^##+ (.+)$/gm)].map((m) => slug(m[1])));
  const links = [...prose.matchAll(/\]\(([^)\s]+)\)/g)].map((m) => m[1]).filter((l) => !l.startsWith("http"));
  assert.ok(links.length > 20);
  for (const link of links) assert.ok(link.startsWith("#") ? headings.has(link.slice(1)) : existsSync(new URL(`../${link}`, import.meta.url)), link);
});

test("the README names every scheme, and the decisions it made for the owner", async () => {
  const { SCHEMES } = await import("../dist/core/index.js");
  const table = section("## Supported schemes");
  for (const scheme of Object.values(SCHEMES)) {
    assert.ok(readme.includes(`\`${scheme.id}\``), scheme.id);
    if (scheme.id === "generic") continue;
    assert.ok(table.toLowerCase().includes(`\`${scheme.signatureHeader}\``), scheme.signatureHeader);
    assert.ok(table.replaceAll("\\|", "|").includes(`\`${scheme.template}\``), `${scheme.id} template`);
    for (const doc of scheme.docs.slice(0, 1)) assert.ok(table.includes(doc.url), doc.url);
  }
  assert.match(readme, /\n## Decisions made for the owner to confirm\n/);
  assert.match(section("## Decisions made for the owner to confirm"), /Paddle's time window \| 5 seconds/);
  assert.equal(SCHEMES.paddle.toleranceSeconds, 5);
});
