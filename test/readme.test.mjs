import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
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
