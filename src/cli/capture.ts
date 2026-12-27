import { randomBytes } from "node:crypto";
import { mkdir, readdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";

/** One saved request. The body is base64 so that every byte survives. */
export interface Capture {
  version: 1;
  id: string;
  receivedAt: string;
  method: string;
  path: string;
  /** Name and value pairs in the order and case they arrived. */
  headers: [string, string][];
  bodyBase64: string;
}

export async function saveCapture(dir: string, request: Omit<Capture, "version" | "id" | "receivedAt">): Promise<Capture> {
  const now = new Date();
  const id = `${now.toISOString().replace(/[-:]/g, "").replace(/\.\d+Z$/, "Z")}-${randomBytes(3).toString("hex")}`;
  const capture: Capture = { version: 1, id, receivedAt: now.toISOString(), ...request };
  await mkdir(dir, { recursive: true, mode: 0o700 });
  // Webhooks can hold personal data, so only the current user may read them.
  await writeFile(join(dir, `${id}.json`), `${JSON.stringify(capture, null, 2)}\n`, { mode: 0o600, flag: "wx" });
  return capture;
}

/** Accepts a file path, an id, or "latest". */
export async function loadCapture(dir: string, name: string): Promise<Capture> {
  let file = name;
  if (name === "latest") {
    const files = (await readdir(dir).catch(() => [])).filter((f) => /^\d{8}T\d{6}Z-[0-9a-f]{6}\.json$/.test(f)).sort();
    if (!files.length) throw new Error(`There are no captures in ${dir}. Run "hookwhy listen" first.`);
    // Ids only have whole seconds, so compare the full time for the newest ones.
    const last = files.at(-1)!.slice(0, 16);
    const newest = await Promise.all(files.filter((f) => f.startsWith(last)).map((f) => read(join(dir, f))));
    return newest.reduce((a, b) => (a.receivedAt > b.receivedAt ? a : b));
  }
  if (/^\d{8}T\d{6}Z-[0-9a-f]{6}$/.test(name)) file = join(dir, `${name}.json`);
  return read(file);
}

/** Every capture in the folder, oldest first. Files that are not captures are left out. */
export async function listCaptures(dir: string): Promise<Capture[]> {
  const files = (await readdir(dir).catch(() => [])).filter((f) => /^\d{8}T\d{6}Z-[0-9a-f]{6}\.json$/.test(f));
  const all = await Promise.all(files.map((f) => read(join(dir, f)).catch(() => undefined)));
  return all.filter((c): c is Capture => c !== undefined).sort((a, b) => (a.receivedAt < b.receivedAt ? -1 : a.receivedAt > b.receivedAt ? 1 : a.id < b.id ? -1 : 1));
}

async function read(file: string): Promise<Capture> {
  let value: Capture;
  try {
    value = JSON.parse(await readFile(file, "utf8")) as Capture;
  } catch (error) {
    throw new Error(`Cannot read the capture ${file}: ${(error as Error).message}`);
  }
  if (value?.version !== 1 || !Array.isArray(value.headers) || typeof value.bodyBase64 !== "string" || typeof value.id !== "string" || typeof value.receivedAt !== "string")
    throw new Error(`${file} is not a hookwhy capture.`);
  return value;
}

export const headerMap = (capture: Capture): Record<string, string> =>
  Object.fromEntries([...capture.headers].reverse().map(([k, v]) => [k.toLowerCase(), v]));
