import { type Bytes, latin1ToString, stringToLatin1, utf8 } from "./bytes.js";

/** A request read out of text: a curl command, a raw HTTP request, or header lines alone. */
export interface ParsedRequest {
  method?: string;
  /** The full address, when the text has one. */
  url?: string;
  /** The path and query string of a raw request. */
  path?: string;
  /** Names in lower case. */
  headers: Record<string, string>;
  /** Left out when the text holds headers only. */
  body?: Bytes;
  notes: string[];
}

/** Takes bytes, not text, so that the body keeps every byte it has. */
export function parseRequest(input: Bytes): ParsedRequest {
  const text = latin1ToString(input);
  const start = text.replace(/^\s+/, "");
  if (!start) throw new Error("The request is empty.");
  return /^(\$\s*)?curl\s/.test(start) ? fromCurl(new TextDecoder().decode(input).replace(/^\s*(\$\s*)?/, "")) : fromHttp(start);
}

function fromHttp(text: string): ParsedRequest {
  const out: ParsedRequest = { headers: {}, notes: [] };
  const gap = /\r?\n\r?\n/.exec(text);
  const lines = (gap ? text.slice(0, gap.index) : text).split(/\r?\n/);
  const first = /^([A-Z]+) +(\S+)(?: +HTTP\/[\d.]+)?\s*$/.exec(lines[0]!);
  if (first) {
    lines.shift();
    out.method = first[1]!;
    if (/^https?:\/\//i.test(first[2]!)) out.url = first[2]!;
    else out.path = first[2]!;
  }
  for (const line of lines) {
    if (!line.trim()) continue;
    const at = line.indexOf(":");
    if (at < 1 || !/^[\w!#$%&'*+.^`|~-]+$/.test(line.slice(0, at).trim())) throw new Error(`This line is not a header: ${shorten(line)}. Paste a curl command, a raw HTTP request, or lines such as "Name: value".`);
    // Header text arrives as bytes. Most tools mean UTF-8 by them.
    const value = new TextDecoder().decode(stringToLatin1(line.slice(at + 1).trim()));
    const name = line.slice(0, at).trim().toLowerCase();
    out.headers[name] ??= value;
  }
  if (!Object.keys(out.headers).length) throw new Error("There are no headers in this request.");
  if (gap) out.body = stringToLatin1(text.slice(gap.index + gap[0].length))!;
  if (/chunked/i.test(out.headers["transfer-encoding"] ?? "") && /^[0-9a-f]+\r?\n/i.test(gap ? text.slice(gap.index + gap[0].length) : "")) {
    out.body = undefined;
    out.notes.push("The body is written in chunks, as it was on the network. Those are not the bytes that were signed, so the body was left out. Give it on its own.");
  }
  const length = Number(out.headers["content-length"]);
  if (out.body && Number.isInteger(length) && length !== out.body.length && out.headers["content-length"])
    out.notes.push(`The Content-Length header says ${length} bytes, but the body here has ${out.body.length}. Copying can add or lose bytes, such as a newline at the end.`);
  return out;
}

const shorten = (text: string) => (text.length > 40 ? `${text.slice(0, 40)}…` : text);

const DATA = new Set(["-d", "--data", "--data-ascii", "--data-raw", "--data-binary", "--json"]);
/** Options of curl that take a value and do not matter here. */
const SKIP = new Set(["-o", "--output", "-u", "--user", "-x", "--proxy", "-m", "--max-time", "--connect-timeout", "--retry", "-b", "--cookie", "-c", "--cookie-jar", "-e", "--referer", "-w", "--write-out", "--cacert", "--cert", "--key", "--resolve", "-T", "--upload-file"]);

function fromCurl(text: string): ParsedRequest {
  const out: ParsedRequest = { headers: {}, notes: [] };
  const data: string[] = [];
  const words = shellWords(text).slice(1);
  for (let i = 0; i < words.length; i++) {
    let word = words[i]!;
    let value: string | undefined;
    const joined = /^(--[a-z-]+)=([\s\S]*)$/.exec(word) ?? /^(-[HXdA])([\s\S]+)$/.exec(word);
    if (joined) [word, value] = [joined[1]!, joined[2]!];
    const next = () => value ?? words[++i] ?? "";
    if (word === "-H" || word === "--header") {
      const line = next();
      const at = line.indexOf(":");
      if (at > 0) out.headers[line.slice(0, at).trim().toLowerCase()] = line.slice(at + 1).trim();
    } else if (word === "-X" || word === "--request") out.method = next();
    else if (word === "--url") out.url = next();
    else if (word === "-A" || word === "--user-agent") out.headers["user-agent"] = next();
    else if (word === "-F" || word === "--form" || word === "--data-urlencode") throw new Error(`hookwhy cannot rebuild the body that curl makes from ${word}. Give the raw body on its own.`);
    else if (DATA.has(word)) {
      const part = next();
      if (part.startsWith("@") && word !== "--data-raw") throw new Error(`This curl command reads the body from the file ${part.slice(1) || "given"}. Give that file as the body, and the headers on their own.`);
      if (word === "--json") out.headers["content-type"] ??= "application/json";
      data.push(part);
    } else if (SKIP.has(word)) next();
    else if (!word.startsWith("-") && word && !out.url) out.url = word;
  }
  if (out.url && !/^[a-z]+:\/\//i.test(out.url)) out.url = `http://${out.url}`;
  out.method ??= data.length ? "POST" : "GET";
  if (data.length) {
    out.body = utf8(data.join("&"));
    out.headers["content-type"] ??= "application/x-www-form-urlencoded";
  }
  return out;
}

const ESCAPE: Record<string, string> = { n: "\n", r: "\r", t: "\t", a: "\x07", b: "\b", f: "\f", v: "\v", e: "\x1b", "0": "\0" };

/** Splits a command the way a POSIX shell does, with the $'...' form that browsers write. Nothing is expanded or run. */
function shellWords(text: string): string[] {
  const out: string[] = [];
  let word = "";
  let open = false;
  for (let i = 0; i < text.length; ) {
    const c = text[i]!;
    if (c === "'" || (c === "$" && text[i + 1] === "'")) {
      const ansi = c === "$";
      i += ansi ? 2 : 1;
      open = true;
      while (i < text.length && text[i] !== "'") {
        if (!ansi || text[i] !== "\\") word += text[i++];
        else {
          const code = /^\\(?:x([0-9a-fA-F]{1,2})|u([0-9a-fA-F]{1,4}))/.exec(text.slice(i, i + 6));
          word += code ? String.fromCharCode(parseInt(code[1] ?? code[2]!, 16)) : (ESCAPE[text[i + 1]!] ?? text[i + 1] ?? "");
          i += code ? code[0].length : 2;
        }
      }
      if (i >= text.length) throw new Error("The curl command has a quote that is never closed. Copy the whole command.");
      i++;
    } else if (c === '"') {
      i++;
      open = true;
      while (i < text.length && text[i] !== '"') {
        if (text[i] === "\\" && /[\\"$`\n]/.test(text[i + 1] ?? "")) {
          if (text[i + 1] !== "\n") word += text[i + 1];
          i += 2;
        } else word += text[i++];
      }
      if (i >= text.length) throw new Error("The curl command has a quote that is never closed. Copy the whole command.");
      i++;
    } else if (c === "\\") {
      const end = /^\\\r?\n/.exec(text.slice(i, i + 3));
      if (!end) {
        word += text[i + 1] ?? "";
        open = true;
      }
      i += end ? end[0].length : 2;
    } else if (/\s/.test(c)) {
      if (open) out.push(word);
      word = "";
      open = false;
      i++;
    } else if (/[|;&<>]/.test(c)) break; // The command ends here.
    else {
      word += c;
      open = true;
      i++;
    }
  }
  if (open) out.push(word);
  return out;
}
