/**
 * Rewrites JSON text without going through JavaScript values, so number
 * spelling (1.0, 1e3, 12345678901234567890), key order and duplicate keys survive.
 */
type Token = { kind: "punct" | "string" | "atom"; text: string };

export function tokenize(text: string): Token[] | undefined {
  try {
    JSON.parse(text);
  } catch {
    return undefined;
  }
  const tokens: Token[] = [];
  const pattern = /\s+|([{}[\],:])|("(?:[^"\\]|\\.)*")|([^\s{}[\],:"]+)/gy;
  for (let m = pattern.exec(text); m; m = pattern.exec(text)) {
    if (m[1]) tokens.push({ kind: "punct", text: m[1] });
    else if (m[2]) tokens.push({ kind: "string", text: m[2] });
    else if (m[3]) tokens.push({ kind: "atom", text: m[3] });
  }
  return tokens;
}

export type Layout = { label: string; comma: string; colon: string; indent?: string };

export const LAYOUTS: Layout[] = [
  { label: "compact JSON, no spaces (JavaScript JSON.stringify style)", comma: ",", colon: ":" },
  { label: "JSON with a space after each comma and colon (Python json.dumps style)", comma: ", ", colon: ": " },
  { label: "JSON indented by 2 spaces", comma: ",", colon: ": ", indent: "  " },
  { label: "JSON indented by 4 spaces", comma: ",", colon: ": ", indent: "    " },
  { label: "JSON indented with tabs", comma: ",", colon: ": ", indent: "\t" },
];

export type Escaping = { label: string; apply: (literal: string) => string };

const unicodeEscape = (upper: boolean) => (literal: string) =>
  minimal(literal).replace(/[\u007f-\uffff]/g, (c) => {
    const hex = c.charCodeAt(0).toString(16).padStart(4, "0");
    return `\\u${upper ? hex.toUpperCase() : hex}`;
  });
const slashes = (literal: string) => literal.replace(/\//g, "\\/");
const minimal = (literal: string) => JSON.stringify(JSON.parse(literal));

export const ESCAPINGS: Escaping[] = [
  { label: "", apply: (s) => s },
  { label: "no optional escapes", apply: minimal },
  { label: "non-ASCII characters written as \\uXXXX", apply: unicodeEscape(false) },
  { label: "non-ASCII characters written as \\uXXXX in upper case", apply: unicodeEscape(true) },
  { label: "slashes written as \\/", apply: (s) => slashes(minimal(s)) },
  { label: "non-ASCII written as \\uXXXX and slashes as \\/ (PHP json_encode style)", apply: (s) => slashes(unicodeEscape(false)(s)) },
  {
    label: "<, > and & written as \\u003c, \\u003e and \\u0026 (Go encoding/json style)",
    apply: (s) =>
      minimal(s).replace(/[<>&\u2028\u2029]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`),
  },
];

export function print(tokens: Token[], layout: Layout, escaping: Escaping): string {
  let out = "";
  let depth = 0;
  const newline = () => (layout.indent === undefined ? "" : `\n${layout.indent.repeat(depth)}`);
  tokens.forEach((token, i) => {
    if (token.kind === "string") out += escaping.apply(token.text);
    else if (token.kind === "atom") out += token.text;
    else if (token.text === ",") out += layout.comma + newline();
    else if (token.text === ":") out += layout.colon;
    else if (token.text === "{" || token.text === "[") {
      out += token.text;
      const next = tokens[i + 1]?.text;
      depth++;
      if (next !== "}" && next !== "]") out += newline();
    } else {
      const previous = tokens[i - 1]?.text;
      depth--;
      if (previous !== "{" && previous !== "[") out += newline();
      out += token.text;
    }
  });
  return out;
}

export function sortKeys(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortKeys);
  if (value && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value)
        .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
        .map(([k, v]) => [k, sortKeys(v)]),
    );
  }
  return value;
}
