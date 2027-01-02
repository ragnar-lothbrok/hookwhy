import type { Scheme } from "./schemes.js";
import { ENDPOINT_ENV, ENV, facts, pieces } from "./snippets.js";

const text = (value: string) => JSON.stringify(value).replace(/\\u007f/g, "\\x7f");
const PACKAGES: Record<string, string> = {
  hmac: "crypto/hmac", sha1: "crypto/sha1", sha256: "crypto/sha256", sha512: "crypto/sha512", ed25519: "crypto/ed25519", ecdsa: "crypto/ecdsa", rsa: "crypto/rsa", x509: "crypto/x509", crypto: "crypto",
  base64: "encoding/base64", hex: "encoding/hex", pem: "encoding/pem", fmt: "fmt", crc32: "hash/crc32", io: "io", log: "log", http: "net/http", url: "net/url", os: "os", slices: "slices", strconv: "strconv", strings: "strings", time: "time",
};
const HASH = { sha1: "sha1.New", sha256: "sha256.New", sha384: "sha512.New384", sha512: "sha512.New" };

/** A complete program with the standard library only. Needs Go 1.22 or later for the route with a method. */
export function go(s: Scheme): string {
  const name = ENV[s.id]!;
  const endpoint = ENDPOINT_ENV[s.id];
  const { timed, timestampHeader, idHeader, url, fields } = facts(s);
  const based = s.secretKey === "base64";
  const layout = s.layout;
  const names: Record<string, string> = { body: "string(rawBody)", params: "signed", timestamp: "timestamp", id: "id", url: "address", endpoint: "endpointID", crc32: "strconv.FormatUint(uint64(crc32.ChecksumIEEE(rawBody)), 10)" };
  const message = pieces(s.template).map((p) => (p.name ? names[p.name]! : text(p.text!))).join(" + ");
  const no = [`\treturn false`, `}`];

  const body: string[] = [`if header == ""${timestampHeader ? ` || timestamp == ""` : ""}${idHeader ? ` || id == ""` : ""} {`, ...no];
  if (layout?.kind === "pairs")
    body.push(
      `var timestamp string`,
      `var signatures []string`,
      `for _, part := range strings.Split(header, ${text(layout.separator)}) {`,
      `\tk, v, _ := strings.Cut(strings.TrimSpace(part), "=")`,
      `\tif k == ${text(layout.timestamp)} && timestamp == "" {`,
      `\t\ttimestamp = v`,
      `\t} else if k == ${text(layout.signature)} {`,
      `\t\tsignatures = append(signatures, v)`,
      `\t}`,
      `}`,
    );
  else if (layout)
    body.push(
      `var signatures []string`,
      `for _, part := range strings.Split(header, " ") {`,
      `\tif v, ok := strings.CutPrefix(part, ${text(`${layout.version},`)}); ok {`,
      `\t\tsignatures = append(signatures, v)`,
      `\t}`,
      `}`,
    );
  if (timed && s.toleranceSeconds)
    body.push(
      `sent, err := strconv.ParseInt(timestamp, 10, 64)`,
      `if err != nil || time.Since(${s.milliseconds ? "time.UnixMilli(sent)" : "time.Unix(sent, 0)"}).Abs() > ${s.toleranceSeconds}*time.Second {`,
      ...no,
    );
  if (fields)
    body.push(
      `signed := ""`,
      `parsed, err := url.Parse(address)`,
      `if err != nil {`,
      ...no,
      `if want := parsed.Query().Get("bodySHA256"); want != "" {`,
      `\t// A JSON body is covered by the hash in the address.`,
      `\tif !same(strings.ToLower(want), fmt.Sprintf("%x", sha256.Sum256(rawBody))) {`,
      `\t\treturn false`,
      `\t}`,
      `} else {`,
      `\t// Form fields: sorted by name, each name followed by its value, repeats once.`,
      `\tform, err := url.ParseQuery(string(rawBody))`,
      `\tif err != nil {`,
      `\t\treturn false`,
      `\t}`,
      `\tnames := make([]string, 0, len(form))`,
      `\tfor name := range form {`,
      `\t\tnames = append(names, name)`,
      `\t}`,
      `\tslices.Sort(names)`,
      `\tfor _, name := range names {`,
      `\t\tvalues := form[name]`,
      `\t\tslices.Sort(values)`,
      `\t\tfor _, value := range slices.Compact(values) {`,
      `\t\t\tsigned += name + value`,
      `\t\t}`,
      `\t}`,
      `}`,
    );
  if (s.publicKey) {
    body.push(`text := ${message}`, `message := []byte(text)`);
    if (s.hashFirst) body.push(`// The sender signs the SHA-256 hash of the message.`);
    if (s.hashFirst || s.publicKey !== "ed25519") body.push(`hash := sha256.Sum256(message)`);
    const check = { ed25519: `ed25519.Verify(publicKey, ${s.hashFirst ? "hash[:]" : "message"}, signature)`, p256: "ecdsa.VerifyASN1(publicKey, hash[:], signature)", rsa: "rsa.VerifyPKCS1v15(publicKey, crypto.SHA256, hash[:], signature) == nil" }[s.publicKey];
    body.push(
      `for _, v := range ${layout ? "signatures" : "[]string{header}"} {`,
      `\tsignature, err := ${s.encoding === "hex" ? "hex.DecodeString(v)" : "base64.StdEncoding.DecodeString(v)"}`,
      `\tif err == nil && ${check} {`,
      `\t\treturn true`,
      `\t}`,
      `}`,
      `return false`,
    );
  } else {
    body.push(`message := ${message}`, `mac := hmac.New(${HASH[s.algorithm]}, ${based ? "key" : "[]byte(secret)"})`, `mac.Write([]byte(message))`);
    body.push(`digest := ${s.encoding === "hex" ? "hex.EncodeToString(mac.Sum(nil))" : "base64.StdEncoding.EncodeToString(mac.Sum(nil))"}`);
    if (layout) body.push(`for _, v := range signatures {`, `\tif same(v, digest) {`, `\t\treturn true`, `\t}`, `}`, `return false`);
    else body.push(`return same(header, ${s.prefix ? `${text(s.prefix)}+digest` : "digest"})`);
  }

  const fail = (what: string) => [`\tif err != nil {`, `\t\tlog.Fatal("${what}: ", err)`, `\t}`];
  const key = !s.publicKey
    ? based
      ? [
          ``,
          `// The key is the bytes behind the secret, not its text.`,
          `var key = func() []byte {`,
          `\tkey, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(strings.TrimSpace(secret), "whsec_"))`,
          ...fail(`${name} is not base64`),
          `\treturn key`,
          `}()`,
        ]
      : []
    : s.publicKey === "ed25519"
      ? [
          ``,
          `var publicKey = func() ed25519.PublicKey {`,
          `\tkey, err := ${layout ? `base64.StdEncoding.DecodeString(strings.TrimPrefix(env("${name}"), "whpk_"))` : `hex.DecodeString(env("${name}"))`}`,
          `\tif err != nil || len(key) != ed25519.PublicKeySize {`,
          `\t\tlog.Fatal("${name} is not an Ed25519 key")`,
          `\t}`,
          `\treturn key`,
          `}()`,
        ]
      : s.publicKey === "p256"
        ? [
            ``,
            `var publicKey = func() *ecdsa.PublicKey {`,
            `\tder, err := base64.StdEncoding.DecodeString(env("${name}"))`,
            ...fail(`${name} is not base64`),
            `\tkey, err := x509.ParsePKIXPublicKey(der)`,
            ...fail(`${name} is not a key`),
            `\treturn key.(*ecdsa.PublicKey)`,
            `}()`,
          ]
        : [
            ``,
            `// The certificate from the address in the paypal-cert-url header, as PEM text.`,
            `// If your code downloads it, accept only https addresses on paypal.com.`,
            `var publicKey = func() *rsa.PublicKey {`,
            `\tblock, _ := pem.Decode([]byte(strings.ReplaceAll(env("${name}"), "\\\\n", "\\n")))`,
            `\tif block == nil {`,
            `\t\tlog.Fatal("${name} is not PEM text")`,
            `\t}`,
            `\tcertificate, err := x509.ParseCertificate(block.Bytes)`,
            ...fail(`${name} is not a certificate`),
            `\treturn certificate.PublicKey.(*rsa.PublicKey)`,
            `}()`,
          ];
  const header = (h: string) => `r.Header.Get(${text(h)})`;
  const params = ["header", ...(timestampHeader ? ["timestamp"] : []), ...(idHeader ? ["id"] : []), ...(url ? ["address"] : [])];
  const call = ["rawBody", header(s.signatureHeader), ...(timestampHeader ? [header(timestampHeader)] : []), ...(idHeader ? [header(idHeader)] : []), ...(url ? ["origin+r.URL.RequestURI()"] : [])];
  const code = [
    `func env(name string) string {`,
    `\tvalue := os.Getenv(name)`,
    `\tif value == "" {`,
    `\t\tlog.Fatal(name + " is not set")`,
    `\t}`,
    `\treturn value`,
    `}`,
    ``,
    ...(s.publicKey ? [] : [`var secret = env("${name}")`]),
    ...(endpoint ? [`// From the webhook's settings. It is signed, but it is not in the request.`, `var endpointID = env("${endpoint}")`] : []),
    ...(url ? [``, `// The public start of your address as set at the sender, such as https://example.com`, `var origin = env("PUBLIC_ORIGIN")`] : []),
    ...key,
    ``,
    ...(s.publicKey ? [] : [`func same(a, b string) bool {`, `\treturn hmac.Equal([]byte(a), []byte(b))`, `}`, ``]),
    `// rawBody must be the bytes that arrived.`,
    `func isValid(rawBody []byte, ${params.join(", ")} string) bool {`,
    ...body.map((l) => `\t${l}`),
    `}`,
    ``,
    `func webhook(w http.ResponseWriter, r *http.Request) {`,
    `\trawBody, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 10<<20))`,
    `\tif err != nil {`,
    `\t\thttp.Error(w, "cannot read the body", http.StatusBadRequest)`,
    `\t\treturn`,
    `\t}`,
    `\tif !isValid(${call.join(", ")}) {`,
    `\t\thttp.Error(w, "bad signature", http.StatusUnauthorized)`,
    `\t\treturn`,
    `\t}`,
    `\t// Parse rawBody here, after the check.`,
    `\tw.WriteHeader(http.StatusOK)`,
    `}`,
    ``,
    `func main() {`,
    `\thttp.HandleFunc("POST /webhook", webhook)`,
    `\tlog.Fatal(http.ListenAndServe("127.0.0.1:8080", nil))`,
    `}`,
  ].join("\n").replace(/\n{3,}/g, "\n\n");
  // Go refuses an import that is not used, so the list comes from the code, without its text and comments.
  const bare = code.replace(/"(?:\\.|[^"\\])*"/g, '""').replace(/\/\/.*$/gm, "");
  const imports = Object.entries(PACKAGES).filter(([word]) => new RegExp(`(?<![\\w.])${word}\\.[A-Z]`).test(bare)).map(([, path]) => path).sort();
  return [`package main`, ``, `import (`, ...imports.map((i) => `\t"${i}"`), `)`, ``, code].join("\n");
}
