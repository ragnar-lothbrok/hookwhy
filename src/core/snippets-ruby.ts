import type { Scheme } from "./schemes.js";
import { ENDPOINT_ENV, ENV, facts, pieces } from "./snippets.js";

const text = (value: string) => JSON.stringify(value).replace(/#(?=[{$@])/g, "\\#");
const rackName = (header: string) => `HTTP_${header.toUpperCase().replaceAll("-", "_")}`;

/** One module that is a Rack app, so Rails can route to it and config.ru can run it. Needs no gem. */
export function ruby(s: Scheme): string {
  const name = ENV[s.id]!;
  const endpoint = ENDPOINT_ENV[s.id];
  const { timed, timestampHeader, idHeader, url, fields } = facts(s);
  const based = s.secretKey === "base64";
  const crc = s.template.includes("{crc32}");
  const names: Record<string, string> = { body: "raw_body", params: "signed", timestamp: "timestamp", id: "id", url: "url", endpoint: "ENDPOINT_ID", crc32: "Zlib.crc32(raw_body).to_s" };
  const message = `[${pieces(s.template).map((p) => (p.name ? names[p.name]! : text(p.text!))).join(", ")}].map(&:b).join`;
  const decode = s.encoding === "hex" ? "[v].pack(\"H*\")" : "v.unpack1(\"m\")";
  const args = ["raw_body", "header", ...(timestampHeader ? ["timestamp"] : []), ...(idHeader ? ["id"] : []), ...(url ? ["url"] : [])];
  const layout = s.layout;
  const body: string[] = [
    `return false if header.to_s.empty?${timestampHeader ? " || timestamp.to_s.empty?" : ""}${idHeader ? " || id.to_s.empty?" : ""}`,
  ];
  if (layout?.kind === "pairs")
    body.push(
      `parts = header.split(${text(layout.separator)}).map { |p| p.strip.split("=", 2) }.select { |p| p.size == 2 }`,
      `timestamp = parts.assoc(${text(layout.timestamp)})&.last.to_s`,
      `signatures = parts.filter_map { |k, v| v if k == ${text(layout.signature)} }`,
    );
  else if (layout) body.push(`signatures = header.split(" ").filter_map { |v| v.delete_prefix(${text(`${layout.version},`)}) if v.start_with?(${text(`${layout.version},`)}) }`);
  if (timed && s.toleranceSeconds)
    body.push(`return false unless timestamp.match?(/\\A\\d+\\z/)`, `return false if (Time.now.to_f - timestamp.to_i${s.milliseconds ? " / 1000.0" : ""}).abs > ${s.toleranceSeconds}`);
  if (fields)
    body.push(
      `body_hash = URI.decode_www_form(url.split("?", 2)[1].to_s).assoc("bodySHA256")&.last`,
      `if body_hash`,
      `  # A JSON body is covered by the hash in the address.`,
      `  return false unless same?(body_hash.downcase, OpenSSL::Digest.hexdigest("SHA256", raw_body))`,
      `  signed = ""`,
      `else`,
      `  # Form fields: sorted by name, each name followed by its value, repeats once.`,
      `  signed = URI.decode_www_form(raw_body).uniq.sort.join`,
      `end`,
    );
  if (s.publicKey) {
    body.push(`message = ${message}`);
    if (s.hashFirst) body.push(`# The sender signs the SHA-256 hash of the message.`, `message = OpenSSL::Digest.digest("SHA256", message)`);
    body.push(`${layout ? "signatures" : "[header]"}.any? { |v| KEY.verify(${s.publicKey === "ed25519" ? "nil" : `"SHA256"`}, ${decode}, message) }`);
  } else {
    const mac = `("${s.algorithm.toUpperCase()}", ${based ? "KEY" : "SECRET"}, ${message})`;
    body.push(s.encoding === "hex" ? `digest = OpenSSL::HMAC.hexdigest${mac}` : `digest = [OpenSSL::HMAC.digest${mac}].pack("m0")`);
    body.push(layout ? `signatures.any? { |v| same?(v, digest) }` : `same?(header, ${s.prefix ? `${text(s.prefix)} + digest` : "digest"})`);
  }
  const rescue = s.publicKey ? "OpenSSL::PKey::PKeyError" : fields ? "ArgumentError" : undefined;
  const key = s.publicKey
    ? [
        ...(s.publicKey === "ed25519"
          ? [`# The same few bytes come in front of every Ed25519 key.`, `KEY = OpenSSL::PKey.read(["302a300506032b6570032100"].pack("H*") + ${layout ? `SECRET.delete_prefix("whpk_").unpack1("m")` : `[SECRET].pack("H*")`})`]
          : s.publicKey === "p256"
            ? [`KEY = OpenSSL::PKey.read(SECRET.unpack1("m"))`]
            : [
                `# The certificate from the address in the paypal-cert-url header, as PEM text.`,
                `# If your code downloads it, accept only https addresses on paypal.com.`,
                `KEY = OpenSSL::X509::Certificate.new(SECRET.gsub("\\\\n", "\\n")).public_key`,
              ]),
      ].map((l) => l.replaceAll("SECRET", "PUBLIC_KEY"))
    : based
      ? [`# The key is the bytes behind the secret, not its text.`, `KEY = SECRET.strip.delete_prefix("whsec_").unpack1("m")`]
      : [];
  const constant = (ruby: string, env: string) => [`${ruby} = ENV["${env}"].to_s`, `raise "${env} is not set" if ${ruby}.empty?`];
  const header = (h: string) => `env["${rackName(h)}"]`;
  const call = ["raw_body", header(s.signatureHeader), ...(timestampHeader ? [header(timestampHeader)] : []), ...(idHeader ? [header(idHeader)] : []), ...(url ? ["ORIGIN + path"] : [])];
  const lines = [
    ...constant(s.publicKey ? "PUBLIC_KEY" : "SECRET", name),
    ...(endpoint ? [`# From the webhook's settings. It is signed, but it is not in the request.`, ...constant("ENDPOINT_ID", endpoint)] : []),
    ...(url ? [`# The public start of your address as set at the sender, such as https://example.com`, ...constant("ORIGIN", "PUBLIC_ORIGIN")] : []),
    ...key,
    ``,
    ...(s.publicKey ? [] : [`def self.same?(a, b)`, `  OpenSSL.secure_compare(a.b, b.b)`, `end`, ``]),
    `# raw_body must be the bytes that arrived.`,
    `def self.valid?(${args.join(", ")})`,
    ...body.map((l) => `  ${l}`),
    ...(rescue ? [`rescue ${rescue}`, `  false`] : []),
    `end`,
    ``,
    `def self.call(env)`,
    `  input = env["rack.input"]`,
    `  input.rewind if input.respond_to?(:rewind)`,
    `  raw_body = input ? input.read.to_s : ""`,
    ...(url ? [`  query = env["QUERY_STRING"].to_s`, `  path = env["SCRIPT_NAME"].to_s + env["PATH_INFO"].to_s + (query.empty? ? "" : "?#{query}")`] : []),
    `  unless valid?(${call.join(", ")})`,
    `    return [401, { "content-type" => "text/plain" }, ["bad signature"]]`,
    `  end`,
    `  # Parse raw_body here, after the check.`,
    `  [200, {}, []]`,
    `end`,
  ];
  return [
    `# Rails: save as app/lib/webhook.rb, and add to config/routes.rb:`,
    `#   post "/webhook", to: Webhook`,
    `# Rack: add to config.ru:`,
    `#   map("/webhook") { run Webhook }`,
    `require "openssl"`,
    ...(fields ? [`require "uri"`] : []),
    ...(crc ? [`require "zlib"`] : []),
    ``,
    `module Webhook`,
    ...lines.map((l) => (l ? `  ${l}` : l)),
    `end`,
  ].join("\n");
}
