import type { Scheme } from "./schemes.js";
import { ENDPOINT_ENV, ENV, facts, pieces } from "./snippets.js";

/** Single quotes keep everything but these two as it is. */
const text = (value: string) => `'${value.replace(/[\\']/g, "\\$&")}'`;
const serverName = (header: string) => `$_SERVER['HTTP_${header.toUpperCase().replaceAll("-", "_")}'] ?? ''`;

/** One file that any PHP server can run. Needs PHP 8 and no package. */
export function php(s: Scheme): string {
  const name = ENV[s.id]!;
  const endpoint = ENDPOINT_ENV[s.id];
  const { timed, timestampHeader, idHeader, url, fields } = facts(s);
  const based = s.secretKey === "base64";
  const layout = s.layout;
  const keyName = s.publicKey ? "$publicKey" : based ? "$key" : "$secret";
  const names: Record<string, string> = { body: "$rawBody", params: "$signed", timestamp: "$timestamp", id: "$id", url: "$url", endpoint: "$endpointId", crc32: "sprintf('%u', crc32($rawBody))" };
  const message = pieces(s.template).map((p) => (p.name ? names[p.name]! : text(p.text!))).join(" . ");
  const env = (variable: string, key: string) => [`${variable} = (string) getenv('${key}');`, `if (${variable} === '') {`, `    throw new RuntimeException('${key} is not set');`, `}`];

  const body: string[] = [`if ($header === ''${timestampHeader ? " || $timestamp === ''" : ""}${idHeader ? " || $id === ''" : ""}) {`, `    return false;`, `}`];
  if (layout?.kind === "pairs")
    body.push(
      `$timestamp = '';`,
      `$signatures = [];`,
      `foreach (explode(${text(layout.separator)}, $header) as $part) {`,
      `    [$k, $v] = array_pad(explode('=', trim($part), 2), 2, '');`,
      `    if ($k === ${text(layout.timestamp)} && $timestamp === '') {`,
      `        $timestamp = $v;`,
      `    } elseif ($k === ${text(layout.signature)}) {`,
      `        $signatures[] = $v;`,
      `    }`,
      `}`,
    );
  else if (layout)
    body.push(
      `$signatures = [];`,
      `foreach (explode(' ', $header) as $part) {`,
      `    if (str_starts_with($part, ${text(`${layout.version},`)})) {`,
      `        $signatures[] = substr($part, ${layout.version.length + 1});`,
      `    }`,
      `}`,
    );
  if (timed && s.toleranceSeconds)
    body.push(`if (!ctype_digit($timestamp) || abs(time() - ${s.milliseconds ? "intdiv((int) $timestamp, 1000)" : "(int) $timestamp"}) > ${s.toleranceSeconds}) {`, `    return false;`, `}`);
  if (fields)
    body.push(
      `$signed = '';`,
      `// parse_str() changes some field names, so the fields are read by hand.`,
      `$pairs = fn (string $form): array => array_map(`,
      `    fn ($p) => array_pad(array_map('urldecode', explode('=', $p, 2)), 2, ''),`,
      `    array_filter(explode('&', $form), fn ($p) => $p !== ''),`,
      `);`,
      `$query = array_column($pairs(explode('?', $url, 2)[1] ?? ''), 1, 0);`,
      `if (isset($query['bodySHA256'])) {`,
      `    // A JSON body is covered by the hash in the address.`,
      `    if (!hash_equals(hash('sha256', $rawBody), strtolower($query['bodySHA256']))) {`,
      `        return false;`,
      `    }`,
      `} else {`,
      `    // Form fields: sorted by name, each name followed by its value, repeats once.`,
      `    $form = [];`,
      `    foreach ($pairs($rawBody) as [$field, $value]) {`,
      `        $form["$field\\0$value"] = $field . $value;`,
      `    }`,
      `    ksort($form, SORT_STRING);`,
      `    $signed = implode('', $form);`,
      `}`,
    );
  if (s.publicKey) {
    body.push(`$message = ${message};`);
    if (s.hashFirst) body.push(`// The sender signs the SHA-256 hash of the message.`, `$message = hash('sha256', $message, true);`);
    body.push(
      `foreach (${layout ? "$signatures" : "[$header]"} as $v) {`,
      s.encoding === "hex" ? `    $signature = ctype_xdigit($v) && strlen($v) % 2 === 0 ? hex2bin($v) : '';` : `    $signature = (string) base64_decode($v, true);`,
      s.publicKey === "ed25519"
        ? `    if (strlen($signature) === 64 && sodium_crypto_sign_verify_detached($signature, $message, $publicKey)) {`
        : `    if (openssl_verify($message, $signature, $publicKey, OPENSSL_ALGO_SHA256) === 1) {`,
      `        return true;`,
      `    }`,
      `}`,
      `return false;`,
    );
  } else {
    const mac = `hash_hmac('${s.algorithm}', ${message}, ${keyName}${s.encoding === "base64" ? ", true" : ""})`;
    body.push(`$digest = ${s.encoding === "base64" ? `base64_encode(${mac})` : mac};`);
    if (layout) body.push(`foreach ($signatures as $v) {`, `    if (hash_equals($digest, $v)) {`, `        return true;`, `    }`, `}`, `return false;`);
    else body.push(`return hash_equals(${s.prefix ? `${text(s.prefix)} . $digest` : "$digest"}, $header);`);
  }

  const key = s.publicKey
    ? s.publicKey === "ed25519"
      ? [`$publicKey = ${layout ? `base64_decode(preg_replace('/^whpk_/', '', $publicKey), true)` : `hex2bin($publicKey)`};`]
      : s.publicKey === "p256"
        ? [`$publicKey = "-----BEGIN PUBLIC KEY-----\\n" . chunk_split($publicKey, 64, "\\n") . "-----END PUBLIC KEY-----\\n";`]
        : [
            `// The certificate from the address in the paypal-cert-url header, as PEM text.`,
            `// If your code downloads it, accept only https addresses on paypal.com.`,
            `$publicKey = str_replace('\\n', "\\n", $publicKey);`,
          ]
    : based
      ? [`// The key is the bytes behind the secret, not its text.`, `$key = base64_decode(preg_replace('/^whsec_/', '', trim($secret)));`]
      : [];
  const args = ["$rawBody", "$header", ...(timestampHeader ? ["$timestamp"] : []), ...(idHeader ? ["$id"] : []), ...(url ? ["$url"] : [])];
  const uses = [keyName, ...(endpoint ? ["$endpointId"] : [])];
  const call = ["$rawBody", serverName(s.signatureHeader), ...(timestampHeader ? [serverName(timestampHeader)] : []), ...(idHeader ? [serverName(idHeader)] : []), ...(url ? ["$origin . $_SERVER['REQUEST_URI']"] : [])];
  return [
    `<?php`,
    ...(s.publicKey === "ed25519" ? [`// Needs the sodium extension, which comes with PHP.`] : []),
    ...env(s.publicKey ? "$publicKey" : "$secret", name),
    ...key,
    ...(endpoint ? [`// From the webhook's settings. It is signed, but it is not in the request.`, ...env("$endpointId", endpoint)] : []),
    ...(url ? [`// The public start of your address as set at the sender, such as https://example.com`, ...env("$origin", "PUBLIC_ORIGIN")] : []),
    ``,
    `// $rawBody must be the bytes that arrived.`,
    `$isValid = function (${args.map((a) => `string ${a}`).join(", ")}) use (${uses.join(", ")}): bool {`,
    ...body.map((l) => `    ${l}`),
    `};`,
    ``,
    `// In Laravel this is $request->getContent().`,
    `$rawBody = (string) file_get_contents('php://input');`,
    `if (!$isValid(${["", ...call.slice(1)].length > 1 ? `\n    ${call.join(",\n    ")},\n` : call.join(", ")})) {`,
    `    http_response_code(401);`,
    `    exit('bad signature');`,
    `}`,
    `// Parse $rawBody here, after the check.`,
    `http_response_code(200);`,
  ].join("\n");
}
