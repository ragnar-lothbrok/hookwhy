import type { Scheme } from "./schemes.js";
import type { CauseId, Direction } from "./variants.js";

type Advice = { title: string; meaning: string; fix: string };

const RAW = "Read the raw request bytes and check the signature before anything parses the body.";

/** Plain-language text for each cause. `meaning` depends on which signature was reproduced. */
export function adviceFor(id: CauseId, direction: Direction, scheme: Scheme): Advice {
  const received = direction === "received";
  const pick = (whenReceived: string, whenComputed: string) => (received ? whenReceived : whenComputed);
  if (scheme.publicKey) {
    const key = "the public key";
    if (id === "secret-whitespace" || id === "secret-quotes" || id === "secret-prefix")
      return { title: "The public key was copied with something extra", meaning: `The signature is right once ${key} is cleaned up.`, fix: `Set ${key} again, exactly as the sender shows it, without spaces, quotes or a variable name.` };
    if (id === "secret-decoding")
      return { title: "The line breaks of the public key were lost", meaning: `The signature is right once the line breaks in ${key} are restored.`, fix: `Replace each \\n in the value with a real line break before you load ${key}.` };
    if (id === "secret-other")
      return { title: "Another public key fits this request", meaning: "The sender signed for one of the other keys you gave, not the main one. Keys of test and live applications are easy to mix up.", fix: "Give your code the public key that matched." };
    if (id === "signature-encoding")
      return { title: "Hex and base64 were mixed up", meaning: "The signature is right, but the text is not written the way the sender writes it.", fix: `${scheme.name} writes the signature in ${scheme.encoding}. Decode it from ${scheme.encoding} to bytes, and give the bytes to the verify function.` };
    if (id === "signature-part")
      return { title: "The wrong part of the header was used", meaning: "The signature is right, but the text given is not the value the sender says to check.", fix: scheme.layout?.kind === "list" ? `Split the ${scheme.signatureHeader} header on spaces, take each entry that starts with ${scheme.layout.version} and a comma, and check the text after the comma.` : `Use the whole ${scheme.signatureHeader} header value and nothing else.` };
  }
  switch (id) {
    case "json-reserialised":
      return {
        title: "The JSON body was parsed and written out again",
        meaning: pick(
          "The sender signed the same JSON with different spacing or escaping. Something between the network and your check parsed the body and wrote it out again.",
          "Your code hashed a rewritten copy of the JSON, not the bytes that arrived.",
        ),
        fix: `${RAW} Do not hash JSON.stringify(req.body) or json.dumps(request.json).`,
      };
    case "newline":
      return {
        title: "Line endings or whitespace at the edges changed",
        meaning: pick(
          "The sender signed a body with different newlines or edge whitespace. An editor, a copy and paste, echo, or a trim() call can do this.",
          "Your code added, removed or converted newlines or edge whitespace before hashing.",
        ),
        fix: "Hash the body as bytes. If you saved it to a file to test, use a tool that keeps bytes exact, such as curl --data-binary, and turn off line-ending conversion.",
      };
    case "charset":
      return {
        title: "The body's character set changed",
        meaning: pick(
          "The sender signed the same text in a different byte encoding. The body was decoded with one character set and encoded with another.",
          "Your code decoded the body with one character set and encoded it with another before hashing.",
        ),
        fix: `${RAW} If your framework only gives you text, make sure it decodes as UTF-8.`,
      };
    case "body-encoding":
      return {
        title: "The body was wrapped or unwrapped",
        meaning: pick("The sender signed the body with a layer of encoding added or removed compared with yours.", "Your code hashed the body with a layer of encoding added or removed."),
        fix: "On AWS Lambda, decode event.body from base64 when event.isBase64Encoded is true. Do not call JSON.stringify on a body that is already a string.",
      };
    case "body-lost":
      return {
        title: "The body was empty or not text when it was hashed",
        meaning: pick("The signature is for an empty body. The body you supplied was not part of what was signed.", "Your code did not hash the body at all. The stream had probably been read already, or an object was turned into text."),
        fix: `${RAW} A request stream can be read only once, so keep the bytes from the first read.`,
      };
    case "form-reencoded":
      return {
        title: "The form body was decoded or encoded again",
        meaning: pick("The sender signed the form text with different escaping, or signed the whole form rather than one field.", "Your code hashed a rebuilt form or a single field, not the form text that arrived."),
        fix: scheme.template.includes("{params}") ? "Use every form field as it arrived, including empty ones, and do not trim the values." : `${RAW} For form posts, hash the whole body, including the field name.`,
      };
    case "secret-whitespace":
      return {
        title: "The secret has extra or missing whitespace",
        meaning: pick("The signature matches once the whitespace in the secret is changed.", "Your code used the secret with different whitespace from the one given here."),
        fix: "Set the secret again without spaces or a newline. When you store it from a shell, use printf '%s' instead of echo.",
      };
    case "secret-prefix":
      return {
        title: "The start of the secret is wrong",
        meaning: pick("The signature matches with a different start to the secret.", "Your code added or removed text at the start of the secret."),
        fix:
          scheme.id === "stripe"
            ? "Use the whole signing secret as the key, including whsec_."
            : scheme.secretKey === "base64"
              ? "Remove whsec_ from the secret and decode the rest from base64. Those bytes are the key."
              : "Use the secret exactly as the provider shows it, without a variable name or an added prefix.",
      };
    case "secret-quotes":
      return {
        title: "The secret has quotes around it, or lost them",
        meaning: pick("The signature matches once the quotes are changed.", "Your code used the secret with different quotes from the one given here."),
        fix: "Remove the quotes from the value. Docker's --env-file option keeps quotes as part of the value.",
      };
    case "secret-decoding":
      return {
        title: "The secret was decoded or encoded first",
        meaning: pick("The sender used a decoded or encoded form of the secret as the key.", "Your code decoded or encoded the secret before using it as the key."),
        fix:
          scheme.id === "generic"
            ? "Check in the provider's docs whether the key is the text of the secret or its decoded bytes, and use that."
            : scheme.secretKey === "base64"
              ? `${scheme.name} uses the decoded bytes as the key. Remove whsec_ from the secret and decode the rest from base64.`
              : `${scheme.name} uses the text of the secret as the key. Pass it as UTF-8 text without decoding it.`,
      };
    case "secret-other":
      return {
        title: "Another secret signed this request",
        meaning: pick(
          "The sender signed with one of the other secrets you gave, not the main one. This is normal for a while after a secret is changed. It also happens when test and live secrets, or the secrets of two endpoints, are mixed up.",
          "Your code used one of the other secrets you gave, not the main one.",
        ),
        fix: "Give your code the secret that matched. While a secret is being changed, accept a signature made with the old or the new one.",
      };
    case "secret-missing":
      return {
        title: "The secret was empty when the signature was made",
        meaning: pick("The signature was made with an empty secret. Anyone could make the same signature.", "Your code ran without the secret. The environment variable was probably not set."),
        fix: "Set the secret, and make your code stop with an error when it is empty.",
      };
    case "signature-encoding":
      return {
        title: "Hex and base64 were mixed up",
        meaning: pick("The digest is right, but the text is not written the way the scheme writes it.", "Your code calculates the right digest, but writes it in a different form from the header, so the two texts never match."),
        fix: `${scheme.name} uses ${scheme.encoding}. Use digest("${scheme.encoding}") in Node, or ${scheme.encoding === "hex" ? "hexdigest()" : "base64.b64encode(digest())"} in Python.`,
      };
    case "signature-part":
      return {
        title: "The wrong part of the header was used",
        meaning: pick("The digest is right, but the text given is not the value the scheme says to compare.", "Your code calculates the right digest, but not in the form the header uses."),
        fix:
          scheme.layout?.kind === "pairs"
            ? `Split the ${scheme.signatureHeader} header on "${scheme.layout.separator}", take the ${scheme.layout.timestamp} value and every ${scheme.layout.signature} value, and compare your ${scheme.encoding} digest with each ${scheme.layout.signature} value.`
            : scheme.layout
              ? `Split the ${scheme.signatureHeader} header on spaces, take each entry that starts with ${scheme.layout.version} and a comma, and compare your ${scheme.encoding} digest with the text after the comma.`
            : scheme.prefix
              ? `Compare with the ${scheme.signatureHeader} header, and put ${scheme.prefix} in front of your digest first.`
              : `Compare with the whole ${scheme.signatureHeader} header value and nothing else.`,
      };
    case "signature-case":
      return {
        title: "The hex digits are in upper case",
        meaning: "The digest is right, but a text comparison is case sensitive.",
        fix: "Write the digest in lower case, or decode both sides to bytes before comparing.",
      };
    case "algorithm":
      return {
        title: "A different hash algorithm was used",
        meaning: pick("The signature was made with another hash algorithm.", "Your code uses another hash algorithm."),
        fix: `Use HMAC-${scheme.algorithm.toUpperCase()}.`,
      };
    case "timestamp-value":
      return {
        title: "The wrong timestamp was used",
        meaning: pick("The signature matches with a different timestamp from the one in the request.", "Your code signed a different timestamp from the one in the request."),
        fix:
          scheme.layout?.kind === "pairs"
            ? `Use the ${scheme.layout.timestamp} value from the ${scheme.signatureHeader} header as text, exactly as it arrived.`
            : `Use the ${scheme.timestampHeader ?? "timestamp"} header as text, exactly as it arrived. Do not use the current time or a time from the body.`,
      };
    case "message-format":
      return {
        title: "The signed message was put together differently",
        meaning: pick("The sender did not build the message the way the scheme describes.", "Your code did not build the message the way the scheme describes."),
        fix: `Sign exactly this, with nothing added: ${scheme.template}${scheme.template.includes("{params}") ? ". The fields are decoded, sorted by name, and written as each name followed by its value, with nothing in between" : ""}`,
      };
    case "address":
      return {
        title: "The address is not the one that was signed",
        meaning: pick(
          "The sender signed a different form of the address. Behind a proxy, load balancer or tunnel, your app often sees http, another host or another port.",
          "Your code built the address differently from the one given here.",
        ),
        fix: `Use the address exactly as it is set at the sender, with its query string. Do not build it from the local request unless your framework trusts the proxy's X-Forwarded headers.${scheme.id === "twilio" ? " Twilio's own libraries accept the address with or without the port." : ""}`,
      };
    case "timestamp-expired":
      return {
        title: "The timestamp is outside the allowed window",
        meaning: "Your code will reject this request even when the digest is right.",
        fix: "If this was a live request, check the server's clock. If you are replaying a saved request, sign it again with a fresh timestamp or allow a longer window in the test only.",
      };
  }
}
