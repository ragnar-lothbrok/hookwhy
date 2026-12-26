import { createServer, type Server } from "node:http";
import { type Capture, saveCapture } from "./capture.js";

export const MAX_BODY = 25 * 1024 * 1024;

/** Listens on 127.0.0.1 only. There is deliberately no option to change the address. */
export function listen(options: { port: number; dir: string; onCapture: (capture: Capture) => void | Promise<void> }): Promise<Server> {
  const server = createServer(async (req, res) => {
    try {
      const chunks: Buffer[] = [];
      let size = 0;
      for await (const chunk of req as AsyncIterable<Buffer>) {
        size += chunk.length;
        if (size > MAX_BODY) {
          res.writeHead(413, { connection: "close" }).end();
          return;
        }
        chunks.push(chunk);
      }
      const headers: [string, string][] = [];
      for (let i = 0; i < req.rawHeaders.length; i += 2) headers.push([req.rawHeaders[i]!, req.rawHeaders[i + 1]!]);
      const capture = await saveCapture(options.dir, {
        method: req.method ?? "POST",
        path: req.url ?? "/",
        headers,
        bodyBase64: Buffer.concat(chunks).toString("base64"),
      });
      res.writeHead(200, { "content-type": "text/plain" }).end("captured\n");
      await options.onCapture(capture);
    } catch (error) {
      if (!res.headersSent) res.writeHead(500).end();
      console.error(`Could not save a request: ${(error as Error).message}`);
    }
  });
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(options.port, "127.0.0.1", () => resolve(server));
  });
}
