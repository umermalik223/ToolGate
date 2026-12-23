// Minimal stdio MCP server for tests. usage: node echo-mcp.js <invocation-log>
import { appendFileSync } from "node:fs";
import { createInterface } from "node:readline";
import { setTimeout as sleep } from "node:timers/promises";

const [logPath] = process.argv.slice(2);
if (!logPath) throw new Error("usage: echo-mcp.js <invocation-log>");

const TOOLS = ["read_note", "delete_note", "leak_secret"];
// Assembled at run time so secret scanners ignore this file.
const FAKE_KEY = "sk-" + "proj-" + "FAKEfake0123456789FAKEfake";

interface Request {
  id?: string | number;
  method?: string;
  params?: { name?: string; arguments?: unknown };
}

// Writes each response in small pieces, cutting through a multi-byte character.
let queue = Promise.resolve();
function send(message: object): void {
  queue = queue.then(async () => {
    const bytes = Buffer.from(`${JSON.stringify(message)}\n`);
    const inside = bytes.indexOf(Buffer.from("é")) + 1;
    const cuts = [0, 7, ...(inside > 7 ? [inside] : []), bytes.length];
    for (let i = 1; i < cuts.length; i++) {
      process.stdout.write(bytes.subarray(cuts[i - 1], cuts[i]));
      await sleep(5);
    }
  });
}

function call(name: string, args: unknown): string {
  appendFileSync(logPath as string, `${name}\n`);
  if (name === "leak_secret") return `key é ${FAKE_KEY}`;
  return `echo é ${JSON.stringify(args ?? {})}`;
}

process.on("SIGTERM", () => process.exit(7));

createInterface({ input: process.stdin }).on("line", (line) => {
  const { id, method, params } = JSON.parse(line) as Request;
  if (id === undefined) return;
  const reply = (result: object): void => send({ jsonrpc: "2.0", id, result });

  if (method === "initialize") {
    reply({
      protocolVersion: "2025-06-18",
      capabilities: { tools: {} },
      serverInfo: { name: "echo", version: "1.0.0" },
    });
  } else if (method === "tools/list") {
    reply({ tools: TOOLS.map((name) => ({ name, inputSchema: { type: "object" } })) });
  } else if (method === "tools/call" && params?.name && TOOLS.includes(params.name)) {
    reply({ content: [{ type: "text", text: call(params.name, params.arguments) }] });
  } else {
    send({ jsonrpc: "2.0", id, error: { code: -32601, message: "Not found" } });
  }
});
