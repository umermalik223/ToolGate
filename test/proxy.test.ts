import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { test, type TestContext } from "node:test";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath } from "node:url";

const cli = fileURLToPath(new URL("../cli.js", import.meta.url));
const fixture = fileURLToPath(new URL("./fixtures/echo-mcp.js", import.meta.url));
const options = { timeout: 20_000 };

const POLICY = { version: 1, allow: ["read_*", "leak_*"], deny: ["delete_note"] };

function start(t: TestContext, policy: object = POLICY) {
  const dir = mkdtempSync(join(tmpdir(), "toolgate-"));
  writeFileSync(join(dir, "toolgate.config.json"), JSON.stringify(policy));
  const log = join(dir, "invocations.log");
  const child = spawn(process.execPath, [cli, "--", process.execPath, fixture, log], { cwd: dir });
  const closed = once(child, "close");
  t.after(async () => {
    child.stdin.end();
    await closed;
    rmSync(dir, { recursive: true, force: true });
  });
  child.stderr.resume();

  const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
  const next = async () => {
    const { value, done } = await lines.next();
    assert.ok(!done, "proxy closed stdout early");
    return JSON.parse(value);
  };
  const send = (message: unknown) => child.stdin.write(`${JSON.stringify(message)}\n`);
  const invoked = () => (existsSync(log) ? readFileSync(log, "utf8").split("\n").filter(Boolean) : []);
  const auditText = () => readFileSync(join(dir, ".toolgate", "audit.jsonl"), "utf8");
  return { child, closed, next, send, invoked, auditText };
}

const list = (id: number) => ({ jsonrpc: "2.0", id, method: "tools/list" });
const call = (id: number | undefined, name: string, args: object = {}) =>
  ({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: args } });
const names = (response: { result: { tools: { name: string }[] } }) =>
  response.result.tools.map((tool) => tool.name);

test("tools/list hides denied tools", options, async (t) => {
  const proxy = start(t);
  proxy.send(list(1));
  assert.deepEqual(names(await proxy.next()), ["read_note", "leak_secret"]);
});

test("a denied call never reaches upstream", options, async (t) => {
  const proxy = start(t);
  proxy.send(call(1, "delete_note"));
  assert.equal((await proxy.next()).error.code, -32001);
  // An allowed call afterwards proves upstream has processed everything sent to it.
  proxy.send(call(2, "read_note"));
  await proxy.next();
  assert.deepEqual(proxy.invoked(), ["read_note"]);
});

test("a dryRun call never reaches upstream", options, async (t) => {
  const proxy = start(t, { version: 1, allow: ["read_*"] });
  proxy.send(call(1, "delete_note", { id: 3 }));
  const { result } = await proxy.next();
  assert.equal(result.isError, false);
  assert.match(result.content[0].text, /NOT executed[\s\S]*destructive:delete_\*/);
  proxy.send(call(2, "read_note"));
  await proxy.next();
  assert.deepEqual(proxy.invoked(), ["read_note"]);
});

test("a leaked key is masked and audited by hash", options, async (t) => {
  const proxy = start(t);
  proxy.send(call(1, "leak_secret", { z: 1, a: "é" }));
  const response = await proxy.next();
  assert.equal(response.result.content[0].text, "key é [REDACTED:OPENAI]");

  const audit = proxy.auditText();
  assert.ok(!audit.includes("sk-"), "raw secret in audit log");
  const entries = audit.trim().split("\n").map((line) => JSON.parse(line));
  const redaction = entries.find((entry) => entry.redactedCount >= 1);
  assert.equal(redaction?.tool, "leak_secret");
  const expected = createHash("sha256").update('{"a":"é","z":1}').digest("hex");
  assert.equal(redaction.argHash, expected);
});

test("split and merged frames parse cleanly", options, async (t) => {
  const proxy = start(t);
  const first = Buffer.from(`${JSON.stringify(call(1, "read_note", { text: "é" }))}\n`);
  const second = `${JSON.stringify(list(2))}\n`;
  const inside = first.indexOf(Buffer.from("é")) + 1; // between the two bytes of é
  const pieces = [
    first.subarray(0, 10),
    first.subarray(10, inside),
    Buffer.concat([first.subarray(inside), Buffer.from(second.slice(0, 12))]),
    Buffer.from(second.slice(12)),
  ];
  for (const piece of pieces) {
    proxy.child.stdin.write(piece);
    await sleep(20);
  }
  const responses = [await proxy.next(), await proxy.next()].sort((a, b) => a.id - b.id);
  assert.equal(responses[0].result.content[0].text, 'echo é {"text":"é"}');
  assert.deepEqual(names(responses[1]), ["read_note", "leak_secret"]);
});

test("refuses batches, id reuse, notifications and bad JSON", options, async (t) => {
  const proxy = start(t);
  proxy.send([call(1, "delete_note")]);
  assert.equal((await proxy.next()).error.code, -32600);
  proxy.send(call(undefined, "read_note"));
  proxy.child.stdin.write("{oops\n");
  assert.equal((await proxy.next()).error.code, -32700);
  proxy.send(call(2, "read_note"));
  proxy.send({ jsonrpc: "2.0", id: 2, method: "ping" });
  assert.equal((await proxy.next()).error.code, -32600);
  await proxy.next();
  assert.deepEqual(proxy.invoked(), ["read_note"]);
});

test("a relative auditPath is resolved against the config's folder", options, async (t) => {
  const configDir = mkdtempSync(join(tmpdir(), "toolgate-config-"));
  const workDir = mkdtempSync(join(tmpdir(), "toolgate-cwd-"));
  t.after(() => {
    rmSync(configDir, { recursive: true, force: true });
    rmSync(workDir, { recursive: true, force: true });
  });
  const config = join(configDir, "toolgate.config.json");
  writeFileSync(config, JSON.stringify(POLICY));
  const child = spawn(process.execPath,
    [cli, "--config", config, "--", process.execPath, fixture, join(workDir, "log")],
    { cwd: workDir, stdio: ["pipe", "pipe", "ignore"] });
  const closed = once(child, "close");
  child.stdout.resume();
  child.stdin.end(`${JSON.stringify(call(1, "read_note"))}\n`);
  await closed;
  assert.ok(existsSync(join(configDir, ".toolgate", "audit.jsonl")));
  assert.ok(!existsSync(join(workDir, ".toolgate")));
});

test("forwards SIGTERM and returns the child's exit code",
  { ...options, skip: process.platform === "win32" }, async (t) => {
    const proxy = start(t);
    proxy.send(list(1));
    await proxy.next();
    proxy.child.kill("SIGTERM");
    const [code] = await proxy.closed;
    assert.equal(code, 7);
  });
