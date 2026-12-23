import assert from "node:assert/strict";
import { test } from "node:test";
import { redact } from "../src/redact.js";

const body = "A1b2C3d4E5f6G7h8I9j0K1l2";

test("masks each secret kind", () => {
  // Fake values are assembled at run time so secret scanners ignore this file.
  const cases: Array<[string, string]> = [
    ["OPENAI", "sk-" + "proj-" + body],
    ["ANTHROPIC", "sk-" + "ant-" + body],
    ["GITHUB", "ghp" + "_" + body],
    ["AWS", "AKIA" + "ABCDEFGHIJKLMNOP"],
    ["STRIPE", "sk_" + "live_" + body],
    ["JWT", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln"],
    ["PRIVATE_KEY", "-----BEGIN " + "PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"],
  ];
  for (const [kind, secret] of cases) {
    assert.deepEqual(redact(`x ${secret} y`), { value: `x [REDACTED:${kind}] y`, count: 1 }, kind);
  }
  assert.equal(redact(`Bearer ${body}`).value, "Bearer [REDACTED:BEARER]");
  assert.equal(redact(String.raw`a\nsk-` + body).count, 1);
});

test("leaves ordinary text alone", () => {
  const text = `task-${body} eyJnot.jwt bearer authentication`;
  assert.deepEqual(redact(text), { value: text, count: 0 });
});

test("walks nested data without mutating it", () => {
  const secret = "ghp" + "_" + body;
  const input = { content: [{ type: "text", text: secret }], [secret]: 1, n: null };
  const copy = structuredClone(input);
  const result = redact(input);
  assert.equal(result.count, 2);
  assert.ok(!JSON.stringify(result.value).includes(secret));
  assert.deepEqual(input, copy);
});
