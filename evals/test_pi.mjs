import assert from "node:assert/strict";
import test from "node:test";
import { Type } from "typebox";
import { fileTools, measure, allowance, outputLimit } from "./pi_adapter.mjs";

test("file tools can only read the supplied map and write the task's two outputs", async () => {
  const files = new Map([["task", "unchanged"], ["src", ""], ["note", ""]]);
  const [read, write] = fileTools(Type, files, { source: "src", note: "note" });
  assert.deepEqual([read.name, write.name], ["read_task", "write_output"]);
  for (const path of ["outside", "../other", "__proto__"]) {
    await assert.rejects(read.execute("", { path }));
    await assert.rejects(write.execute("", { path, content: "text" }));
  }
  await assert.rejects(write.execute("", { path: "task", content: "text" }));
  await assert.rejects(write.execute("", { path: "note", content: "a".repeat(8193) }));
  await write.execute("", { path: "src", content: "trial" });
  assert.equal((await read.execute("", { path: "src" })).content[0].text, "trial");
  assert.equal(files.get("task"), "unchanged");
});

test("stream updates and agent_end do not duplicate final counters or leak content", () => {
  const message = { role: "assistant", stopReason: "stop", content: "omitted",
    usage: { input: 100, output: 60, reasoning: 30, cacheRead: 20, cacheWrite: 10, cacheWrite1h: 2,
      cost: { total: 0.8 } } };
  for (const type of ["agent_end", "turn_end", "message_update", "agent_settled"])
    assert.equal(measure({ type, message }), undefined);
  const event = { type: "message_end", message };
  assert.deepEqual(measure(event), { type: "usage", input: 100, hits: 20, writes: 10,
    long_writes: 2, output: 60, reasoning: 30, billed: null, stop: "stop" });
  message.usage.cost.totalFromProvider = true;
  assert.equal(measure(event).billed, 0.8);
  message.usage = { input: 0, cacheRead: 0, cacheWrite: 0, output: 0 };
  assert.equal(measure(event).input, null);
});

test("context, tool content and remaining tokens bound the next request", () => {
  const b = { context_tokens: 64, input_tokens: 100, output_tokens: 32 };
  assert.equal(allowance(b, 10, 4, { text: "a" }), 28);
  assert.equal(allowance(b, 10, 4, { text: "å".repeat(14) }), 0);
  assert.equal(allowance(b, 99, 0, {}), 0);
  assert.equal(allowance(b, 0, 32, {}), 0);
  for (const payload of [{ max_tokens: 64 }, { max_completion_tokens: 64 },
    { max_output_tokens: 64 }, { config: { maxOutputTokens: 64 } },
    { generation_config: { max_output_tokens: 64 } }])
    assert.equal(outputLimit(payload), 64);
  assert.equal(outputLimit({}), undefined);
});
