import assert from "node:assert/strict";
import test from "node:test";
import { Type } from "typebox";
import { fileTools, measure, allowance, outputLimit } from "./pi_adapter.mjs";
import { counters } from "./fireworks.mjs";

test("Fireworks preserves zero and unknown and rejects conflicting subsets", () => {
  const u = { prompt_tokens: 120, completion_tokens: 30, prompt_tokens_details: { cached_tokens: 0 } };
  assert.deepEqual(counters(u), {
    input: 120, hits: 0, writes: 0, long_writes: 0, output: 30, reasoning: null, billed: null,
  });
  assert.equal(counters({ ...u, output_tokens_details: { reasoning_tokens: 0 } }).reasoning, 0);
  assert.equal(counters({ ...u, completion_tokens_details: { reasoning_tokens: 5 } }).reasoning, 5);
  for (const fields of [{ reasoning_tokens: 31 }, { cached_tokens: 10 }, { total_tokens: 149 },
    { cache_write_tokens: 1 }, { cache_creation_input_tokens: 1 },
    { prompt_tokens_details: { cached_tokens: 0, cache_write_tokens: 10 } }, { prompt_tokens_details: {} },
    { output_tokens_details: { reasoning_tokens: 6 }, completion_tokens_details: { reasoning_tokens: 7 } }])
    assert.throws(() => counters({ ...u, ...fields }));
});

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

test("bounded file and directory pages preserve UTF-8 and leave submission headroom", async () => {
  const value = ('a🌍é"\n\\\0').repeat(4300);
  const files = new Map([["descriptor", value], ["f".repeat(9000), ""]]);
  const [read] = fileTools(Type, files, {});
  const get = async args => (await read.execute("", { path: "descriptor", ...args })).content[0].text;
  for (const [path, expected] of [["descriptor", value], ["", [...files.keys()].sort().join("\n")]]) {
    let combined = "", offset = 0;
    while (true) {
      const part = await get({ path, offset });
      assert.ok(Buffer.byteLength(JSON.stringify(part)) <= 8192);
      assert.equal(allowance({ input_tokens: 65536, context_tokens: 65536, output_tokens: 16384 },
        500, 100, { text: part }), 16284);
      const more = /\n\[read_task truncated, next_offset=(\d+), total_bytes=(\d+)\]$/.exec(part);
      if (!more) { combined += part; break; }
      combined += part.slice(0, more.index);
      assert.equal(Number(more[2]), Buffer.byteLength(expected));
      assert.ok(Number(more[1]) > offset);
      offset = Number(more[1]);
      assert.equal(offset, Buffer.byteLength(combined));
    }
    assert.equal(combined, expected);
  }
  assert.match(await get({ limit: 4 }), /^a\n\[read_task truncated, next_offset=1,/);
  assert.equal(await get({ offset: Buffer.byteLength(value) }), "");
  for (const offset of [null, -1, 2, 3.5, "0", 1e8]) await assert.rejects(get({ offset }));
  for (const limit of [0, true, 1.3, 8193]) await assert.rejects(get({ limit }));
  await assert.rejects(get({ offset: 1, limit: 1 }));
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
