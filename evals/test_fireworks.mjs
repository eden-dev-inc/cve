// Only loaded by the inert test wrapper. No endpoint is contacted.
import assert from "node:assert/strict";

const calls = [];
globalThis.fetch = async (url, init) => {
  assert.equal(url, "https://api.fireworks.ai/inference/v1/chat/completions");
  assert.equal(init.redirect, "error");
  const body = JSON.parse(init.body);
  assert.equal(body.temperature, 1);
  assert.equal(body.top_p, 1);
  assert.equal(body.top_k, 0);
  assert.equal(body.reasoning_effort, "low");
  assert.equal(new Headers(init.headers).get("authorization"), "Bearer inert-local-only");
  const limit = init.body.includes("task nonce") ? 4096 : 16384;
  assert.equal(body.max_tokens, limit - 50 * calls.length);
  assert.equal(body.stream_options.include_usage, true);
  const key = body.prompt_cache_isolation_key;
  assert.match(key, /^[0-9a-f]{64}$/);
  assert.equal(key, calls[0] ?? key);
  calls.push(key);
  const step = calls.length;
  const id = "test-" + step;
  const name = body.model.split("/").pop();
  const model = "accounts/test/models/" + (name === "changed" ? "unexpected" : name);
  const tools = body.messages.filter(m => m.role === "tool");
  const task = tools.length ? JSON.parse(tools[0].content) : {};
  const nonce = task.nonce ?? "accounting fixture";
  const paged = limit === 16384;
  const done = step === (paged ? 6 : 4);
  const read = step === 1 || (paged && step <= 3);
  let args;
  if (step === 1) {
    args = { path: "case/task.json" };
  } else if (read) {
    args = { path: task.source.replace(/src\/lib\.rs$/, "sdk/proof-toolchain.json") };
    if (step === 3) {
      const next = /next_offset=(\d+), total_bytes=(\d+)\]$/.exec(tools[1].content);
      assert.ok(Number(next[1]) > 0 && Number(next[2]) > 49000);
      args.offset = Number(next[1]);
    }
  } else if (step === (paged ? 4 : 2)) {
    if (paged) {
      assert.notEqual(tools[1].content, tools[2].content);
      assert.match(tools[2].content, /next_offset=/);
    }
    args = { path: task.source, content: "// " + nonce };
  } else {
    args = { path: "scope.md", content: nonce };
  }
  const decision = done ? { content: "OK" } : { tool_calls: [{
    id: "tool-" + step, index: 0, type: "function",
    function: { name: read ? "read_task" : "write_output", arguments: JSON.stringify(args) },
  }] };
  const chunk = { id, model, object: "chat.completion.chunk", created: 1 };
  const usage = { prompt_tokens: 100, completion_tokens: 50, total_tokens: 150,
    prompt_tokens_details: { cached_tokens: 10 }, completion_tokens_details: { reasoning_tokens: 20 } };
  const data = [
    { ...chunk, choices: [{ index: 0, delta: { role: "assistant", ...decision }, finish_reason: null }] },
    { ...chunk, choices: [{ index: 0, delta: {}, finish_reason: done ? "stop" : "tool_calls" }],
      usage: name === "missing" ? undefined : usage },
  ];
  if (name === "dropped") throw new Error("test: no reply");
  if (name === "interrupted") await new Promise(resolve => setTimeout(resolve, 120000));
  return new Response(data.map(row => "data: " + JSON.stringify(row) + "\n\n").join("") + "data: [DONE]\n\n",
    { headers: { "content-type": "text/event-stream" } });
};
