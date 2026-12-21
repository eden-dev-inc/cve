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
  const tool = body.messages.find(m => m.role === "tool");
  const task = tool ? JSON.parse(tool.content) : {};
  const nonce = task.nonce ?? "accounting fixture";
  const args = step === 1 ? { path: "case/task.json" } :
    step === 2 ? { path: task.source, content: "// " + nonce } :
    { path: "scope.md", content: nonce };
  const decision = step === 4 ? { content: "OK" } : { tool_calls: [{
    id: "tool-" + step, index: 0, type: "function",
    function: { name: step === 1 ? "read_task" : "write_output", arguments: JSON.stringify(args) },
  }] };
  const chunk = { id, model, object: "chat.completion.chunk", created: 1 };
  const usage = { prompt_tokens: 100, completion_tokens: 50, total_tokens: 150,
    prompt_tokens_details: { cached_tokens: 10 }, completion_tokens_details: { reasoning_tokens: 20 } };
  const data = [
    { ...chunk, choices: [{ index: 0, delta: { role: "assistant", ...decision }, finish_reason: null }] },
    { ...chunk, choices: [{ index: 0, delta: {}, finish_reason: step === 4 ? "stop" : "tool_calls" }],
      usage: name === "missing" ? undefined : usage },
  ];
  if (name === "dropped") throw new Error("test: no reply");
  if (name === "interrupted") await new Promise(resolve => setTimeout(resolve, 120000));
  return new Response(data.map(row => "data: " + JSON.stringify(row) + "\n\n").join("") + "data: [DONE]\n\n",
    { headers: { "content-type": "text/event-stream" } });
};
