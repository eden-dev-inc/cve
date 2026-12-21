// Private Fireworks transport for the pinned Pi OpenAI adapter.
import { createHash } from "node:crypto";
import { fsyncSync, writeSync } from "node:fs";
import { streamSimple } from "@earendil-works/pi-ai/api/openai-completions";

const baseUrl = "https://api.fireworks.ai/inference/v1";
const sha = s => createHash("sha256").update(s).digest("hex");
const count = x => Number.isSafeInteger(x) && x >= 0;
function check(value) {
  if (!value) throw new Error("Unverified Fireworks request or receipt");
}

// Read the wire usage before provider defaults collapse missing counters to zero.
export function counters(u) {
  const input = u.prompt_tokens, output = u.completion_tokens;
  const hits = u.prompt_tokens_details?.cached_tokens ?? u.cached_tokens ?? u.prompt_cache_hit_tokens;
  const writes = u.prompt_tokens_details?.cache_write_tokens ?? 0;
  const thinking = [u.completion_tokens_details?.reasoning_tokens,
    u.output_tokens_details?.reasoning_tokens, u.reasoning_tokens].filter(v => v != null);
  const reasoning = thinking[0] ?? null;
  check([input, output, hits, writes].every(count) && input + output > 0 && hits + writes <= input);
  check([u.cached_tokens, u.prompt_cache_hit_tokens].every(v => v === undefined || hits === v));
  check(u.total_tokens === undefined || u.total_tokens === input + output);
  check(thinking.every(v => count(v) && v === reasoning && v <= output));
  // This profile only covers the standard cache-read tariff.
  check([writes, u.cache_write_tokens, u.cache_creation_input_tokens]
    .every(v => v === undefined || v === 0));
  return { input: input - hits, hits, writes, long_writes: 0, output, reasoning, billed: null };
}

export function register(runtime, handoff) {
  const id = handoff.request_model;
  runtime.registerProvider("fireworks", {
    api: "openai-completions", apiKey: "FIREWORKS_API_KEY", baseUrl,
    models: [{ id, name: "Study endpoint", reasoning: true, input: ["text"],
      contextWindow: handoff.context_tokens, maxTokens: handoff.output_tokens,
      cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
      thinkingLevelMap: { off: null, minimal: null, low: "low", medium: null, high: null },
      compat: { supportsStore: false, supportsUsageInStreaming: true, maxTokensField: "max_tokens" } }],
  });
}

// The parent opens one private append-only file for this attempt. Neither
// request bodies, provider text, resource paths nor credentials go into it.
export function transport(handoff) {
  const { fd, request_model, response_model, cache_key, valid_until } = handoff;
  let current;
  let first = true;
  function record(event, detail) {
    const data = Buffer.from(JSON.stringify({ event, detail }) + "\n");
    check(writeSync(fd, data) === data.length);
    fsyncSync(fd);
  }
  function stream(model, context, options) {
    check(!current && model.id === request_model && model.baseUrl === baseUrl);
    const call = current = {};
    return streamSimple(model, context, {
      apiKey: process.env.FIREWORKS_API_KEY, signal: options.signal,
      maxRetries: 0, disableContinuation: true, cacheRetention: "none",
      maxTokens: options.maxTokens, reasoning: "low", temperature: 1,
      onPayload(payload) {
        check(payload.model === request_model && payload.stream === true && payload.stream_options?.include_usage);
        check(payload.reasoning_effort === "low" && payload.max_tokens === options.maxTokens);
        check(payload.tools.map(t => t.function.name).sort().join() === "read_task,write_output");
        Object.assign(payload, { top_k: 0, top_p: 1, prompt_cache_isolation_key: cache_key });
        options.onPayload(payload);
        call.body = JSON.stringify(payload);
      },
      async fetch(url, init) {
        check(String(url) === baseUrl + "/chat/completions" && init.method === "POST");
        check(process.ppid === handoff.parent && !options.signal?.aborted);
        check(call.body && call.body === init.body && !call.sent && Date.now() < Date.parse(valid_until));
        const detail = { body_sha256: sha(call.body), max_tokens: options.maxTokens,
          cache_sha256: sha(cache_key), sent: new Date().toISOString() };
        if (first) {
          // Only these two fields are expected to vary before a model responds.
          const shared = JSON.parse(init.body);
          delete shared.model;
          delete shared.prompt_cache_isolation_key;
          detail.first_request_sha256 = sha(JSON.stringify(shared));
          first = false;
        }
        record({ type: "call" }, detail);
        call.sent = true;
        return fetch(url, { ...init, redirect: "error" });
      },
      onProviderStreamEvent(chunk) {
        if (chunk.model) {
          check(chunk.model === response_model);
          call.model = chunk.model;
        }
        if (chunk.id) {
          check(typeof chunk.id === "string" && (!call.id || chunk.id === call.id));
          call.id = chunk.id;
        }
        const usage = chunk.usage ?? chunk.choices?.[0]?.usage;
        if (usage) {
          const next = counters(usage);
          check(!call.usage || JSON.stringify(call.usage) === JSON.stringify(next));
          call.usage = next;
        }
      },
    });
  }
  function finish(event) {
    const call = current;
    current = undefined;
    if (!call?.sent || !call.id || !call.model || !call.usage ||
        !["toolUse", "stop", "length"].includes(event.stop)) return;
    const measured = { type: "usage", stop: event.stop, ...call.usage };
    record(measured, { id_sha256: sha(call.id), response_sha256: sha(call.model) });
    return measured;
  }
  return { stream, finish, record };
}
