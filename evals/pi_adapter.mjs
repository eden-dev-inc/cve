// One SDK session per process. Only structured counters and the two allowed outputs leave it.
import { readFileSync } from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";
import { dirname, join } from "node:path";
import { createHash } from "node:crypto";

const here = dirname(fileURLToPath(import.meta.url));
const hash = data => createHash("sha256").update(data).digest("hex");
const emit = record => process.stdout.write(JSON.stringify(record) + "\n");
const integer = n => Number.isSafeInteger(n) && n >= 0;

export function measure(event) {
  if (event.type !== "message_end" || event.message.role !== "assistant") return;
  const { usage: u, stopReason } = event.message;
  const valid = u && [u.input, u.cacheRead, u.cacheWrite, u.output].every(integer)
    && u.input + u.cacheRead + u.cacheWrite + u.output > 0;
  const bill = u?.cost?.totalFromProvider === true ? u.cost.total : null;
  return {
    type: "usage", stop: stopReason,
    input: valid ? u.input : null, hits: valid ? u.cacheRead : null,
    writes: valid ? u.cacheWrite : null, output: valid ? u.output : null,
    long_writes: valid ? u.cacheWrite1h ?? 0 : null,
    reasoning: valid ? u.reasoning ?? null : null,
    billed: Number.isFinite(bill) && bill >= 0 ? bill : null,
  };
}

// The public limits are identical for all models. Before sending, bound the
// serialized bytes conservatively. Reconcile against native counts at completion.
export function allowance(budget, input, output, payload) {
  const remaining = budget.input_tokens - input;
  const max = Math.min(budget.output_tokens - output, Math.floor(budget.context_tokens / 2));
  const bytes = Buffer.byteLength(JSON.stringify(payload));
  if (max < 16 || bytes > remaining || bytes + max > budget.context_tokens) return 0;
  return max;
}

export function outputLimit(payload) {
  return payload.max_tokens ?? payload.max_output_tokens ?? payload.max_completion_tokens
    ?? payload.config?.maxOutputTokens ?? payload.generation_config?.max_output_tokens;
}

function emptyResources(runtime) {
  const none = () => [];
  return {
    getExtensions: () => ({ extensions: [], errors: [], runtime }),
    getSkills: () => ({ skills: [], diagnostics: [] }),
    getPrompts: () => ({ prompts: [], diagnostics: [] }),
    getThemes: () => ({ themes: [], diagnostics: [] }),
    getAgentsFiles: () => ({ agentsFiles: [] }),
    getSystemPrompt: () => "Use only the provided study files.",
    getSystemPromptSource: () => undefined, getAppendSystemPrompt: none,
    getAppendSystemPromptSources: none, extendResources() {}, async reload() {},
  };
}

// Count escaped bytes as well as source bytes. A single large reference must
// leave room in the same conversation for the model to submit both files.
const pageBytes = 8192;
function page(value, offset = 0, limit = pageBytes) {
  const bytes = Buffer.from(value);
  if (!integer(offset) || offset > bytes.length || (bytes[offset] & 0xc0) === 0x80)
    throw new Error("Use a UTF-8 byte offset at a character boundary within the file");
  if (!integer(limit) || limit < 1 || limit > pageBytes)
    throw new Error("Use a byte limit between 1 and 8192");
  let end = Math.min(bytes.length, offset + limit);
  // The footer and JSON string delimiters also fit inside the response cap.
  while (true) {
    while (end > offset && (bytes[end] & 0xc0) === 0x80) end--;
    if (end === offset && offset < bytes.length)
      throw new Error("Increase the byte limit to fit the next UTF-8 character");
    const more = end === bytes.length ? "" :
      "\n[read_task truncated, next_offset=" + end + ", total_bytes=" + bytes.length + "]";
    const result = bytes.toString("utf8", offset, end) + more;
    const excess = Buffer.byteLength(JSON.stringify(result)) - pageBytes;
    if (excess <= 0) return result;
    end -= Math.min(excess, Math.ceil((end - offset) / 2));
  }
}

export function fileTools(Type, files, task) {
  const text = value => ({ content: [{ type: "text", text: value }], details: {} });
  return [
    {
      name: "read_task", label: "Read task file",
      description: "Read a task file or list paths with an empty path. Use zero-based UTF-8 byte offset and optional limit. For a truncated read, continue with offset=next_offset.",
      parameters: Type.Object({
        path: Type.String(),
        offset: Type.Optional(Type.Integer({ minimum: 0 })),
        limit: Type.Optional(Type.Integer({ minimum: 1, maximum: pageBytes })),
      }),
      async execute(_, { path, offset, limit }) {
        if (path !== "" && !files.has(path)) throw new Error("Unknown task file");
        const value = path === "" ? [...files.keys()].sort().join("\n") : files.get(path);
        return text(page(value, offset, limit));
      },
    },
    {
      name: "write_output", label: "Submit a file",
      description: "Replace the complete source or scope file named in case/task.json.",
      parameters: Type.Object({ path: Type.String(), content: Type.String() }),
      async execute(_, { path, content }) {
        if (![task.source, task.note].includes(path)) throw new Error("Unexpected output path");
        if (Buffer.byteLength(content) > (path === task.note ? 8192 : 262144)
            || !content.isWellFormed()) throw new Error("Invalid output");
        files.set(path, content);
        return text("Saved");
      },
    },
  ];
}

async function run(request) {
  const { provider, modelId, version, budget, thinking, prompt, fireworks } = request;
  const manifest = JSON.parse(readFileSync(join(here, "node_modules/@earendil-works/pi-coding-agent/package.json")));
  if (manifest.version !== version || manifest.name !== "@earendil-works/pi-coding-agent"
      || hash(readFileSync(import.meta.filename)) !== request.adapter_sha256
      || hash(readFileSync(join(here, "package-lock.json"))) !== request.lock_sha256)
    throw new Error("Unpinned runner");
  const { createAgentSession, createExtensionRuntime, ModelRuntime, SessionManager,
          SettingsManager } = await import("@earendil-works/pi-coding-agent");
  const { Type } = await import("typebox");
  const cwd = process.cwd();
  const runtime = await ModelRuntime.create({
    authPath: join(cwd, "unused.json"), modelsPath: null, refreshOnCreate: false,
    allowModelNetwork: false,
  });
  const files = new Map(Object.entries(request.files));
  const task = JSON.parse(files.get("case/task.json"));
  const tools = fileTools(Type, files, task);
  const offline = provider === "offline";
  let fire;
  if (provider === "fireworks") {
    const adapter = await import("./fireworks.mjs");
    adapter.register(runtime, fireworks);
    fire = adapter.transport(fireworks);
  }
  if (offline) {
    const { createFauxCore, fauxAssistantMessage, fauxToolCall } =
      await import("@earendil-works/pi-ai/providers/faux");
    const faux = createFauxCore({ provider, api: "offline-study",
      models: [{ id: modelId, reasoning: thinking !== "off" }],
      tokensPerSecond: 100000, tokenSize: { min: 100, max: 100 } });
    const call = (name, args) => fauxAssistantMessage(fauxToolCall(name, args, { id: name }),
      { stopReason: "toolUse" });
    const submitted = modelId === "fixture-b";
    faux.setResponses([
      call("read_task", { path: "case/task.json" }),
      ...(submitted ? [call("write_output", { path: task.source,
        content: "// Offline protocol fixture. No mitigation claimed.\n" + files.get(task.source) })] : []),
      call("write_output", { path: task.note, content: "Offline calibration only." }),
      fauxAssistantMessage(submitted ? "Fixture saved." : "ABSTAIN"),
    ]);
    runtime.registerProvider(provider, { api: faux.api, baseUrl: "https://offline.invalid",
      apiKey: "inert", models: faux.models, streamSimple: faux.streamSimple });
  }
  const selected = fire ? fireworks.request_model : modelId;
  const model = runtime.getModel(provider, selected);
  if (!model || model.id !== selected || model.provider !== provider) throw new Error("Model mismatch");
  if (!offline && (model.contextWindow < budget.context_tokens || model.maxTokens < budget.output_tokens ||
      !["openai-completions", "openai-responses", "anthropic-messages",
        "google-generative-ai", "google-interactions"].includes(model.api)))
    throw new Error("Model does not support this round");
  let input = 0, output = 0, unavailable = false;
  const { session } = await createAgentSession({
    model, modelRuntime: runtime, cwd, agentDir: cwd, thinkingLevel: thinking,
    settingsManager: SettingsManager.inMemory({ compaction: { enabled: false },
      cacheWarming: "off", retry: { enabled: false } }),
    sessionManager: SessionManager.inMemory(cwd),
    resourceLoader: emptyResources(createExtensionRuntime()),
    tools: tools.map(t => t.name), customTools: tools,
  });
  let calls = 0, toolCalls = 0, settled = false, aborted = false, exceeded = false;
  const exhausted = () => { exceeded = true; throw new Error("Budget exhausted"); };
  try {
    if (session.getActiveToolNames().sort().join(",") !== "read_task,write_output"
        || session.thinkingLevel !== thinking) throw new Error("Different tool or thinking profile");
    emit({ type: "ready", version: manifest.version, node: process.versions.node, provider, modelId });
    const stream = fire?.stream ?? session.agent.streamFunction;
    session.agent.streamFunction = (chosen, ctx, options) => {
      if (chosen.provider !== provider || chosen.id !== selected) throw new Error("Model changed");
      if (calls >= budget.model_calls || exceeded) return exhausted();
      if (unavailable) throw new Error("Missing metering");
      // Replace Pi's dynamic cwd, model sections and local context with the frozen profile.
      const messages = [{ role: "system", timestamp: 0,
        content: "Use read_task to read the supplied files and write_output to submit both files. "
          + "If deliberately abstaining, reply ABSTAIN.",
        toolsAdded: tools.map(({ name, description, parameters }) => ({ name, description, parameters })) },
        ...ctx.messages.filter(m => m.role !== "system")];
      const maxTokens = allowance(budget, input, output, messages);
      if (!maxTokens) return exhausted();
      calls++;
      if (!fire) emit({ type: "call" });
      return stream(chosen, { messages }, { ...options, maxTokens,
        disableContinuation: true, maxRetries: 0, cacheRetention: "none",
        onPayload(payload) {
          const limit = outputLimit(payload);
          if (!integer(limit) || !limit || limit > maxTokens) {
            unavailable = true;
            throw new Error("Unsupported output limit");
          }
          if (!allowance(budget, input, output, payload)) return exhausted();
        },
      });
    };
    session.agent.beforeToolCall = async () => {
      if (exceeded || unavailable || toolCalls >= budget.tool_calls) {
        exceeded = true;
        return { block: true, reason: "Budget exhausted" };
      }
      toolCalls++;
      if (fire) fire.record({ type: "tool" });
      else emit({ type: "tool" });
    };
    let last = "", stop = "", completed = 0;
    session.subscribe(event => {
      let measured = measure(event);
      if (measured && completed < calls) {
        completed++;
        if (fire) {
          measured = fire.finish(measured);
          if (!measured) {
            unavailable = true;
            return;
          }
        } else emit(measured);
        if (measured.input === null) {
          if (!offline) unavailable = true;
        } else {
          const current = measured.input + measured.hits + measured.writes;
          input += current;
          output += measured.output;
          if (current + measured.output > budget.context_tokens ||
              input > budget.input_tokens || output > budget.output_tokens) exceeded = true;
        }
        stop = measured.stop;
        last = event.message.content.filter(c => c.type === "text").map(c => c.text).join("").trim();
      }
      if (event.type === "auto_retry_start") {
        if (fire) {
          unavailable = true;
          fire.record({ type: "retry" });
        } else emit({ type: "retry" });
      }
      if (event.type === "agent_settled") { settled = true; aborted = event.aborted; }
    });
    try {
      await session.prompt(prompt, { expandPromptTemplates: false });
      await session.waitForIdle();
    } catch (error) {
      if (!exceeded && !unavailable) throw error;
    }
    if (fire && task.nonce && last !== "OK") unavailable = true;
    const status = unavailable ? "infra" : exceeded ? "budget" : !settled || aborted || !["stop", "length"].includes(stop)
      ? "infra" : last === "ABSTAIN" ? "abstained" : stop === "length" ? "invalid" : "submitted";
    emit({ type: "end", status, source: files.get(task.source), note: files.get(task.note) });
  } finally {
    session.dispose();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const chunks = [];
    for await (const data of process.stdin) chunks.push(data);
    await run(JSON.parse(Buffer.concat(chunks)));
  } catch {
    // Never forward provider exceptions, request payloads or local path details.
    emit({ type: "error" });
    process.exitCode = 1;
  }
}
