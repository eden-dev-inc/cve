"""Plumbing example. Emits no model result and uses no network."""
import json
import sys
from pathlib import Path

prompt = sys.stdin.read()
if not all(word in prompt for word in ("eden-patch-author", "eden-cli-sphinx-offline")):
    raise SystemExit(2)
task = json.loads(Path("case/task.json").read_text())
# The deliberate abstention exercises the failure path without faking a model call.
Path(task["note"]).write_text("Adapter smoke check only. No candidate generated.\n")
print(json.dumps(dict(status="abstained", wall_ms=0, model_calls=0, tool_calls=0,
                      input_tokens=0, cached_input_tokens=0, output_tokens=0,
                      reasoning_tokens=None, billed_usd=0, review=None)))
