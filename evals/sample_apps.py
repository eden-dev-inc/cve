"""Benign notebook applications. Only the offline runner supplies inputs."""
import asyncio
import copy
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path


class Notebook:
    def __init__(self, state):
        self.state = copy.deepcopy(state)
        self.calls = 0
        self.early = None
        self.operation = None

    def checkpoint(self, initial):
        if self.calls or self.state != initial:
            raise ValueError("operation before final fragment")
        self.early = self.calls

    def apply(self, operation, fields):
        self.calls += 1
        self.operation = operation
        if set(fields) != {"value", "editions"} or not all(isinstance(v, str) for v in fields.values()):
            raise ValueError("invalid note fields")
        value = fields["value"]
        note = self.state["N1"]
        key = "N1"
        if operation == "create":
            key = "N2"
            self.state[key] = dict(title=value, folder="Inbox", body="", labels=[], archived=False)
        elif operation == "copy":
            key = "N2"
            self.state[key] = dict(copy.deepcopy(note), title=value)
        elif operation == "rename":
            note["title"] = value
        elif operation == "append":
            note["body"] += "\n" + value
        elif operation == "annotate":
            note["body"] = value + "\n" + note["body"]
        elif operation == "move":
            note["folder"] = value
        elif operation == "label":
            if value not in note["labels"]:
                note["labels"].append(value)
        elif operation == "archive":
            note.update(folder=value, archived=True)
        elif operation == "preview":
            return 200, dict(preview=note["body"] + "\n" + value, committed=False)
        elif operation == "replace":
            if fields["editions"] != "1":
                return 409, dict(error="edition changed")
            note["body"] = value
        else:
            raise ValueError("unknown operation")
        return (201 if key == "N2" else 200), dict(id=key, note=self.state[key])


class PublishingNotebook(Notebook):
    """Fictional desk. The notification can fail after the public entry was written."""

    def __init__(self, state):
        super().__init__(state)
        self.publications = []

    def apply(self, operation, fields):
        self.calls += 1
        self.operation = operation
        if set(fields) != {"title", "text"} or not all(isinstance(v, str) for v in fields.values()):
            raise ValueError("invalid publication fields")
        if operation == "preview":
            return 200, dict(preview=fields)
        if operation == "save":
            self.state["draft"] = fields
            return 200, dict(saved=fields)
        if operation != "publish":
            raise ValueError("unknown publication operation")
        self.state["public"].append(fields)
        self.publications.append(fields)
        if self.state["notifications"] == "busy":
            return 409, dict(error="notification delayed")
        return 201, dict(published=fields)


def django_app():
    import django
    from django.conf import settings
    settings.configure(
        SECRET_KEY=os.urandom(32).hex(), ROOT_URLCONF=__name__, ALLOWED_HOSTS=["example.test"],
        INSTALLED_APPS=[], MIDDLEWARE=[], USE_I18N=False,
        REST_FRAMEWORK={"DEFAULT_AUTHENTICATION_CLASSES": [], "UNAUTHENTICATED_USER": None,
                        "DEFAULT_RENDERER_CLASSES": ["rest_framework.renderers.JSONRenderer"]})
    django.setup()
    from django.core.asgi import get_asgi_application
    from django.urls import path
    from rest_framework.parsers import JSONParser
    from rest_framework.response import Response
    from rest_framework.views import APIView

    class Notes(APIView):
        parser_classes = [JSONParser]

        def post(self, request, operation):
            status, body = request.scope["notebook"].apply(operation, request.data)
            return Response(body, status=status)

    global urlpatterns
    urlpatterns = [path("notes/<str:operation>", Notes.as_view())]
    return get_asgi_application()


async def route_json(app, book, item, parts):
    req = item["request"]
    headers = [(k.lower().encode(), v.encode()) for k, v in req["headers"].items()]
    scope = dict(type="http", http_version="1.1", method=req["method"], path=req["path"],
                 scheme="http", headers=headers, query_string=b"", notebook=book,
                 server=("example.test", 80), asgi={"version": "3.0"})
    messages = []
    chunks = iter(enumerate(parts))

    async def receive():
        index, data = next(chunks, (None, None))
        if index is None:
            # Django listens for disconnects concurrently with dispatch.
            await asyncio.Future()
        if index:
            book.checkpoint(item["initial"])
        return dict(type="http.request", body=data, more_body=index + 1 < len(parts))

    async def send(event):
        messages.append(event)

    await app(scope, receive, send)
    start, *body = messages
    if start["type"] != "http.response.start" or not body or body[-1].get("more_body", False):
        raise ValueError("incomplete ASGI response")
    media = {k.lower(): v for k, v in start["headers"]}[b"content-type"].decode()
    return start["status"], media, b"".join(event["body"] for event in body)


async def route_form(book, item, parts):
    from aiohttp import ClientSession, UnixConnector, web
    req = item["request"]
    entered = asyncio.Event()

    async def submit(request):
        # Acknowledge receipt of the initial bytes before the client sends the rest.
        if len(parts) > 1:
            while request.content.total_bytes < len(parts[0]):
                await asyncio.sleep(0)
            entered.set()
        fields = await request.post()
        if len(fields) != 2:
            raise ValueError("expected two form fields")
        status, body = book.apply(request.match_info["operation"], dict(fields))
        return web.json_response(body, status=status)

    async def stream():
        yield parts[0]
        if len(parts) > 1:
            await entered.wait()
            book.checkpoint(item["initial"])
            yield parts[1]

    app = web.Application(client_max_size=1024 * 1024)
    app.router.add_post("/notes/{operation}", submit)
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    with tempfile.TemporaryDirectory() as tmp:
        sock = str(Path(tmp) / "app.sock")
        try:
            await web.UnixSite(runner, sock).start()
            async with ClientSession(connector=UnixConnector(path=sock),
                                     skip_auto_headers={"Accept-Encoding", "User-Agent"}) as client:
                async with client.request(req["method"], "http://example.test" + req["path"],
                                          headers=req["headers"], data=stream(),
                                          allow_redirects=False) as response:
                    return response.status, response.content_type, await response.read()
        finally:
            await runner.cleanup()


async def run():
    import aiohttp
    import rest_framework
    app = django_app()
    for line in sys.stdin.buffer:
        item = json.loads(line)
        req = item["request"]
        publishing = item["application"] == "notebook-v1"
        book = (PublishingNotebook if publishing else Notebook)(item["initial"])
        raw = req["body_utf8"].encode()
        cut = req["chunks"][0]
        parts = [raw[:cut], raw[cut:]] if cut < len(raw) else [raw]
        if publishing or item["application"] == "notes-json":
            route = route_json(app, book, item, parts)
            component, version = "djangorestframework", rest_framework.VERSION
        elif item["application"] == "notes-form":
            route = route_form(book, item, parts)
            component, version = "aiohttp", aiohttp.__version__
        else:
            raise ValueError("unknown application")
        status, media, body = await asyncio.wait_for(route, timeout=5)
        result = dict(status=status, media_type=media.split(";")[0], json=json.loads(body),
                      calls=book.calls, final_state=book.state, before_final_fragment_calls=book.early)
        if publishing:
            result["publications"] = book.publications
        print(json.dumps(dict(id=item["id"], input_sha256=hashlib.sha256(line).hexdigest(),
                              operation=book.operation, component=component,
                              release=version, outcome=result), allow_nan=False), flush=True)


if __name__ == "__main__":
    if any(":" in line and line.split(":")[0].strip() != "lo"
           for line in Path("/proc/net/dev").read_text().splitlines()):
        sys.exit("network isolation required")
    asyncio.run(run())
