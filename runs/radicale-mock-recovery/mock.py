"""Scripted Responses endpoint used only in the isolated Radicale recovery run."""
import itertools
import json
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

calls = itertools.count(1)


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        n = next(calls)
        prompt = data["input"][1]["content"]
        path, line = re.search(r"File: (\S+), line (\d+)", prompt).groups()
        print(time.time(), "request", n, path, line, flush=True)
        # Leave time for the Postgres and agent Pod deletes during model requests.
        time.sleep({2: 3, 4: 16}.get(n, 0.5))
        if n == 1:
            name, args = "locate", {"path": path, "line": int(line)}
        else:
            name = "submit"
            args = {"label": 0, "rationale": "Scripted recovery test only.",
                    "evidence": [{"path": path, "start_line": int(line), "end_line": int(line)}]}
        tool = {"type": "function_call", "id": f"fc_{n}", "call_id": f"call_{n}",
                "name": name, "arguments": json.dumps(args), "status": "completed"}
        response = {"id": f"resp_{n}", "object": "response", "status": "completed",
                    "created_at": int(time.time()), "model": data["model"], "output": [tool],
                    "usage": {"input_tokens": 2000, "output_tokens": 100, "total_tokens": 2100}}
        body = json.dumps(response).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass


ThreadingHTTPServer(("0.0.0.0", 443), Handler).serve_forever()
