"""Record the two HTTP exchanges for the fixed example on an ephemeral loopback port."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check
import receive

EXTENSION = "https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/a2a/admission/v0.3"
MEDIA = "application/a2a+json"
TASK = "purchase-17"
CONTEXT = "order-17"


def body(value):
    return (json.dumps(value, indent=2, allow_nan=False) + "\n").encode()


def reference(kind, artifact):
    raw = json.dumps(artifact, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    return {
        "type": kind,
        "uri": {
            "admission_request": "urn:vate:example:purchase-cap-request",
            "admission_receipt": "urn:vate:example:purchase-cap-admission",
            "post_execution_receipt": "urn:vate:example:purchase-cap-report",
        }[kind],
        "media_type": "application/vate-" + kind.replace("_", "-") + "+json",
        "digest": {"alg": "sha-256", "value": hashlib.sha256(raw).hexdigest()},
    }


def message(identifier, text, phase, record, issuer, transaction, **fields):
    metadata = {
        "profile": record["profile"], "phase": phase, "transaction_id": transaction,
        "assurance_level": "AL2", "issuer": issuer, "issued_at": record["issued_at"], **fields,
    }
    msg = {
        "messageId": identifier, "role": "ROLE_AGENT", "parts": [{"text": text}],
        "extensions": [EXTENSION], "metadata": {EXTENSION: metadata},
    }
    if phase == "admission_requested":
        msg["role"] = "ROLE_USER"
    else:
        msg.update(taskId=TASK, contextId=CONTEXT)
    return msg


def envelopes(request, admission, report):
    txn = request["transaction_id"]
    sent = message("ask-17", "Check this purchase request.", "admission_requested",
                   request, request["principal"], txn, expires_at=request["expires_at"],
                   admission_request=reference("admission_request", request))
    ref = reference("admission_receipt", admission)
    issued = message("issued-17", "Narrowed admission available.", "admission_issued",
                     admission, admission["verifier"]["id"], txn, expires_at=admission["expires_at"],
                     decision=admission["decision"]["outcome"], admission_receipt=ref)
    done = message("reported-17", "Execution report available.", "post_execution_receipt_issued",
                   report, report["issuer"]["id"], txn, admission_receipt=ref,
                   post_execution_receipt=reference("post_execution_receipt", report))

    def task(state, msg):
        return {"id": TASK, "contextId": CONTEXT, "status": {"state": state, "message": msg}}

    return ({"message": sent, "configuration": {"returnImmediately": True}},
            {"task": task("TASK_STATE_WORKING", issued)}, task("TASK_STATE_COMPLETED", done))


def capture(destination: Path):
    files = check.fixed_files()
    start, later = check.inputs(files, json.loads(files["vectors.json"]), "S1")
    request, admission, report = map(json.loads, (start["request"], start["admission"], later["post"]))
    send, issued, completed = envelopes(request, admission, report)
    headers = {"A2A-Version": "1.0", "A2A-Extensions": EXTENSION}
    response_headers = {"Content-Type": MEDIA, "A2A-Extensions": EXTENSION}
    # Only these fixed methods, paths and bodies are served. Never connect to a fixture URI.
    routes = {
        "POST": ("/message:send", body(send), body(issued)),
        "GET": ("/tasks/" + TASK, b"", body(completed)),
    }
    observed = {}

    class Handler(BaseHTTPRequestHandler):
        timeout = 3

        def exchange(self):
            path, data, reply = routes[self.command]
            if self.path != path or self.headers.get("Content-Length", "0") != str(len(data)):
                self.send_error(400)
                return
            received = self.rfile.read(len(data))
            if received != data:
                self.send_error(400)
                return
            observed[self.command] = (received, {
                name: self.headers[name] for name in (*headers, "Content-Type") if name in self.headers
            })
            self.send_response(200)
            for name, value in response_headers.items():
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

        do_POST = do_GET = exchange

        def log_message(self, *args):
            pass

    destination.mkdir(mode=0o700)
    assessor = receive.RecipientAssessor(expected_api_contract=receive.API)
    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        try:
            for method in ("POST", "GET"):
                path, data, _ = routes[method]
                if method == "GET":
                    path = "/tasks/" + saved.choice["task_id"]
                connection = HTTPConnection(*server.server_address, timeout=5)
                try:
                    outgoing = dict(headers)
                    if data:
                        outgoing["Content-Type"] = MEDIA
                    connection.request(method, path, body=data or None, headers=outgoing)
                    response = connection.getresponse()
                    if response.status != 200:
                        raise RuntimeError(f"{method} failed ({response.status})")
                    raw = response.read()
                    received, fields = observed[method]
                    transport = {
                        "method": method, "path": path, "request_headers": fields,
                        "status": response.status,
                        "response_headers": {key: response.getheader(key) for key in response_headers
                                             if key in response.headers},
                    }
                    if method == "POST":
                        start.update(send=received, issued=raw, issued_http=body(transport))
                        initial = receive.read_issuance(start)
                        saved = receive.select(start, initial, assessor, {"checked": []})
                        for key, original in start.items():
                            (destination / (key.replace("_", "-") + ".json")).write_bytes(original)
                    else:
                        (destination / "completed-http.json").write_bytes(body(transport))
                        (destination / "completed.json").write_bytes(raw)
                        (destination / "post.json").write_bytes(later["post"])
                finally:
                    connection.close()
        finally:
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path, help="new directory for the captured bodies and headers")
    capture(parser.parse_args().destination)
