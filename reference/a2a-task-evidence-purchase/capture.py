"""Record local purchase histories and assess receipts for Tasks retrieved with the A2A SDK's GetTask."""
from __future__ import annotations

import argparse
import asyncio
import base64
from contextlib import ExitStack
from datetime import UTC, datetime
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from receive import (ADMISSION, AUTHORITY, EVIDENCE_TYPE, POSTS, UPSTREAM, assess, native_result,
                     read_bytes, select_source, sha, split_task)

CAPTURE_POLICY = "purchase-receipt-citation-v1"


def save(path: Path, value: dict) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def make_task(request: dict, post_raw: bytes, ledger: Path, ts_url: str) -> dict:
    from evidence_extension import (EXTENSION_URI, build_evidence_artifact_bundle,
                                    build_task_evidence_payload, seal_task_evidence)

    citation = "sha256:" + sha(post_raw)
    artifact = {"artifactId": request["transaction_id"], "name": request["action"],
                "parts": [{"text": citation}]}
    message = {"messageId": request["request_id"], "taskId": request["a2a_task_id"],
               "contextId": request["a2a_context_id"], "role": "ROLE_USER",
               "parts": [{"text": request["input_hash"]}]}
    stamp = datetime.now(UTC).isoformat()
    payload = build_task_evidence_payload(
        authority=AUTHORITY, task_id=request["a2a_task_id"], context_id=request["a2a_context_id"],
        transcript=[{"messageId": message["messageId"], "role": message["role"], "sequence": 0,
                     "partCommitment": sha(request["input_hash"].encode("ascii"))}],
        terminal_state="TASK_STATE_COMPLETED", capture_policy_id=CAPTURE_POLICY,
        seal_time=stamp, non_evidence_artifacts=[{"artifactId": artifact["artifactId"],
            "name": artifact["name"], "contentCommitment": sha(citation.encode("ascii"))}],
    )
    record = seal_task_evidence(payload, ledger_path=str(ledger), ts_url=ts_url)
    if record.capsule is None:
        raise ValueError(f"could not record task evidence: {record.failure_reason}")
    bundle = json.dumps(build_evidence_artifact_bundle(record), separators=(",", ":"), sort_keys=True).encode()
    metadata = {EXTENSION_URI: record.task_evidence_reference}
    evidence = {"artifactId": "task-evidence-bundle", "name": "task-evidence-bundle",
                "extensions": [EXTENSION_URI], "metadata": metadata,
                "parts": [{"mediaType": EVIDENCE_TYPE, "raw": base64.b64encode(bundle).decode("ascii")}]}
    return {"id": request["a2a_task_id"], "contextId": request["a2a_context_id"],
            "status": {"state": "TASK_STATE_COMPLETED", "timestamp": stamp}, "history": [message],
            "metadata": metadata, "artifacts": [artifact, evidence]}


async def get_task(task: dict, selected_id: str, executor) -> dict:
    """Retrieve a pre-recorded Task via JSON-RPC using the SDK's server and client."""
    import httpx
    from a2a.client import ClientConfig, create_client
    from a2a.server.context import ServerCallContext
    from a2a.server.request_handlers import DefaultRequestHandler
    from a2a.server.routes import add_a2a_routes_to_fastapi, create_agent_card_routes, create_jsonrpc_routes
    from a2a.server.tasks import InMemoryTaskStore
    from a2a.types import a2a_pb2 as pb
    from fastapi import FastAPI
    from google.protobuf.json_format import MessageToDict, ParseDict
    from server import build_agent_card

    endpoint = "http://purchase.example"
    store = InMemoryTaskStore()
    await store.save(ParseDict(task, pb.Task()), ServerCallContext())
    card = build_agent_card(endpoint)
    # The only call in this fixture retrieves a saved Task. No operation executor is invoked.
    handler = DefaultRequestHandler(executor, store, card)
    app = FastAPI()
    add_a2a_routes_to_fastapi(app, agent_card_routes=create_agent_card_routes(card),
                             jsonrpc_routes=create_jsonrpc_routes(handler, "/a2a"))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=endpoint) as http:
        config = ClientConfig(streaming=False, polling=True, httpx_client=http, supported_protocol_bindings=["JSONRPC"])
        client = await create_client(endpoint, client_config=config)
        return MessageToDict(await client.get_task(pb.GetTaskRequest(id=selected_id)))


def published_vector(source: Path) -> dict:
    from verifier import TrustConfig

    path = source / "examples/a2a-task-evidence/vectors/positive_vector.json"
    vector = json.loads(read_bytes(path))
    task = vector["finalTask"]
    bundle, _, business = split_task(task)
    keys = vector["trustConfig"]
    trust = TrustConfig({url: base64.b64decode(key) for url, key in keys["tsPubkeysB64"].items()},
                        {authority: frozenset(ids) for authority, ids in keys["authorizedSigners"].items()})
    checked = native_result(task, business, bundle, "reference-implementation-server", trust)
    return {"source_file_sha256": sha(read_bytes(path)),
            "archived_taskBinding": vector["verification"]["taskBinding"]["state"],
            "observed_taskBinding": checked.state("taskBinding"),
            "observed_artifact_ids": [a["artifactId"] for a in business],
            "projected_artifact_ids": [a["artifactId"] for a in bundle["taskEvidencePayload"]["nonEvidenceArtifacts"]]}


def capture(source: Path, output: Path) -> dict:
    from capsule_emit.signing import LocalKeypairSigner
    from local_ts import start_local_ts
    from server import TaskEvidenceExecutor

    admission_raw = read_bytes(ADMISSION)
    request = json.loads(admission_raw)["request"]
    output = output.resolve()
    if output.exists():
        raise FileExistsError(f"choose a new output directory: {output}")
    with TemporaryDirectory(dir=output.parent) as scratch, ExitStack() as services:
        ts = start_local_ts()
        # In the pinned example stop() joins the serving thread but leaves its listening socket open.
        services.callback(ts._server.server_close)
        services.callback(ts.stop)
        working = Path(scratch)
        packet = working / "packet"
        packet.mkdir()
        key = working / "producer.pem"
        receiver = {"authority": AUTHORITY, "producer_key": LocalKeypairSigner(key).key_id,
                    "ts_url": ts.url, "ts_public_key_pem": ts.public_key_pem.decode("ascii"),
                    "admission_file_sha256": sha(admission_raw)}
        save(packet / "receiver.json", receiver)
        with patch.dict("os.environ", {"CAPSULE_SIGNING_KEY_PATH": str(key)}):
            for name, path in POSTS.items():
                ledger = working / name / "ledger"
                task = make_task(request, read_bytes(path), ledger, ts.url)
                executor = TaskEvidenceExecutor(ledger_path=str(ledger), ts_url=ts.url)
                observed = asyncio.run(get_task(task, request["a2a_task_id"], executor))
                save(packet / f"{name}-task.json", observed)

        def review(name: str, receipt: str | None):
            return assess(read_bytes(packet / f"{name}-task.json"), receiver, admission_raw,
                          read_bytes(POSTS[receipt]) if receipt else None)

        results = {"upstream_revision": UPSTREAM, "upstream_positive_vector": published_vector(source),
                   "within": review("within", "within"), "over": review("over", "over"),
                   "before_delivery": review("within", None), "after_delivery": review("within", "within"),
                   "other_receipt": review("within", "over")}
        save(packet / "results.json", results)
        packet.rename(output)
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True, help="new directory for the recorded Tasks and public keys")
    args = parser.parse_args()
    select_source(args.upstream)
    results = capture(args.upstream, args.output)
    for name in ("within", "over", "before_delivery", "after_delivery", "other_receipt"):
        row = results[name]
        reason = row["not_assessed_reason"]
        detail = f"  not_assessed_reason={reason}" if reason is not None else ""
        print(f"{name:16s} taskBinding={row['upstream']['taskBinding']:4s}  "
              f"reported_amount={row['reported_amount']}{detail}")


if __name__ == "__main__":
    main()
