"""Extract one optional A2A v1.0 exchange. No transport or URI resolution."""

from __future__ import annotations

import json
from pathlib import Path
import re
import sys

from jsonschema import Draft202012Validator, FormatChecker

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "reference/runtime-support"))
from vate_uri import is_absolute_uri

U = "https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/a2a/admission/v0.3"
PROFILE = "VATE-AL2-Verifier-Admission-v0.3"
ASK, ISSUE, REPORT = "admission_requested", "admission_issued", "post_execution_receipt_issued"
BODY = "application/a2a+json"
# Keep URI checking consistent with the adapter, regardless of installed format extras.
FORMATS = FormatChecker(formats=())
FORMATS.checks("uri")(is_absolute_uri)
SCHEMA = Draft202012Validator(json.loads(
    (ROOT / "schemas/a2a-vate-metadata.schema.json").read_bytes()), format_checker=FORMATS)
REFERENCE = SCHEMA.evolve(schema=SCHEMA.schema["$defs"]["artifact_reference"])
DIGEST = SCHEMA.evolve(schema=REFERENCE.schema["properties"]["digest"])
UNSUPPORTED = "unsupported_exchange"
CONFLICT = "placement_conflict"


class Stop(Exception):
    """A receiver decision, distinct from evaluator and package errors."""


def require(condition, reason="invalid_input"):
    if not condition:
        raise Stop(reason)


def obj(value):
    require(isinstance(value, dict))
    return value


def items(value):
    require(isinstance(value, list))
    return value


def text(value):
    return isinstance(value, str) and bool(value.strip())


def wire_object(value, *aliases):
    # Reject alternate protobuf spellings of fields we use. Two decoders
    # must not read different IDs or routes from the same A2A object.
    require(obj(value).keys().isdisjoint(aliases), UNSUPPORTED)
    return value


def declaration(card, settings):
    require(settings.get("extension") == U and settings.get("profile") == PROFILE, UNSUPPORTED)
    interfaces = items(wire_object(card, "supported_interfaces").get("supportedInterfaces"))
    # Only the routes without a tenant prefix are recorded by this client.
    require(any(obj(i).get("url") == settings["peer"] and "tenant" not in i
                and i.get("protocolBinding") == "HTTP+JSON" and i.get("protocolVersion") == "1.0"
                and i.keys().isdisjoint(("protocol_binding", "protocol_version")) for i in interfaces),
            UNSUPPORTED)
    advertised = items(obj(card.get("capabilities")).get("extensions", []))
    require(all(obj(entry).get("required", False) is False for entry in advertised), UNSUPPORTED)
    matches = [entry for entry in advertised if entry.get("uri") == U]
    require(len(matches) == 1, UNSUPPORTED)
    params = obj(matches[0].get("params", {}))
    require(PROFILE in items(params.get("profiles", []))
            and "reference_plus_digest" in items(params.get("accepted_reference_modes", []))
            and all(p in items(params.get("supported_phases", [])) for p in (ASK, ISSUE, REPORT)),
            UNSUPPORTED)


def headers(fields, *, request, has_body=True):
    names = {key.lower(): value for key, value in obj(fields).items()}
    require(len(names) == len(fields) and all(text(v) and "\n" not in v and "\r" not in v
                                               for v in names.values()), UNSUPPORTED)
    if request or "a2a-version" in names:
        require(names.get("a2a-version") == "1.0", UNSUPPORTED)
    if request or "a2a-extensions" in names:
        require(U in [s.strip() for s in names.get("a2a-extensions", "").split(",")], UNSUPPORTED)
    if has_body:
        require(re.fullmatch(re.escape(BODY) + r'(?:[ \t]*;[ \t]*charset=(?:utf-8|"utf-8"))?',
                             names.get("content-type", "").strip().lower()), UNSUPPORTED)


def http(record, method):
    require(obj(record).get("method") == method and record.get("status") == 200, UNSUPPORTED)
    require(text(record.get("path")))
    headers(record.get("request_headers"), request=True, has_body=method == "POST")
    headers(record.get("response_headers"), request=False)
    if method == "POST":
        require(record.get("path") == "/message:send", UNSUPPORTED)


def no_placement(container):
    require(U not in obj(obj(container).get("metadata", {})), CONFLICT)


def message_id(msg):
    mid = wire_object(msg, "message_id", "task_id", "context_id").get("messageId")
    require(text(mid))
    return mid


def message(msg, phase):
    message_id(msg)
    require(msg.get("role") == ("ROLE_USER" if phase == ASK else "ROLE_AGENT"), UNSUPPORTED)
    require(items(msg.get("parts")))
    for part in msg["parts"]:
        require(text(obj(part).get("text")) and not {"data", "raw", "url"}.intersection(part), UNSUPPORTED)
    extensions = items(msg.get("extensions", []))
    require(all(text(value) for value in extensions) and extensions.count(U) == 1, UNSUPPORTED)
    metadata = obj(msg.get("metadata", {}))
    require(U in metadata, UNSUPPORTED)
    data = obj(metadata[U])
    require(data.get("phase") == phase, UNSUPPORTED)
    require(data.get("profile") == PROFILE and data.get("assurance_level") == "AL2", UNSUPPORTED)
    # A second placement competes only once we have the required Message.
    for part in msg["parts"]:
        no_placement(part)
    return data


def task_message(task, phase, previous):
    wire_object(task, "context_id")
    status = obj(task.get("status"))
    state = "TASK_STATE_WORKING" if phase == ISSUE else "TASK_STATE_COMPLETED"
    require(status.get("state") == state, UNSUPPORTED)
    require("message" in status, UNSUPPORTED)
    msg = obj(status["message"])
    metadata = message(msg, phase)
    no_placement(task)
    for artifact in items(task.get("artifacts", [])):
        no_placement(artifact)
        require(U not in items(artifact.get("extensions", [])), CONFLICT)
        for part in items(artifact.get("parts", [])):
            no_placement(part)
    known = {item["messageId"]: item for item in previous}
    require(msg["messageId"] not in known, CONFLICT)
    known[msg["messageId"]] = msg
    for entry in items(task.get("history", [])):
        mid = message_id(entry)
        if mid in known:
            require(json.dumps(entry, sort_keys=True) == json.dumps(known[mid], sort_keys=True), CONFLICT)
        else:
            no_placement(entry)
            require(U not in items(entry.get("extensions", [])), CONFLICT)
            for part in items(entry.get("parts", [])):
                no_placement(part)
            known[mid] = entry
    return msg, metadata


def task_ids(choice, task, msg, request=None):
    for key, outer, nested, reason in (
        ("task_id", "id", "taskId", "task_mismatch"),
        ("context_id", "contextId", "contextId", "context_mismatch"),
    ):
        saved = choice.get(key)
        require(text(saved) and task.get(outer) == msg.get(nested) == saved, reason)
        if request is not None:
            require(request.get("a2a_" + key, saved) == saved, reason)
