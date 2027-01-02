"""Private isolated transport for the pinned recipient workflow."""
import base64
import importlib.util
import json
from pathlib import Path
import sys


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main():
    api = load("_vate_workflow_api", Path(__file__).with_name("vate_recipient.py"))
    try:
        api._workflow_wrapper()
        request = json.loads(sys.stdin.buffer.read())
        if request["evaluator"] != "unified_workflow":
            raise api.AssessmentError("WORKER_PROTOCOL_ERROR", "unknown evaluator")
        root = Path(request["source_root"])
        identity = api._native_identity(root, "unified_workflow")
        evaluator = load("_vate_workflow", root / "reference/recipient-assessment/workflow_engine.py")
        scenario = base64.b64decode(request["payload"]["scenario"], validate=True)
        try:
            result = evaluator.assess_workflow(scenario)
        except ValueError as exc:
            raise api.AssessmentError("SCHEMA_INVALID", "invalid workflow scenario") from exc
        api._native_identity(root, "unified_workflow")
        response = {"evaluator": identity, "native_result": result}
    except api.AssessmentError as exc:
        response = {"error": {"code": exc.code, "detail": exc.detail}}
    except Exception as exc:
        response = {"error": {"code": "EVALUATOR_ERROR", "detail": type(exc).__name__}}
    print(json.dumps(response, ensure_ascii=True, allow_nan=False))


if __name__ == "__main__":
    main()
