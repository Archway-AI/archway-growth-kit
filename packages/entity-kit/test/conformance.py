"""Run from packages/entity-kit with node test/vectors.ts | python3 -B test/conformance.py."""
import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator


def single_scope_and_unique_ids(selection):
    refs = [item["ref"] for item in selection["items"]]
    scopes = {(ref["app"], ref["binding"], ref["kind"]) for ref in refs}
    return len(scopes) == 1 and len({ref["id"] for ref in refs}) == len(refs)


schema_path = Path(__file__).resolve().parent.parent / "selection.schema.json"
schema = json.loads(schema_path.read_text(encoding="utf-8"))
Draft202012Validator.check_schema(schema)
validator = Draft202012Validator(schema)
vectors = json.load(sys.stdin.buffer)
if not vectors:
    sys.exit("Expected selection vectors on stdin")

failures = []
for case in vectors:
    value = json.loads(case["inputJson"])
    schema_valid = validator.is_valid(value)
    parser_valid = schema_valid and single_scope_and_unique_ids(value)
    if schema_valid != case["schemaValid"] or parser_valid != case["parserValid"]:
        failures.append(
            f"{case['name']} expected schema={case['schemaValid']} parser={case['parserValid']}, "
            f"got schema={schema_valid} parser={parser_valid}"
        )

if failures:
    sys.exit("\n".join(failures))
print(f"{len(vectors)} selections passed Draft 2020-12 and scope/identity expectations")
