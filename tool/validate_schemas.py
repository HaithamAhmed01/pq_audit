"""Validate pq_audit output against the official CycloneDX 1.6 and SARIF 2.1.0
JSON schemas. Used by CI; run: python3 -I tool/validate_schemas.py SCHEMA_DIR CBOM SARIF
"""
import json
import pathlib
import sys

from jsonschema import Draft7Validator
from jsonschema.validators import validator_for
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT7

schema_dir = pathlib.Path(sys.argv[1])
registry = Registry()
for name in ["spdx.schema.json", "jsf-0.82.schema.json", "bom-1.6.schema.json"]:
    schema = json.loads((schema_dir / name).read_text())
    res = Resource.from_contents(schema, default_specification=DRAFT7)
    registry = registry.with_resource(name, res)
    if "$id" in schema:
        registry = registry.with_resource(schema["$id"], res)

failed = False
for label, schema_name, doc in [
    ("CBOM", "bom-1.6.schema.json", sys.argv[2]),
    ("SARIF", "sarif-schema-2.1.0.json", sys.argv[3]),
]:
    schema = json.loads((schema_dir / schema_name).read_text())
    errors = list(validator_for(schema, default=Draft7Validator)(schema, registry=registry).iter_errors(
        json.loads(pathlib.Path(doc).read_text())))
    print(f"{label}: {len(errors)} schema errors")
    for e in errors[:20]:
        print("  ", list(e.path), e.message[:300])
    failed |= bool(errors)
sys.exit(1 if failed else 0)
