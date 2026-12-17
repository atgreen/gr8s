#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Anthony Green
# SPDX-License-Identifier: Apache-2.0
"""Generate checksum-pinned apiextensions v1 protobuf descriptors and JSON tags."""
import argparse
import importlib.util
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("gr8s_schema", ROOT / "scripts/generate-podtemplate-schema.py")
shared = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shared)
EXTRA = {
    "crd.proto": ("apiextensions-api/v0.38.0/pkg/apis/apiextensions/v1/generated.proto", "37053e4bda74db444b61729d88b01d1642da7daebee2719f31dfeb45f89378bb"),
    "crd-types.go": ("apiextensions-api/v0.38.0/pkg/apis/apiextensions/v1/types.go", "3d15c7118fddac0f343f76160e241a6d9cc846014253d7bd69d7e3239d7c7912"),
    "jsonschema-types.go": ("apiextensions-api/v0.38.0/pkg/apis/apiextensions/v1/types_jsonschema.go", "6272adfd9cc77704025b4d23ca2ebb8b5e48c48f53e1baa4bec203db3ad8cc0a"),
}
PACKAGE = "k8s.io.apiextensions_api.pkg.apis.apiextensions.v1."


def main():
    """Lock actual wire field types, JSON spellings and non-pointer omission semantics."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, default=ROOT / "build/kubernetes-schema")
    args = parser.parse_args()
    shared.SOURCES.update(EXTRA)
    sources = shared.load_sources(args.cache)
    all_messages = shared.proto_messages(sources)
    pending = [PACKAGE + "CustomResourceDefinition", PACKAGE + "CustomResourceDefinitionList"]
    messages = {}
    while pending:
        name = pending.pop()
        if name in messages:
            continue
        messages[name] = all_messages[name]
        pending.extend(field["type"] for field in messages[name].values() if field["type"] not in shared.SCALARS)
    for filename in ["crd-types.go", "jsonschema-types.go"]:
        for structure in re.finditer(r"type (\w+) struct \{(.*?)^\}", sources[filename], re.S | re.M):
            fields = messages.get(PACKAGE + structure[1], {})
            for line in structure[2].splitlines():
                declaration = re.match(r"\s*\w+\s+(\S+)\s+`([^`]+)`", line)
                if not declaration:
                    continue
                number = re.search(r'protobuf:"[^,]+,(\d+),', declaration[2])
                tag = re.search(r'json:"([^\"]+)"', declaration[2])
                field = fields.get(number[1]) if number else None
                if not field or not tag or tag[1] == "-":
                    continue
                parts = tag[1].split(",")
                field["name"] = parts[0]
                if ("omitempty" in parts and not declaration[1].startswith("*")
                        and not field.get("repeated") and not field.get("mapKey")
                        and field["type"] in {"string", "bool", "int32", "int64", "float", "double"}):
                    field["omitEmpty"] = True
    result = {"kubernetesVersion": "v1.38.0", "sourceLicense": "Apache-2.0; Copyright The Kubernetes Authors",
              "sources": {name: {"url": shared.BASE + relative, "sha256": digest} for name, (relative, digest) in shared.SOURCES.items()},
              "messages": messages}
    output = ROOT / "schema/crd-wire-v1.json"
    output.write_text(json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n")
    print(f"Wrote {len(messages)} reachable CRD wire messages ({output.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
