#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Anthony Green
# SPDX-License-Identifier: Apache-2.0
"""Generate pinned quota, limit, RuntimeClass and PriorityClass wire and structural schemas."""

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
SOURCES = {
    "node.proto": ("api/v0.38.0/node/v1/generated.proto", "c5ae40e83b562d20ea891a1eaa91cfae3c05675054e5efe7bf3b07700c7f7f11"),
    "node-types.go": ("api/v0.38.0/node/v1/types.go", "f7d4b1727360ac0496369c571ebe0d025bb6c0acca62fc98fa9865632feea811"),
    "scheduling.proto": ("api/v0.38.0/scheduling/v1/generated.proto", "57d16b7a9a253ae686a7cc8d2fd79d5e26cb3855e96bde19dd511ef022cd42df"),
    "scheduling-types.go": ("api/v0.38.0/scheduling/v1/types.go", "d0d9e1d9521fad5f79a50dd8c299bd89e73a49ca544d0e1f7c71bbb5cf06871b"),
}
ROOTS = ["k8s.io.api.core.v1.ResourceQuota", "k8s.io.api.core.v1.LimitRange",
         "k8s.io.api.node.v1.RuntimeClass", "k8s.io.api.scheduling.v1.PriorityClass",
         "k8s.io.api.core.v1.Node"]
TYPE_SOURCES = [("core-types.go", "k8s.io.api.core.v1."), ("node-types.go", "k8s.io.api.node.v1."),
                ("scheduling-types.go", "k8s.io.api.scheduling.v1.")]


def main():
    """Verify source checksums and write only definitions absent from the core schema."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, default=ROOT / "build/kubernetes-policy")
    parser.add_argument("--core-cache", type=Path, default=ROOT / "build/kubernetes-schema")
    args = parser.parse_args()
    spec = importlib.util.spec_from_file_location("core_generator", ROOT / "scripts/generate-podtemplate-schema.py")
    core = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(core)
    sources = core.load_sources(args.core_cache)
    args.cache.mkdir(parents=True, exist_ok=True)
    for name, (relative, digest) in SOURCES.items():
        path = args.cache / name
        if not path.exists():
            path.write_bytes(urllib.request.urlopen(core.BASE + relative, timeout=60).read())
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError("Source checksum mismatch: " + name)
        sources[name] = data.decode()
    baseline = json.loads((ROOT / "schema/podtemplate-v1.json").read_text())
    all_messages = core.proto_messages(sources)
    pending, messages = ROOTS[:], {}
    while pending:
        name = pending.pop()
        if name in messages or name in baseline["messages"]:
            continue
        messages[name] = all_messages[name]
        pending.extend(f["type"] for f in messages[name].values() if f["type"] not in core.SCALARS)
    for source, package in TYPE_SOURCES:
        for structure in re.finditer(r"type (\w+) struct \{(.*?)^\}", sources[source], re.S | re.M):
            fields = messages.get(package + structure[1], {})
            for line in structure[2].splitlines():
                declaration = re.match(r"\s*\w+\s+(\S+)\s+`([^`]+)`", line)
                if not declaration or declaration[1].startswith("*"):
                    continue
                number = re.search(r'protobuf:"[^,]+,(\d+),', declaration[2])
                tag = re.search(r'json:"([^\"]+)"', declaration[2])
                if number and tag and "omitempty" in tag[1].split(","):
                    f = fields.get(number[1])
                    if f and not f.get("repeated") and not f.get("mapKey") and f["type"] in {"string", "bool", "int32", "int64"}:
                        f["omitEmpty"] = True
    all_definitions = json.loads(sources["swagger.json"])["definitions"]
    pending = [n.replace("k8s.io.", "io.k8s.", 1) for n in ROOTS]
    pending.extend(name + "List" for name in list(pending))
    definitions = {}
    while pending:
        name = pending.pop()
        if name in definitions or name in baseline["definitions"]:
            continue
        definitions[name] = core.structural(all_definitions[name])
        pending.extend(core.references(definitions[name]))
    result = {"kubernetesVersion": "v1.38.0", "sourceLicense": "Apache-2.0; Copyright The Kubernetes Authors",
              "sources": {n: {"url": core.BASE + p, "sha256": d} for n, (p, d) in SOURCES.items()},
              "messages": messages, "definitions": definitions}
    output = ROOT / "schema/policy-v1.json"
    output.write_text(json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n")
    print(f"Wrote {len(messages)} messages and {len(definitions)} definitions")


if __name__ == "__main__":
    main()
