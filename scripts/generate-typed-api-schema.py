#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Anthony Green
# SPDX-License-Identifier: Apache-2.0
"""Generate wire and structural schemas for the API-only and review resources from pinned inputs.

Every group is pinned at Kubernetes v1.38."""
import argparse
import importlib.util
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("gr8s_schema", ROOT / "scripts/generate-podtemplate-schema.py")
shared = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shared)
PREFIX = "api/v0.38.0/"
EXTRA_SOURCES = {
    "coordination.proto": (PREFIX + "coordination/v1/generated.proto", "89e281a8a027ff6e50e7b014f62e7650f7bd88a582be244cf187bb4b625d0bb6"),
    "coordination-types.go": (PREFIX + "coordination/v1/types.go", "c5b0a013450117b3b9de51f3c0821497a3010f00bbb34d9bc6d96615244c250a"),
    "flowcontrol.proto": (PREFIX + "flowcontrol/v1/generated.proto", "69c624c0a2f489fd69b437022a8b3cec2b4ccf77b3c5acb01778c4702251671c"),
    "flowcontrol-types.go": (PREFIX + "flowcontrol/v1/types.go", "b1bc12788fd885ca112eea41aa53dbd59568167fd20cc8112df207b8bb3c1540"),
    "dra.proto": (PREFIX + "resource/v1/generated.proto", "95979f7778a0fa92f8bcbacfc36e76824057d47fa9df23794a343e294d7973e0"),
    "dra-types.go": (PREFIX + "resource/v1/types.go", "5ccb433effbdf248344556edd3f9f519495af4e96afb036d298850be6d5ed130"),
    "storagemigration.proto": (PREFIX + "storagemigration/v1/generated.proto", "48cbf23aef71ead9d1b1fa8fee23ea39e6d94cfed36bca5fe348f82aaea268ea"),
    "storagemigration-types.go": (PREFIX + "storagemigration/v1/types.go", "bd6a786d8859a6ab8939716967e590955014877b6c7fda940bef4c10813f5c5d"),
    "authorization.proto": (PREFIX + "authorization/v1/generated.proto", "5707e319b92cbcfa66358c640921c5b6cc7845d44a34b2de7f65356b1ed1ce21"),
    "authorization-types.go": (PREFIX + "authorization/v1/types.go", "3c35971a4d5d36f0506493f38e02ebf35b8029975c425478e7ac68a2db0a3905"),
    "authentication.proto": (PREFIX + "authentication/v1/generated.proto", "37bf29f2c3930ec8d2e70599562718bccb5665d4567722eda55586523eee2b28"),
    "authentication-types.go": (PREFIX + "authentication/v1/types.go", "8fbb5f382348ce65b965d8e111af56df003841dd1633fe229506df5078ae6ef1"),
    "admission.proto": (PREFIX + "admissionregistration/v1/generated.proto", "378cc3a55c800f5f133e2785af19c8be8b57ab783405cb4740c0ace33eaea5fa"),
    "autoscaling1.proto": (PREFIX + "autoscaling/v1/generated.proto", "ac2e2a073270bc913a064d11257c55d3f46e1560d856f2fff2cf7f7c027c38c3"),
    "autoscaling1-types.go": (PREFIX + "autoscaling/v1/types.go", "3bfbf8c10aeb03bb223865d3fc366ae47d49cbf6a14fed5936eb62f91c9626f0"),
    "autoscaling2.proto": (PREFIX + "autoscaling/v2/generated.proto", "cda13649a2bc6bf9a56ffb615b7113bedf167b43d132871a95f2c8311fe59fbe"),
    "autoscaling2-types.go": (PREFIX + "autoscaling/v2/types.go", "7083789e5a9bffb81ca11691a84a7f73853fb5e240fdcb63fdd132ba1f3ac1f6"),
    "apiregistration.proto": ("kube-aggregator/v0.38.0/pkg/apis/apiregistration/v1/generated.proto", "479631736e800008f0f1231e509f1269fd4d5ccc21b2691a11834fa07ee0f5f6"),
    "apiregistration-types.go": ("kube-aggregator/v0.38.0/pkg/apis/apiregistration/v1/types.go", "afe7e3f61040f2f6deb6e879bd544b958445bb7afc9076d5722284fd114e42ef"),
    "admission-types.go": (PREFIX + "admissionregistration/v1/types.go", "f2bcd11c1713d535a8602f0c0963a69ce1dd193a13eee396936fb1cc8f63fc10"),
}
TYPES = [("core-types.go", "k8s.io.api.core.v1."), ("coordination-types.go", "k8s.io.api.coordination.v1."),
         ("flowcontrol-types.go", "k8s.io.api.flowcontrol.v1."), ("dra-types.go", "k8s.io.api.resource.v1."),
         ("storagemigration-types.go", "k8s.io.api.storagemigration.v1."),
         ("authorization-types.go", "k8s.io.api.authorization.v1."), ("authentication-types.go", "k8s.io.api.authentication.v1."),
         ("admission-types.go", "k8s.io.api.admissionregistration.v1."),
         ("autoscaling1-types.go", "k8s.io.api.autoscaling.v1."), ("autoscaling2-types.go", "k8s.io.api.autoscaling.v2."),
         ("apiregistration-types.go", "k8s.io.kube_aggregator.pkg.apis.apiregistration.v1.")]
ROOTS = [package + kind for package, kinds in (
    ("k8s.io.api.core.v1.", ["NamespaceStatus", "Binding"]),
    ("k8s.io.api.coordination.v1.", ["Lease"]),
    ("k8s.io.api.autoscaling.v1.", ["HorizontalPodAutoscaler"]),
    ("k8s.io.api.autoscaling.v2.", ["HorizontalPodAutoscaler"]),
    ("k8s.io.api.flowcontrol.v1.", ["PriorityLevelConfiguration", "FlowSchema"]),
    ("k8s.io.api.resource.v1.", ["DeviceClass", "ResourceClaim", "ResourceClaimTemplate", "ResourceSlice", "DeviceTaintRule"]),
    ("k8s.io.api.storagemigration.v1.", ["StorageVersionMigration"]),
    ("k8s.io.api.admissionregistration.v1.", ["ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding",
                                              "MutatingAdmissionPolicy", "MutatingAdmissionPolicyBinding"]),
    ("k8s.io.api.authorization.v1.", ["SubjectAccessReview", "LocalSubjectAccessReview", "SelfSubjectAccessReview", "SelfSubjectRulesReview"]),
    ("k8s.io.api.authentication.v1.", ["TokenRequest", "TokenReview", "SelfSubjectReview"]),
    ("k8s.io.kube_aggregator.pkg.apis.apiregistration.v1.", ["APIService"]),
) for kind in kinds]
REVIEWS = {"NamespaceStatus", "Binding", "TokenRequest", "TokenReview", "SelfSubjectReview", "SubjectAccessReview", "LocalSubjectAccessReview",
           "SelfSubjectAccessReview", "SelfSubjectRulesReview"}


def resolve_full_sources(cache):
    """Complete the abbreviated digests from the admission generator's own lock entries."""
    for name, generator in (("admission", "generate-admission-schema.py"),):
        text = (ROOT / "scripts" / generator).read_text()
        for key in (name + ".proto", name + "-types.go"):
            EXTRA_SOURCES[key] = (EXTRA_SOURCES[key][0], re.search(r'"%s": \("[^"]+", "([0-9a-f]{64})"' % re.escape(key), text)[1])
    shared.SOURCES.update(EXTRA_SOURCES)
    return shared.load_sources(cache)


def definition_name(message):
    """Name a message's OpenAPI definition; Go's import path keeps the repository's hyphen there."""
    return message.replace("k8s.io.", "io.k8s.", 1).replace("kube_aggregator", "kube-aggregator")


def leaf_names(all_messages, fields):
    """Name the JSON fields a message contributes once its nested inline members flatten."""
    names = set()
    for field in fields.values():
        names.add(field["name"])
        child = all_messages.get(field["type"], {})
        names |= {name for name in leaf_names(all_messages, child)} if child and field.get("inline") else set()
    return names


def main():
    """Write only the wire and structural closure the existing schema files lack."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, default=ROOT / "build/kubernetes-typed")
    args = parser.parse_args()
    sources = resolve_full_sources(args.cache)
    all_messages = shared.proto_messages(sources)
    existing_messages, existing_definitions = set(), set()
    output = ROOT / "schema/typed-apis-v1.json"
    for path in (ROOT / "schema").glob("*-v1.json"):
        if path != output:
            schema = json.loads(path.read_text())
            existing_messages |= set(schema.get("messages", {}))
            existing_definitions |= set(schema.get("definitions", {}))
    pending, messages = list(ROOTS), {}
    while pending:
        name = pending.pop()
        if name in messages or name in existing_messages:
            continue
        messages[name] = all_messages[name]
        pending.extend(field["type"] for field in messages[name].values() if field["type"] not in shared.SCALARS)
    for source, package in TYPES:
        for structure in re.finditer(r"type (\w+) struct \{(.*?)^\}", sources[source], re.S | re.M):
            fields = messages.get(package + structure[1], {})
            for line in structure[2].splitlines():
                declaration = re.match(r"\s*\w+\s+(\S+)\s+`([^`]+)`", line)
                if not declaration or declaration[1].startswith("*"):
                    continue
                number = re.search(r'protobuf:"[^,]+,(\d+),', declaration[2])
                json_tag = re.search(r'json:"([^\"]+)"', declaration[2])
                if number and json_tag and "omitempty" in json_tag[1].split(","):
                    field = fields.get(number[1])
                    if field and not field.get("repeated") and not field.get("mapKey") and field["type"] in {"string", "bool", "int32", "int64"}:
                        field["omitEmpty"] = True
    all_definitions = json.loads(sources["swagger.json"])["definitions"]
    # Inline innermost messages first, so an outer inline member sees its child's flattened names.
    for _ in range(3):
        for name, fields in messages.items():
            properties = all_definitions.get(definition_name(name), {}).get("properties", {})
            for field in fields.values():
                if properties and field["name"] not in properties and not field.get("inline"):
                    folded = {key.lower(): key for key in properties}
                    if field["name"].lower() in folded:
                        field["name"] = folded[field["name"].lower()]
                    else:
                        child = all_messages.get(field["type"], messages.get(field["type"], {}))
                        if child and leaf_names(all_messages, child) & set(properties):
                            field["inline"] = True
    for name, fields in messages.items():
        properties = all_definitions.get(definition_name(name), {}).get("properties", {})
        for field in fields.values():
            if properties and field["name"] not in properties and not field.get("inline"):
                raise ValueError(f"Unmapped JSON field: {name}.{field['name']}")
    pending = [definition_name(root) for root in ROOTS]
    pending.extend(name + "List" for name in list(pending) if name.rsplit(".", 1)[1] not in REVIEWS)
    definitions = {}
    while pending:
        name = pending.pop()
        if name in definitions or name in existing_definitions:
            continue
        definitions[name] = shared.structural(all_definitions[name])
        pending.extend(shared.references(definitions[name]))
    result = {"kubernetesVersion": "v1.38.0", "sourceLicense": "Apache-2.0; Copyright The Kubernetes Authors",
              "sources": {key: {"url": shared.BASE + path, "sha256": digest} for key, (path, digest) in EXTRA_SOURCES.items()},
              "messages": messages, "definitions": definitions}
    output.write_text(json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n")
    print(f"Wrote {len(messages)} messages and {len(definitions)} definitions")


if __name__ == "__main__":
    main()
