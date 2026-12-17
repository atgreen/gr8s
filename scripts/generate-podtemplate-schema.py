#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Anthony Green
# SPDX-License-Identifier: Apache-2.0
"""Generate PodTemplate wire and structural schemas from pinned Kubernetes sources."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
BASE = "https://raw.githubusercontent.com/kubernetes/"
SOURCES = {
    "events.proto": ("api/v0.38.0/events/v1/generated.proto", "a09e7182a921fa2e700fd20e8c2e1e8093a37e926d26d61c4654625698b77b07"),
    "events-types.go": ("api/v0.38.0/events/v1/types.go", "52722b21b689504b4259423726f2d63b7c1c7c3cacc3442f604da7a83a8e2a85"),
    "rbac.proto": ("api/v0.38.0/rbac/v1/generated.proto", "9fbd68d28f1cd8f1d373b7cf7a162c774de59fb81e4de1385e9d1ad4f66ed70f"),
    "rbac-types.go": ("api/v0.38.0/rbac/v1/types.go", "3658abf3696df3331f9f6cdec2f03947809c5d0a2c6258f0e691212786fdfb63"),
    "core-types.go": ("api/v0.38.0/core/v1/types.go", "7b9a37bc6807a9f4ba9d63d93fe7ebe5e14da07f4617eae1f61897800fe428d5"),
    "core.proto": ("api/v0.38.0/core/v1/generated.proto", "792c3730b2e49ba962b393c2193b362e555e3779fda8cd327a8ff544dca673e0"),
    "meta.proto": ("apimachinery/v0.38.0/pkg/apis/meta/v1/generated.proto", "47ed968e563d3523c2a072ef00e59206bab4a507074629fe57b980540b3144eb"),
    "resource.proto": ("apimachinery/v0.38.0/pkg/api/resource/generated.proto", "af7893239b5b0f21404738289bf112a2d26ab98d737682852aa2c4b6c5df428d"),
    "intstr.proto": ("apimachinery/v0.38.0/pkg/util/intstr/generated.proto", "3595eaaeb57a233568c50c9e16d81efa50238f63e9f7d8d00f18b188fa8fdcb2"),
    "runtime.proto": ("apimachinery/v0.38.0/pkg/runtime/generated.proto", "65aaf6e591ce90732d184ff893c807cf54e2e6ef8640260837614ee5ccf2b329"),
    "schema.proto": ("apimachinery/v0.38.0/pkg/runtime/schema/generated.proto", "f6c8cc582d36e639e022c9edc2faf213ab16fe07045fabf54f5edc2241eda3e5"),
    "swagger.json": ("kubernetes/v1.38.0/api/openapi-spec/swagger.json", "a5ffd0509edb2be823776fd0432bd480de8d0783038331a8087435c8ac1de66f"),
}
# Fields a v1.38 API server drops because their feature gate is off by default
# (alpha, or beta and off), as its dropDisabled*Fields strategies do. gr8s
# leaves them out of the wire and structural schemas, so it never stores them.
# Keyed by the definition's name after "io.k8s.api."; each field names its gate.
# Reviewed against v1.38.0's +featureGate markers and pkg/features defaults.
GATED_OFF = {
    "apps.v1.DeploymentSpec": {"scheduling": "WorkloadWithDeployment"},
    "authorization.v1.SelfSubjectAccessReviewSpec": {"authorizationOptions": "ConditionalAuthorization"},
    "authorization.v1.SubjectAccessReviewSpec": {"authorizationOptions": "ConditionalAuthorization"},
    "authorization.v1.SubjectAccessReviewStatus": {"conditionalDecision": "ConditionalAuthorization"},
    "batch.v1.JobSpec": {"scheduling": "WorkloadWithJob"},
    "batch.v1.PodFailurePolicyRule": {"name": "PodFailurePolicyName"},
    "core.v1.Container": {"hostCgroupNamespace": "CgroupNamespacesSupport"},
    "core.v1.EphemeralContainer": {"hostCgroupNamespace": "CgroupNamespacesSupport"},
    "core.v1.EphemeralContainerCommon": {"hostCgroupNamespace": "CgroupNamespacesSupport"},
    "core.v1.NodeRuntimeHandlerFeatures": {"cgroupNamespaces": "CgroupNamespacesSupport"},
    "core.v1.PersistentVolumeClaimStatus": {"healthStatus": "CSIVolumeHealth"},
    "core.v1.PodStatus": {"volumeStatuses": "CSIVolumeHealth,DynamicNodeLocalEphemeralVolumes"},
    "core.v1.PodSpec": {"evictionResponders": "EvictionRequestAPI", "podNetwork": "NetworkIsolatedPods"},
    "core.v1.SeccompProfile": {"oci": "SecurityProfileOCI"},
    "core.v1.SecurityContext": {"cgroupOptions": "CgroupOptions"},
    "core.v1.VolumeMount": {"bindMountOptions": "VolumeBindMountOptions"},
    "resource.v1.Counter": {"consumptionPolicy": "DRASharedConsumableCapacity"},
    "resource.v1.CounterRequirement": {"valueFrom": "DRASharedConsumableCapacity"},
    "resource.v1.DeviceClassSpec": {"extendedResourceRequest": "DRAExtendedResourceCapacity"},
    "resource.v1.DeviceRequestAllocationResult": {"consumedCounters": "DRASharedConsumableCapacity"},
    "storage.v1.CSINodeSpec": {"driverRegistrations": "CSIControllerGetNodeInfo"},
}


# Arrays v1.38's OpenAPI no longer lists as required although their Go json tag
# still has no omitempty, so upstream keeps writing them. gr8s's structural
# "required" is what makes it write an empty array (fill-required-arrays), so
# they stay required here and the wire output doesn't change.
ALWAYS_WRITTEN = {
    "authorization.v1.NonResourceRule": ["verbs"],
    "authorization.v1.ResourceRule": ["verbs"],
    "authorization.v1.SubjectRulesReviewStatus": ["nonResourceRules", "resourceRules"],
    "batch.v1.PodFailurePolicy": ["rules"],
    "storage.v1.CSINodeSpec": ["drivers"],
}


def gated_off(name):
    """The gated-off fields of a k8s.io.api.* message or io.k8s.api.* definition."""
    for prefix in ("k8s.io.api.", "io.k8s.api."):
        if name.startswith(prefix):
            return GATED_OFF.get(name[len(prefix):], {})
    return {}


def drop_gated_definitions(swagger_text):
    """Remove gated-off properties from swagger.json and keep always-written arrays required."""
    swagger = json.loads(swagger_text)
    for name, definition in swagger["definitions"].items():
        for field in gated_off(name):
            definition.get("properties", {}).pop(field, None)
            if field in definition.get("required", []):
                definition["required"].remove(field)
        if name.startswith("io.k8s.api."):
            for field in ALWAYS_WRITTEN.get(name[len("io.k8s.api."):], []):
                if field not in definition.setdefault("required", []):
                    definition["required"].append(field)
    return json.dumps(swagger)


# Messages whose generated.proto no longer declares their wire fields because Go
# marshals them by hand. v1.38 made FieldsV1's Raw private; FieldsV1.Marshal
# still writes it as field 1 (bytes), so managedFields keep their wire form.
HAND_MARSHALLED = {
    "k8s.io.apimachinery.pkg.apis.meta.v1.FieldsV1": {"1": {"name": "Raw", "type": "bytes"}},
}


SCALARS = {"string", "bytes", "bool", "int32", "int64", "uint32", "uint64", "sint32", "sint64", "fixed32", "fixed64", "sfixed32", "sfixed64", "float", "double"}


def load_sources(cache):
    """Read cached inputs or fetch them, rejecting any content that differs from the lock."""
    cache.mkdir(parents=True, exist_ok=True)
    result = {}
    for name, (relative, digest) in SOURCES.items():
        path = cache / name
        if not path.exists():
            path.write_bytes(urllib.request.urlopen(BASE + relative, timeout=60).read())
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError(f"Source checksum mismatch: {name}")
        result[name] = data.decode()
    if "swagger.json" in result:
        result["swagger.json"] = drop_gated_definitions(result["swagger.json"])
    return result


JSON_NAMES = {"aPIGroup": "apiGroup"}


def proto_messages(sources):
    """Extract flat go-to-protobuf message fields, checking every field declaration."""
    messages = {}
    for name, source in sources.items():
        if not name.endswith(".proto"):
            continue
        source = re.sub(r"/\*.*?\*/", "", source, flags=re.S)
        source = re.sub(r"//[^\n]*", "", source)
        package = re.search(r"package\s+([\w.]+);", source)[1]
        for match in re.finditer(r"message\s+(\w+)\s*\{([^{}]*)\}", source, re.S):
            fields = {}
            for declaration in match[2].split(";"):
                declaration = declaration.strip()
                if not declaration or declaration.startswith(("reserved ", "option ")):
                    continue
                item = re.fullmatch(r"(optional|repeated)\s+([.\w]+)\s+(\w+)\s*=\s*(\d+)(?:\s*\[.*\])?", declaration, re.S)
                mapping = re.fullmatch(r"map\s*<\s*(\w+)\s*,\s*([.\w]+)\s*>\s+(\w+)\s*=\s*(\d+)(?:\s*\[.*\])?", declaration, re.S)
                if not (item or mapping):
                    raise ValueError(f"Unsupported declaration in {match[1]}: {declaration}")
                cardinality, field_type, field_name, number = item.groups() if item else mapping.groups()
                if field_type not in SCALARS:
                    field_type = field_type.lstrip(".") if field_type.startswith(".") else package + "." + field_type
                # go-to-protobuf lowercases only the first letter of a Go name; JSON spells it apiGroup.
                field = {"name": JSON_NAMES.get(field_name, field_name), "type": field_type}
                if item and cardinality == "repeated":
                    field["repeated"] = True
                if mapping:
                    field["mapKey"] = cardinality
                fields[number] = field
            if not fields and package + "." + match[1] in HAND_MARSHALLED:
                fields = {number: dict(field) for number, field in HAND_MARSHALLED[package + "." + match[1]].items()}
            dropped = gated_off(package + "." + match[1])
            messages[package + "." + match[1]] = {number: field for number, field in fields.items() if field["name"] not in dropped}
    return messages


def references(value):
    """Yield every OpenAPI definition referenced by a structural schema."""
    if isinstance(value, dict):
        for key, item in value.items():
            if key == "$ref":
                yield item.rsplit("/", 1)[-1]
            else:
                yield from references(item)
    elif isinstance(value, list):
        for item in value:
            yield from references(item)


def structural(value):
    """Keep machine-readable constraints and merge keys, omitting upstream prose."""
    if isinstance(value, list):
        return [structural(item) for item in value]
    if not isinstance(value, dict):
        return value
    keep = {"$ref", "type", "format", "required", "items", "additionalProperties", "allOf", "anyOf", "oneOf", "enum", "minimum", "maximum", "minLength", "maxLength", "pattern", "minItems", "maxItems", "nullable"}
    result = {key: structural(item) for key, item in value.items() if key in keep or key.startswith("x-kubernetes-")}
    if "properties" in value:
        result["properties"] = {key: structural(item) for key, item in value["properties"].items()}
    return result


def main():
    """Write deterministic schemas reachable from PodTemplate and PodTemplateList."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, default=ROOT / "build/kubernetes-schema")
    args = parser.parse_args()
    sources = load_sources(args.cache)
    all_messages = proto_messages(sources)
    pending = ["k8s.io.api.core.v1.PodTemplate", "k8s.io.api.core.v1.Pod", "k8s.io.api.core.v1.Service", "k8s.io.api.core.v1.ServiceAccount", "k8s.io.api.core.v1.Event", "k8s.io.api.events.v1.Event"]
    pending.extend("k8s.io.api.rbac.v1." + kind for kind in ["Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding"])
    messages = {}
    while pending:
        name = pending.pop()
        if name in messages:
            continue
        messages[name] = all_messages[name]
        pending.extend(field["type"] for field in messages[name].values() if field["type"] not in SCALARS)
    # Generated Go protobuf writes non-pointer scalar zero values even where
    # the corresponding JSON field is omitted. Preserve pointer zero values.
    for source, package in [("core-types.go", "k8s.io.api.core.v1."), ("rbac-types.go", "k8s.io.api.rbac.v1."), ("events-types.go", "k8s.io.api.events.v1.")]:
        for structure in re.finditer(r"type (\w+) struct \{(.*?)^\}", sources[source], re.S | re.M):
            fields = messages.get(package + structure[1], {})
            for line in structure[2].splitlines():
                declaration = re.match(r"\s*\w+\s+(\S+)\s+`([^`]+)`", line)
                if not declaration or declaration[1].startswith("*"):
                    continue
                tags = declaration[2]
                number = re.search(r'protobuf:"[^,]+,(\d+),', tags)
                json_tag = re.search(r'json:"([^\"]+)"', tags)
                if number and json_tag and "omitempty" in json_tag[1].split(","):
                    field = fields.get(number[1])
                    if field and not field.get("repeated") and not field.get("mapKey") and field["type"] in {"string", "bool", "int32", "int64"}:
                        field["omitEmpty"] = True
    all_definitions = json.loads(sources["swagger.json"])["definitions"]
    for name, fields in messages.items():
        properties = all_definitions.get(name.replace("k8s.io.", "io.k8s.", 1), {}).get("properties", {})
        for field in fields.values():
            if properties and field["name"] not in properties:
                child = all_messages.get(field["type"], {})
                if not child or not all(item["name"] in properties for item in child.values()):
                    raise ValueError(f"Unmapped JSON field: {name}.{field['name']}")
                field["inline"] = True
    definitions = {}
    pending = ["io.k8s.api.core.v1.PodTemplate", "io.k8s.api.core.v1.PodTemplateList",
               "io.k8s.api.core.v1.Event", "io.k8s.api.core.v1.EventList",
               "io.k8s.api.events.v1.Event", "io.k8s.api.events.v1.EventList"]
    while pending:
        name = pending.pop()
        if name in definitions:
            continue
        definitions[name] = structural(all_definitions[name])
        pending.extend(references(definitions[name]))
    result = {"kubernetesVersion": "v1.38.0", "sourceLicense": "Apache-2.0; Copyright The Kubernetes Authors", "sources": {name: {"url": BASE + relative, "sha256": digest} for name, (relative, digest) in SOURCES.items()}, "messages": messages, "definitions": definitions}
    output = ROOT / "schema/podtemplate-v1.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n")
    print(f"Wrote {len(messages)} wire messages and {len(definitions)} structural definitions ({output.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
