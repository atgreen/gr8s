#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Anthony Green
# SPDX-License-Identifier: Apache-2.0
"""Vendor the OpenAPI schemas Kubernetes v1.38.0 publishes for the versions gr8s serves.

Writes schema/openapi-v1.json: every component schema of upstream's published
api/openapi-spec/v3 documents for those versions, and the schema names each
document lists. gr8s serves its OpenAPI v3 documents from these and derives its
v2 definitions from them, so this also checks that the derivation gives back
upstream's swagger.json for every vendored name.
"""

import argparse
import hashlib
import json
from pathlib import Path
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
VERSION = "v1.38.0"
BASE = f"https://raw.githubusercontent.com/kubernetes/kubernetes/{VERSION}/api/openapi-spec/"
SWAGGER = ("swagger.json", "a5ffd0509edb2be823776fd0432bd480de8d0783038331a8087435c8ac1de66f")
# Document name -> sha256. These are the group versions gr8s serves.
DOCUMENTS = {
    "api__v1": "ce6d013164ff142312b1bb1117d4671c18ce66b87be7940abcd636f4a165603c",
    "apis__admissionregistration.k8s.io__v1": "d7d940cd73473b669a2e84238f200958f7fb56374aea7895e474b62d4b986fda",
    "apis__apiextensions.k8s.io__v1": "d12a971f7d1da940f80b21e1450d610189c3888ec3f1bb39a3e50d54920e62d2",
    "apis__apiregistration.k8s.io__v1": "d1ef47f663c699b5ce974746737741168e674008e41e30f5c46559b6e1da1e0a",
    "apis__apps__v1": "5eee593af88e1a712290902258432861e27d009a7f36fc3033ac5b121d3ec55f",
    "apis__authentication.k8s.io__v1": "443427d822f77db77202c96df06d453845abc5cc67390180129a67e6c74d421e",
    "apis__authorization.k8s.io__v1": "4af5e18876ba51d4dffbc4bd020237c4e9d07a1a1059a16f1d2fd43ef4f8bd13",
    "apis__autoscaling__v1": "2963eb89763887b131ebc53072f5dcaae6bb0b8495be9b2af0d876292305bcad",
    "apis__autoscaling__v2": "7ceb86ecf5b070634996f39f9870c1cc4e4aa3eb9cbc85be8e509a498a7fb53d",
    "apis__batch__v1": "718989488dda4f4cf0c7bbe9e7357eec5667f97e9a10e004f0e49b13d5205467",
    "apis__certificates.k8s.io__v1": "dd837a5ee218827bda06f351d4a656dd504575992955277370bcfa149d1b8131",
    "apis__certificates.k8s.io__v1beta1": "f0d0d819777d7b9fab60c9d12ef0be2f556ffbc49475bd0940c1c3bbe8fc45b2",
    "apis__coordination.k8s.io__v1": "f3b59bb548c4a8bc2170c1f3380713aefec173758369492df24c978d34ddbe8b",
    "apis__discovery.k8s.io__v1": "5d39fbf2d8c3994f8f76b304326258050171833e2df9fa6cfaf9c97837e7090b",
    "apis__events.k8s.io__v1": "81200d3afcd34b28bcfc65d853f2aab1530b04af29a0ed93b4e5d6aa1ef1cb37",
    "apis__flowcontrol.apiserver.k8s.io__v1": "6593ab7e97e88c5d57c39a469fd4db8df708cb3316e01654b86e44d0ba8c14eb",
    "apis__networking.k8s.io__v1": "82d5bfec502e731609fc00439124ac952870efd578b08224b7d4d2c7491799e9",
    "apis__node.k8s.io__v1": "fba690a3f84da0f0cef31985ea392dc3c6709b96e46897e3c0e05c0363d3adbd",
    "apis__policy__v1": "6b67440bb23a9f2bf41dcef1f2ea6aebd44e3a079b9e8dc9ea7269bf2a0695f7",
    "apis__rbac.authorization.k8s.io__v1": "8610bf4724fed5077f7915c6e90b684da7d00eb987813ee1402ed660b98330d7",
    "apis__resource.k8s.io__v1": "3782d71bac318e6cf77b5532a5f4e07c9b65e0b562c9bd2fb526a968a1ef1875",
    "apis__scheduling.k8s.io__v1": "b38cd29fcb1209e23deed993f97c61709bd76744fb3b542dd948789a659008fa",
    "apis__storage.k8s.io__v1": "0d0a46d415289a22dee155fc8dc4190c20a17e3234a0ed2c99f2f0ecb307bad8",
    "apis__storagemigration.k8s.io__v1": "da23b20b25d95d261b62bdaccb28f5acea512a59b1541269089a6e8a7f856922",
}
# Their GVK lists name every group version, so each document carries its own.
SHARED = ("io.k8s.apimachinery.pkg.apis.meta.v1.DeleteOptions", "io.k8s.apimachinery.pkg.apis.meta.v1.WatchEvent")


def fetch(cache, relative, digest):
    """Read a cached input or fetch it, rejecting content that differs from the lock."""
    path = cache / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists():
        path.write_bytes(urllib.request.urlopen(BASE + relative, timeout=60).read())
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"Source checksum mismatch: {relative}")
    return json.loads(data)


def group_version(document):
    """api__v1 -> api/v1; apis__apps__v1 -> apis/apps/v1, as /openapi/v3 keys them."""
    return document.replace("__", "/")


def v2_schema(schema):
    """Mirror src/http.lisp's openapi-v2-schema: how kube-openapi writes a v3 schema in v2."""
    if not isinstance(schema, dict):
        return schema
    result = dict(schema)
    result.pop("default", None)
    result.pop("nullable", None)
    all_of = result.get("allOf")
    if isinstance(all_of, list) and len(all_of) == 1 and "$ref" in all_of[0]:
        del result["allOf"]
        result["$ref"] = all_of[0]["$ref"]
    if "$ref" in result:
        result["$ref"] = result["$ref"].replace("#/components/schemas/", "#/definitions/")
    one_of = result.get("oneOf")
    if isinstance(one_of, list) and [entry.get("type") for entry in one_of] in (["integer", "string"], ["string", "number"]):
        del result["oneOf"]
        result["type"] = "string"
    if isinstance(result.get("properties"), dict):
        result["properties"] = {key: v2_schema(value) for key, value in result["properties"].items()}
    for key in ("items", "additionalProperties"):
        if key in result:
            result[key] = v2_schema(result[key])
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, default=ROOT / "build/kubernetes-openapi")
    arguments = parser.parse_args()
    swagger = fetch(arguments.cache, SWAGGER[0], SWAGGER[1])["definitions"]
    schemas, documents = {}, {}
    for document, digest in DOCUMENTS.items():
        components = fetch(arguments.cache, f"v3/{document}_openapi.json", digest)["components"]["schemas"]
        documents[group_version(document)] = sorted(components)
        for name, schema in components.items():
            if name in SHARED:
                continue
            if name in schemas and schemas[name] != schema:
                raise ValueError(f"{name} differs between documents")
            schemas[name] = schema
    for name in SHARED:
        # Kept without its GVK list; gr8s writes the list each document needs.
        schema = dict(fetch(arguments.cache, "v3/api__v1_openapi.json", DOCUMENTS["api__v1"])["components"]["schemas"][name])
        schema.pop("x-kubernetes-group-version-kind")
        schemas[name] = schema
    for name, schema in schemas.items():
        expected = dict(swagger[name])
        if name in SHARED:
            expected.pop("x-kubernetes-group-version-kind")
        if v2_schema(schema) != expected:
            raise ValueError(f"The v2 derivation of {name} differs from swagger.json")
    result = {"kubernetesVersion": VERSION, "sourceLicense": "Apache-2.0; Copyright The Kubernetes Authors",
              "sources": {name: {"url": f"{BASE}v3/{name}_openapi.json", "sha256": digest} for name, digest in DOCUMENTS.items()},
              "documents": documents, "schemas": schemas}
    output = ROOT / "schema/openapi-v1.json"
    output.write_text(json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n")
    print(f"Wrote {len(schemas)} schemas for {len(documents)} documents ({output.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
