#!/bin/sh
# SPDX-FileCopyrightText: 2026 Anthony Green
# SPDX-License-Identifier: Apache-2.0
#
# Fetch registry.k8s.io/pause:3.10 for this machine's architecture, pinned by its
# manifest digest, and write it as an OCI-layout image archive that gr8s embeds and
# imports into containerd before any Pod starts (podster-dp04). Every Pod's sandbox
# needs this image, and gr8's own containers name it, so a node that had to pull it
# made its first Pod wait for a registry.
#
#   scripts/fetch-pause-image.sh build/containerd/images/pause-3.10.tar
set -eu

output=${1:-build/containerd/images/pause-3.10.tar}
image=registry.k8s.io/pause:3.10
registry=https://registry.k8s.io/v2/pause
manifest_type=application/vnd.docker.distribution.manifest.v2+json

# The linux manifests of pause:3.10's index, sha256:ee6521f290b2168b6e0935a181d4cff9be1ac3f505666ef0e3c98fae8199917a.
case $(uname -m) in
  x86_64) manifest=sha256:7c38f24774e3cbd906d2d33c38354ccf787635581c122965132c9bd309754d4a ;;
  aarch64) manifest=sha256:e50b7059b633caf3c1449b8da680d11845cda4506b513ee7a2de00725f0a34a7 ;;
  *) echo "fetch-pause-image: unsupported architecture $(uname -m)" >&2; exit 1 ;;
esac

for command in curl sha256sum tar; do
  command -v "$command" >/dev/null || { echo "fetch-pause-image: missing $command" >&2; exit 1; }
done

work=$(mktemp -d "${TMPDIR:-/tmp}/gr8s-pause.XXXXXX")
trap 'rm -rf -- "$work"' EXIT INT TERM
blobs=$work/layout/blobs/sha256
mkdir -p "$blobs"

# fetch DIGEST URL: download URL as the blob DIGEST names, refusing other content.
fetch() {
  curl -fsSL --retry 3 -H "Accept: $manifest_type" -o "$blobs/${1#sha256:}" "$2"
  echo "${1#sha256:}  $blobs/${1#sha256:}" | sha256sum -c --quiet - ||
    { echo "fetch-pause-image: $2 isn't $1" >&2; exit 1; }
}

fetch "$manifest" "$registry/manifests/$manifest"
# The manifest names its config and layers by digest; each is fetched and checked.
grep -o '"digest": *"sha256:[0-9a-f]*"' "$blobs/${manifest#sha256:}" | grep -o 'sha256:[0-9a-f]*' > "$work/digests"
while read -r digest; do
  fetch "$digest" "$registry/blobs/$digest"
done < "$work/digests"

size=$(wc -c < "$blobs/${manifest#sha256:}" | tr -d ' ')
printf '{"imageLayoutVersion":"1.0.0"}\n' > "$work/layout/oci-layout"
printf '{"schemaVersion":2,"manifests":[{"mediaType":"%s","digest":"%s","size":%s,"annotations":{"io.containerd.image.name":"%s","org.opencontainers.image.ref.name":"3.10"}}]}\n' \
  "$manifest_type" "$manifest" "$size" "$image" > "$work/layout/index.json"

mkdir -p "$(dirname -- "$output")"
tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -cf "$output.pending" -C "$work/layout" .
mv -f "$output.pending" "$output"
echo "fetch-pause-image: wrote $image ($(uname -m)) to $output"
