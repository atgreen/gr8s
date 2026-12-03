<!--
SPDX-FileCopyrightText: 2026 Anthony Green
SPDX-License-Identifier: Apache-2.0
-->
# Kubernetes Enhancement (KEP) coverage

This document records, release by release, which upstream Kubernetes Enhancement
Proposals (KEPs) gr8s implements, with evidence: the code, a test, and where
possible a live probe or conformance case. It complements the
[compatibility gaps](k3s-gap-inventory.md) and the [API reference](kubernetes-surface.md).
Partial and missing entries are the work list.

gr8s targets Kubernetes v1.37, so the authority is what a v1.37 cluster turns
on: GA features, which no one can turn off. Releases are listed newest
first. A KEP is filed under the release in which it reached GA. Going newest first
also settles superseded KEPs: their replacement is met before them.

Reviewed on 2026-12-02 against v1.37.2 and gr8s `main` as of
[#747](https://github.com/atgreen/gr8s/pull/747).

## Summary

| Release | GA KEPs | In scope | Implemented | Partial | Missing | Not applicable |
|---|---|---|---|---|---|---|
| [v1.37](#v137) | 20 | 14 | 3 | 8 | 3 | 6 |

Older releases are not reviewed yet.

## Method

KEP metadata comes from `kubernetes/enhancements` and feature gates from the
v1.37.2 tag of `kubernetes/kubernetes`. The scripts are in `scripts/kep-coverage/`:

```sh
git clone --depth 1 https://github.com/kubernetes/enhancements.git /tmp/enhancements
git clone --depth 1 --branch v1.37.2 --filter=blob:none --sparse \
    https://github.com/kubernetes/kubernetes.git /tmp/k8s
git -C /tmp/k8s sparse-checkout set --no-cone '/pkg/features/kube_features.go' \
    '/staging/src/k8s.io/*/pkg/features/kube_features.go'
python3 -I scripts/kep-coverage/kep_metadata.py /tmp/enhancements keps.json
python3 -I scripts/kep-coverage/feature_gates.py gates.json $(find /tmp/k8s -name kube_features.go)
```

For an older release, clone that release's tag and pass `--release` (for example
`--release 1.36`): upstream removes a gate a few releases after it goes GA, so a
newer source no longer lists it.

A KEP's milestones in `kep.yaml` say what its authors planned, not what shipped.
So a KEP counts as GA in a release only when its feature gates went GA in that
release. A KEP with no gate counts by its `stable` milestone.

Not every KEP marked "stable: v1.37" counts:

- Seven had gates that were still beta in v1.37.2, so they are not GA there:
  - 4020 Unknown Version Interoperability Proxy
  - 4827 Component Statusz
  - 4828 Component Flagz
  - 3721 env files
  - 4680 Resource Health Status
  - 5532 Restart All Containers
  - 5278 Nominated node name for an expected placement
- Two never merged: 5325 and 5501 are listed below as not applicable.

Each entry gives:

- **Scope:**
  - *in scope*: something an API server, scheduler, controller or kubelet must provide;
  - *not applicable*: kubectl-only, a refactor of upstream's own code, or never shipped;
  - *replaced on purpose*: gr8s meets the contract another way (see the
    [compatibility gaps](k3s-gap-inventory.md)).
- **Status:** implemented, partial or missing, for in-scope entries.

## v1.37

### Implemented

| KEP | Title | Evidence |
|---|---|---|
| [4762](https://kep.k8s.io/4762) | Arbitrary FQDN as a Pod's hostname (`spec.hostnameOverride`) | **Code:** `src/kubelet/pod-hostname.lisp`: `validate-pod-hostname-fields`, `pod-runtime-hostname`, `pod-runtime-domain`, `validate-pod-hostname-update`. **Test:** `pod-hostname-test.lisp` `hostname-override-replaces-the-hostname-and-drops-the-domain`. **Live:** the override is accepted; it is refused with `setHostnameAsFQDN` and refused when not RFC 1123. |
| [5311](https://kep.k8s.io/5311) | Relaxed validation for Service names | **Code:** `src/controllers/services.lisp` validates names as RFC 1123 labels. **Test:** `generated-pod-names-test.lisp` `http-resource-names-distinguish-subdomains-from-service-and-namespace-labels`. **Live:** `1-svc` is created and `a.b` is refused. |
| [6072](https://kep.k8s.io/6072) | DRA standard `resource.kubernetes.io/numaNode` attribute | **Code:** `src/controllers/scheduler.lisp`: `dra-device-qualified-attribute` resolves `resource.kubernetes.io/` across drivers; `dra-constraints-satisfied-p` applies matchAttribute and distinctAttribute. **Test:** `scheduler-test.lisp` `scheduler-backtracks-to-satisfy-dra-match-attribute-constraints`. The list form needs DRAListTypeAttributes, which is alpha in v1.37. |

### Partial

| KEP | Title | Evidence | What is missing |
|---|---|---|---|
| [1710](https://kep.k8s.io/1710) | Skip SELinux relabeling of volumes | **Code:** `seLinuxChangePolicy` validated in `src/kubelet/pod-runtime-model.lisp`; `seLinuxOptions` passed to CRI (`cri-selinux-options`). **Test:** `pod-security-context-test.lisp`. | API only. The managed containerd runs with SELinux off, so nothing is relabeled or mounted with `-o context`, and CSIDriver `seLinuxMount` is ignored. See below. |
| [3085](https://kep.k8s.io/3085) | PodReadyToStartContainers condition | **Code:** `src/runtime/containerd/runtime.lisp` `pod-sandbox-ready-condition`; `src/kubelet/pod-conditions.lisp` `pod-ready-to-start-containers-status`. **Test:** `upstream-parity-test.lisp` `pod-ready-to-start-containers-follows-the-sandbox`. | A finished Pod keeps True; upstream stops the sandbox at a terminal phase, so it shows False. The kubelet's conditions appear as soon as a Pod is bound, before any agent has seen it. |
| [3257](https://kep.k8s.io/3257) | Cluster Trust Bundles | **API:** served at `certificates.k8s.io/v1`. **Code:** `src/resources/bootstrap-resources.lisp` `validate-cluster-trust-bundle`; projection in `src/kubelet/pod-volume-projection.lisp` `cluster-trust-bundle-volume-files`. **Tests:** `clustertrustbundle-test.lisp`; 11 conformance cases. | No `attest` check on `signers/<signerName>` for signer-linked bundles, so anyone who may write bundles can publish anchors for any signer (security). No `kubernetes.io/kube-apiserver-serving` bundle. The projection doesn't deduplicate certificates across bundles. |
| [4192](https://kep.k8s.io/4192) | Storage Version Migrator in-tree | **API:** served at `storagemigration.k8s.io/v1`. **Code:** `src/resources/typed-apis.lisp` `reconcile-storage-version-migrations`. **Tests:** `typed-apis-test.lisp`; conformance CRUD case. | A migration reports Succeeded without rewriting anything. Custom resources stay at the version they were written in, and the CRD's `status.storedVersions` isn't trimmed. Secrets aren't re-encrypted; `gr8s secrets-encrypt reencrypt` does that separately. |
| [4317](https://kep.k8s.io/4317) | Pod Certificates | **API:** served at `certificates.k8s.io/v1`. **Code:** `src/controllers/pod-certificate-signer.lisp`; kubelet in `src/kubelet/pod-volume-projection.lisp` `pod-certificate-volume-files`. **Tests:** `pod-certificate-test.lisp`, `podcertificaterequest-test.lisp`; 7 conformance cases. | Certificates never rotate at `beginRefreshAt`, so a Pod holds an expired one after about 24h. Only `ECDSAP256` keys are accepted. Writes to a request's status aren't validated and need no `sign` permission. |
| [4817](https://kep.k8s.io/4817) | ResourceClaim `status.devices` | Stored and checked for shape through the typed API (`src/resources/typed-apis.lisp`). | No semantic checks: entries need not match an allocated device, and the limits on conditions, data and networkData aren't enforced. No `update-device-status` authorization on `drivers`, so any writer of `resourceclaims/status` may set any driver's entries. |
| [5055](https://kep.k8s.io/5055) | DRA device taints and tolerations | **Code:** `src/controllers/scheduler.lisp` `dra-device-tolerated-p`. DeviceTaintRule served at `resource.k8s.io/v1` (`validate-device-taint-rule-spec`). **Tests:** `scheduler-test.lisp` `scheduler-skips-untolerated-dra-device-taints`; `typed-apis-test.lisp` `device-taint-rules-follow-the-v1-lifecycle`. | DeviceTaintRules have no effect: the scheduler reads only a slice's own taints. No NoExecute eviction, `tolerationSeconds` or `EvictionInProgress` status. |
| [5207](https://kep.k8s.io/5207) | `metrics.k8s.io` API definition | **Code:** `src/apiserver/resource-metrics-api.lisp`, which serves the API natively in place of metrics-server. **Test:** `resource-metrics-api-test.lisp`. | Only `v1beta1` is served; `metrics.k8s.io/v1` isn't. Today's kubectl and HPA fall back, but a v1-only client gets 404. |

### Missing

| KEP | Title | Notes |
|---|---|---|
| [4951](https://kep.k8s.io/4951) | Configurable tolerance for HPA | `spec.behavior.scaleUp/scaleDown.tolerance` is stored but the controller always uses 10% (`src/controllers/hpa-controller.lisp` `*hpa-tolerance*`). A negative tolerance isn't refused. |
| [5004](https://kep.k8s.io/5004) | DRA Extended Resource | DeviceClass `extendedResourceName` is stored but unused. A Pod requesting an extended resource that only a DRA driver provides stays unschedulable. `pod.status.extendedResourceClaimStatus` is never set. |
| [5328](https://kep.k8s.io/5328) | Node Declared Features | Nodes don't publish `status.declaredFeatures`, and nothing filters or admits by it. Low impact while every node runs the same gr8s. |

### Not applicable

| KEP | Title | Why |
|---|---|---|
| [4568](https://kep.k8s.io/4568) | Resilient watch-cache initialization | gr8s has no watch cache: the store is open before the API listens, and `/readyz` lists `poststarthook/storage-readiness` (`core-resource-http-test.lisp` `health-endpoints-list-their-checks-as-upstream-does`). |
| [5295](https://kep.k8s.io/5295) | KYAML | A kubectl output format; KYAML is YAML, which gr8s already reads. |
| [5325](https://kep.k8s.io/5325) | HPA pod selection across workload types | Never merged: its `HPASelectionStrategy` gate isn't in v1.37.2. |
| [5501](https://kep.k8s.io/5501) | PreEnqueue rejections in Pod status | Never merged: its gate isn't in v1.37.2. |
| [5975](https://kep.k8s.io/5975) | Declarative API definitions | A change to how upstream generates its own code; the API is unchanged. |
| [6164](https://kep.k8s.io/6164) | Eliminating internal API types | A refactor of upstream's Go types; the API is unchanged. |

**SELinux (1710).** The managed containerd doesn't set `enable_selinux`, so
`seLinuxOptions` and `seLinuxChangePolicy` are accepted but change nothing. On an
SELinux host that is a security-relevant difference, and it should move to
[security deviations](security-deviations.md) or be implemented.

### Smaller differences noticed

- **4762:** `pod-runtime-hostname` cuts a hostname longer than 63 characters, so a
  valid 64-character override is shortened.
- **6072:** `dra-constraints-satisfied-p` compares attributes with `equalp`, so
  string matches ignore case, unlike upstream.
- **5501:** a Pod waiting for a ResourceClaim gets `PodScheduled=False/Unschedulable`,
  where v1.37 writes no condition.
