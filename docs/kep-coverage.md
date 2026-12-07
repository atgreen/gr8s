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

Reviewed against gr8s `main` as of [#747](https://github.com/atgreen/gr8s/pull/747):
v1.37 on 2026-12-02 against v1.37.2, v1.36 on 2026-12-03 against v1.36.7, and
v1.35 on 2026-12-03 against v1.35.11, v1.34 on 2026-12-03 against v1.34.13, v1.33 on 2026-12-03 against v1.33.13, v1.32 on 2026-12-03 against v1.32.13, v1.31 on 2026-12-03 against v1.31.14, v1.30 on 2026-12-03 against v1.30.14, v1.29 on 2026-12-03 against v1.29.15, v1.28 on 2026-12-03 against v1.28.15, v1.27 on 2026-12-03 against v1.27.16, v1.26 on 2026-12-03 against v1.26.15, v1.25 on 2026-12-03 against v1.25.16, v1.24 on 2026-12-03 against v1.24.17, v1.23 on 2026-12-03 against v1.23.17, v1.22 on 2026-12-03 against v1.22.17, v1.21 on 2026-12-03 against v1.21.14, v1.20 on 2026-12-03 against v1.20.15, and v1.19 to v1.14 on 2026-12-03 against
each release's last patch.

## Summary

| Release | GA KEPs | In scope | Implemented | Partial | Missing | Not applicable |
|---|---|---|---|---|---|---|
| [v1.37](#v137) | 20 | 14 | 9 | 5 | 0 | 6 |
| [v1.36](#v136) | 16 | 13 | 9 | 4 | 0 | 3 |
| [v1.35](#v135) | 14 | 10 | 5 | 3 | 2 | 4 |
| [v1.34](#v134) | 26 | 20 | 19 | 1 | 0 | 6 |
| [v1.33](#v133) | 15 | 13 | 10 | 2 | 1 | 2 |
| [v1.32](#v132) | 11 | 10 | 8 | 2 | 0 | 1 |
| [v1.31](#v131) | 11 | 9 | 7 | 2 | 0 | 2 |
| [v1.30](#v130) | 18 | 10 | 9 | 1 | 0 | 8 |
| [v1.29](#v129) | 10 | 10 | 7 | 2 | 1 | 0 |
| [v1.28](#v128) | 15 | 9 | 8 | 1 | 0 | 6 |
| [v1.27](#v127) | 16 | 10 | 5 | 4 | 1 | 6 |
| [v1.26](#v126) | 14 | 9 | 9 | 0 | 0 | 5 |
| [v1.25](#v125) | 16 | 9 | 8 | 1 | 0 | 7 |
| [v1.24](#v124) | 20 | 15 | 10 | 3 | 2 | 5 |
| [v1.23](#v123) | 11 | 7 | 4 | 3 | 0 | 4 |
| [v1.22](#v122) | 14 | 9 | 8 | 1 | 0 | 5 |
| [v1.21](#v121) | 12 | 8 | 4 | 4 | 0 | 4 |
| [v1.20](#v120) | 12 | 6 | 3 | 3 | 0 | 6 |
| [v1.19](#v119) | 7 | 4 | 4 | 0 | 0 | 3 |
| [v1.18](#v118) | 10 | 5 | 1 | 3 | 1 | 5 |
| [v1.17](#v117) | 11 | 9 | 7 | 2 | 0 | 2 |
| [v1.16](#v116) | 5 | 4 | 4 | 0 | 0 | 1 |
| [v1.15](#v115) | 1 | 0 | 0 | 0 | 0 | 1 |
| [v1.14](#v114) | 7 | 6 | 6 | 0 | 0 | 1 |

The review is complete: v1.16, v1.15 and v1.14 have nothing partial or missing,
and there are no KEPs before v1.14. Before about v1.20 most `kep.yaml` files don't
list their gates, so those releases are matched by gate name; entries without a
KEP number are named by their gate.

## Work list

Every partial or missing entry, judged against what v1.37 does, ranked for
implementation (see [the KEP loop](../.multigr8/kep-loop.md)). Tiers are in order;
within a tier, small items first is fine. Sizes: S (a day or less), M, L (split
before starting). Mark items done with their pull request, or blocked with the reason.

### Record as deliberate (documentation)

- **R1.** Record in [the gaps inventory](k3s-gap-inventory.md) or [security deviations](security-deviations.md), as deliberate: no KubeletConfiguration (3983); cgroup driver left to the runtime (4033); `externalIPs` need a permission (2200); `certificates.k8s.io/v1beta1` served by default (3136), or gate it; no Windows nodes; agents refuse to start on cgroup v1 (4569), or make them.
- **R2.** Correct the gaps inventory and certificate management: external KMS is supported.
- **R3.** Correct [the API reference](kubernetes-surface.md) on SCTP host ports.

### Tier 1: Security

| Id | KEP | Goal | Where | Size | Status |
|---|---|---|---|---|---|
| W1 | [3488](https://kep.k8s.io/3488) | ValidatingAdmissionPolicy finds custom resource parameters (`paramKind` of a CRD); add parameter tests | `src/apiserver/admission-policies.lisp` | S | done |
| W2 | [2579](https://kep.k8s.io/2579) | Pod Security checks Pod-level seccomp, `runAsNonRoot`, `runAsUser`, `hostProcess` and AppArmor even when containers override them | `src/apiserver/pod-security-admission.lisp` | S | done |
| W3 | [1698](https://kep.k8s.io/1698) | Generic ephemeral volume claims go through ResourceQuota | `src/resources/storage-controller.lisp`, `resource-quota.lisp` | M | done |
| W4 | [757](https://kep.k8s.io/757) | Pod PID limit (`pids.max` through CRI, a `--pod-pids-limit` option) and eviction on PID pressure | `src/kubelet/container-resources.lisp`, `reconciler.lisp` | M | done: limit per container; no PID eviction, as upstream evicts for PIDs only with a configured `pid.available` threshold |
| W5 | [3838](https://kep.k8s.io/3838) | Pod spec immutable after creation except what upstream allows (gated scheduling directives, images, `activeDeadlineSeconds`, tolerations additions) | `src/resources/pod-admission-policy.lisp` | M | done |
| W6 | [1847](https://kep.k8s.io/1847) | StatefulSet claim owner references reconciled on every sync, whatever `whenScaled` is | `src/controllers/statefulset-controller.lisp` | S | done |
| W7 | [2644](https://kep.k8s.io/2644) | Provisioned volumes get `kubernetes.io/pv-controller`; a PV is reclaimed before it is removed | `src/resources/storage-controller.lisp` | M | done |
| W8 | [3063](https://kep.k8s.io/3063) | DRA: release `reservedFor` and deallocate when consumers finish; `delete-protection` finalizer | `src/controllers/scheduler.lisp`, `resource-claim-controller.lisp` | M | done |
| W9 | [3257](https://kep.k8s.io/3257) | ClusterTrustBundle: `attest` on `signers/<name>` for signer-linked bundles | `src/resources/bootstrap-resources.lisp` | S | done |
| W10 | [4368](https://kep.k8s.io/4368) | Job status validation on `jobs/status` writes | `src/apiserver/workload-http.lisp`, `batch-resources.lisp` | M | done |
| W11 | [3962](https://kep.k8s.io/3962) | MutatingAdmissionPolicy: ApplyConfiguration with apply's merge rules; `reinvocationPolicy: IfNeeded` | `src/apiserver/admission-policies.lisp` | L | split into W11a and W11b |
| W11a | [3962](https://kep.k8s.io/3962) | MutatingAdmissionPolicy ApplyConfiguration merged with server-side apply's rules (lists by key), not as a JSON merge patch | `src/apiserver/admission-policies.lisp` | M | done |
| W11b | [3962](https://kep.k8s.io/3962) | `reinvocationPolicy: IfNeeded` for mutating policies, across policies and webhooks | `src/apiserver/admission-webhooks.lisp` | M | done |
| W12 | [4193](https://kep.k8s.io/4193) | Node claims of tokens checked against the live Node; TokenRequest `boundObjectRef` of kind Node | `src/resources/service-account-tokens.lisp`, `auth-reviews.lisp` | M | done |
| W13 | [2400](https://kep.k8s.io/2400) | Swap: `memory.swap.max=0` for every container (upstream's `NoSwap`), swap in node status | `src/kubelet/container-resources.lisp` | S | done: partial; no `failSwapOn` |
| W14 | [277](https://kep.k8s.io/277) | Ephemeral containers: refuse `resources`, `subPath` and `subPathExpr` | `src/model/parsing.lisp` | S | done |
| W15 | [361](https://kep.k8s.io/361) | Ephemeral storage: count container logs; evict on disk pressure | `src/kubelet/reconciler.lisp` | M | done |
| W16 | [4369](https://kep.k8s.io/4369) | Environment variable names: upstream's rule for `env[].name` and `envFrom.prefix` | `src/model/parsing.lisp`, `pod-runtime-model.lisp` | S | done |
| W17 | [3960](https://kep.k8s.io/3960) | Sleep action bounded by `terminationGracePeriodSeconds`, and interruptible | `src/kubelet/container-hooks.lisp` | S | done (bounded; an abandoned sleep now ends within the grace period) |
| W18 | [1855](https://kep.k8s.io/1855) | CSI `tokenRequests` and `serviceAccountTokenInSecrets` (5538); send Pod info only with `podInfoOnMount` | `src/kubelet/csi-node.lisp` | M | done |
| W19 | [2625](https://kep.k8s.io/2625) | CPU manager allocates whole cores; `full-pcpus-only` option | `src/kubelet/resource-manager.lisp` | M | done |
| W20 | [4317](https://kep.k8s.io/4317) | Pod certificates rotate at `beginRefreshAt` | `src/kubelet/pod-volume-projection.lisp` | M | done |
| W21 | [24](https://kep.k8s.io/24) | AppArmor really applied by the managed containerd (needs an AppArmor host to test) | `src/kubelet/managed-containerd.lisp` | M | blocked: needs an AppArmor host, which the sandbox lacks |
| W22 | [2413](https://kep.k8s.io/2413) | `--seccomp-default` (RuntimeDefault for containers without a profile) | `src/kubelet/pod-volumes.lisp`, `src/server/main.lisp` | S | done |
| W23 | [3017](https://kep.k8s.io/3017) | Unhealthy-Pod eviction deletes with a resourceVersion precondition | `src/apiserver/pod-eviction.lisp` | S | done |
| W24 | [3756](https://kep.k8s.io/3756) | Detach only once the node stops using a volume (`volumesInUse`); `out-of-service` taint force-deletes and detaches (2268) | `src/resources/csi-api.lisp`, `node-taints.lisp` | M | done |
| W25 | [3299](https://kep.k8s.io/3299) | KMS: a key per write (or a write-count limit) under one KMS key | `src/resources/secret-encryption.lisp` | M | blocked: a new envelope needs a two-release rollout (read it first, then write it) so HA members mid-upgrade can decrypt; maintainer to decide |
| W26 | [1860](https://kep.k8s.io/1860) | Validate and default `status.loadBalancer.ingress[].ipMode` | `src/controllers/services.lisp` | S | done |
| W27 | [4601](https://kep.k8s.io/4601) | SubjectAccessReview selector validation; CEL `fieldSelector()` and `labelSelector()` | `src/resources/auth-reviews.lisp`, cl-cel | S | done |
| W28 | [3331](https://kep.k8s.io/3331) | Structured authentication: external JWT issuers with claim mappings | `src/apiserver/in-cluster-api.lisp` | L | split into W28a, W28b and W28c |
| W28a | [3331](https://kep.k8s.io/3331) | `--authentication-config` JWT issuers: discovery, JWKS, signature, `iss`/`aud`/`exp`, `claimValidationRules` and claim `claimMappings` | `src/resources/jwt-authenticator.lisp` | M | done |
| W28b | [3331](https://kep.k8s.io/3331) | CEL in JWT authentication: `expression` claim mappings and validation rules, `extra`, `userValidationRules` | `src/resources/jwt-authenticator.lisp` | M | done |
| W28c | [3331](https://kep.k8s.io/3331) | `anonymous` authentication config, reloading the file when it changes, ES384 and PS* keys | `src/resources/jwt-authenticator.lisp` | M | done |
| W29 | [3221](https://kep.k8s.io/3221) | Authorization webhooks with an ordered chain | `src/resources/service-account.lisp` | L | split into W29a and W29b |
| W29a | [3221](https://kep.k8s.io/3221) | `--authorization-config`: ordered Node, RBAC, Webhook, AlwaysAllow and AlwaysDeny authorizers; webhooks by kubeconfig with SubjectAccessReview, `failurePolicy`, caching and CEL `matchConditions` | `src/apiserver/authorization-config.lisp` | M | done |
| W29b | [3221](https://kep.k8s.io/3221) | Authorization config reload when the file changes, `InClusterConfig` webhooks, and the authorization metrics | `src/apiserver/authorization-config.lisp` | M | done |

### Tier 2: Silent misbehaviour and wrong state

| Id | KEP | Goal | Where | Size | Status |
|---|---|---|---|---|---|
| W30 | [1610](https://kep.k8s.io/1610) | HPA `ContainerResource`: a missing container is an error, not zero usage; validate the field | `src/controllers/hpa-controller.lisp` | S | done |
| W31 | [2485](https://kep.k8s.io/2485) | ReadWriteOncePod: count only scheduled Pods; preempt lower-priority holders | `src/resources/storage-controller.lisp`, `scheduler.lisp` | S | done |
| W32 | [3329](https://kep.k8s.io/3329) | `DisruptionTarget` from taint eviction, Pod garbage collection and kubelet eviction (also 3902) | `node-taints.lisp`, `garbage-collection.lisp`, `reconciler.lisp` | S | done |
| W33 | [4951](https://kep.k8s.io/4951) | HPA tolerance from `behavior` | `src/controllers/hpa-controller.lisp` | S | done |
| W34 | [1923](https://kep.k8s.io/1923) | Scheduler tries the nominated node first | `src/controllers/scheduler.lisp` | S | done |
| W35 | [4381](https://kep.k8s.io/4381) | DRA claims shared by several Pods (`reservedFor` up to 256) | `src/controllers/scheduler.lisp` | S | done |
| W36 | [4265](https://kep.k8s.io/4265) | `procMount: Unmasked` allowed with `hostUsers: false` | `src/kubelet/pod-runtime-model.lisp` | S | done |
| W37 | [3633](https://kep.k8s.io/3633) | Affinity `matchLabelKeys` merged into the selector at creation | `src/resources/pod-affinity.lisp` | S | done |
| W38 | [2926](https://kep.k8s.io/2926) | `schedulingGates` mutable on a suspended, never-started Job | `src/resources/batch-resources.lisp` | S | done |
| W39 | [4816](https://kep.k8s.io/4816) | DRA subrequests validated and defaulted | `src/resources/typed-apis.lisp` | S | done |
| W40 | [1880](https://kep.k8s.io/1880) | ServiceCIDR deletion protection finalizer and conditions | `src/controllers/services.lisp` | S | done |
| W41 | [3751](https://kep.k8s.io/3751) | Static binding honours `volumeAttributesClassName` | `src/resources/storage-controller.lisp` | S | done |
| W42 | [1769](https://kep.k8s.io/1769) | Only Guaranteed Pods are pinned to a NUMA node | `src/kubelet/resource-manager.lisp` | S | done |
| W43 | [1967](https://kep.k8s.io/1967) | Memory-backed emptyDir sized to node allocatable when unbounded | `src/kubelet/pod-volumes.lisp` | S | done |
| W44 | [3085](https://kep.k8s.io/3085) | PodReadyToStartContainers False once a Pod is terminal | `src/kubelet/pod-conditions.lisp` | S | done |
| W45 | [3762](https://kep.k8s.io/3762) | PV `lastPhaseTransitionTime` on create and `/status` writes | `src/resources/storage-api.lisp` | S | done |
| W46 | [1143](https://kep.k8s.io/1143) | Honour `node.kubernetes.io/exclude-from-external-load-balancers` | `src/controllers/service-lb-controller.lisp` | S | done |
| W47 | [614](https://kep.k8s.io/614) | SCTP Services with `targetPort` different from `port` | `src/network/service-sctp-nat.lisp` | L | blocked: needs root to load and test eBPF, which the sandbox lacks. Rewriting the port changes SCTP's CRC32c, which covers the whole packet, so the TC classifier must recompute it in eBPF (no helper does) |
| W48 | [4876](https://kep.k8s.io/4876) | Scheduler volume limits from CSINode (also attach limits, v1.17) | `src/controllers/scheduler.lisp` | M | done |
| W49 | [1472](https://kep.k8s.io/1472) | Scheduler checks CSIStorageCapacity | `src/controllers/scheduler.lisp` | M | done |
| W50 | [2317](https://kep.k8s.io/2317) | fsGroup for CSI volumes per `fsGroupPolicy`, delegated when the driver can (also 1682) | `src/kubelet/csi-node.lisp` | M | done |
| W51 | [4192](https://kep.k8s.io/4192) | Storage version migration rewrites objects and trims `storedVersions` | `src/resources/typed-apis.lisp` | M | done: objects rewritten; upstream leaves storedVersions to the CRD's owner, and so does gr8s |
| W52 | [5055](https://kep.k8s.io/5055) | DeviceTaintRules applied; NoExecute device taints evict | `src/controllers/scheduler.lisp` | M | done: rules and eviction; EvictionInProgress status not reported |
| W53 | — | DaemonSet Pods placed by the scheduler (`ScheduleDaemonSetPods`, v1.17) | `src/controllers/daemonset-controller.lisp` | L | done: the controller pins Pods by node affinity and the scheduler binds them, so the scheduler's own checks and preemption now apply; turned out smaller than L |
| W54 | — | External IPs reachable from off the node (v1.18) | `src/network/` | M | blocked: needs root to change host routing and test it, which the sandbox lacks |
| W55 | [1790](https://kep.k8s.io/1790) | Lower a claim's request back to at least its capacity after a failed expansion | `src/resources/storage-api.lisp` | M | done: lowering allowed; allocatedResources not yet written |
| W56 | [3107](https://kep.k8s.io/3107) | `NodeExpandVolume`, with `nodeExpandSecretRef` (also 284) | `src/kubelet/csi-node.lisp` | M | done |
| W57 | [2433](https://kep.k8s.io/2433) | `service.kubernetes.io/topology-mode: Auto` hints | `src/controllers/endpointslice-controller.lisp` | M | done |
| W58 | [5004](https://kep.k8s.io/5004) | DRA extended resources | `src/controllers/scheduler.lisp` | L | split into W58a and W58b |
| W58a | [5004](https://kep.k8s.io/5004) | DeviceClass `extendedResourceName`; a Pod's DRA-backed extended resources get a ResourceClaim, scheduled and recorded in `extendedResourceClaimStatus` | `src/controllers/resource-claim-controller.lisp`, `scheduler.lisp` | M | done |
| W58b | [5004](https://kep.k8s.io/5004) | The node gives each container the devices its `requestMappings` name; ResourceQuota counts them; DRA-backed decided per node, not cluster-wide | `src/kubelet/`, `src/resources/` | M | done: partial; the node part, the rest is W102 |
| W102 | [5004](https://kep.k8s.io/5004) | DRA extended resources: ResourceQuota counts the devices, and DRA-backed is decided per node at binding, as upstream | `src/resources/`, `src/controllers/scheduler.lisp` | M | split into W102a and W102b |
| W102a | [4381](https://kep.k8s.io/4381), [5004](https://kep.k8s.io/5004) | ResourceQuota counts ResourceClaims' devices per DeviceClass (`<class>.deviceclass.resource.k8s.io/devices`), extended-resource claims included | `src/resources/resource-quota.lisp` | S | done |
| W102b | [5004](https://kep.k8s.io/5004) | A Pod's extended resource is DRA-backed per node: a node that advertises it serves it as a device-plugin resource, any other by a DeviceClass, and the scheduler makes the claim at binding | `src/controllers/scheduler.lisp`, `src/controllers/resource-claim-controller.lisp` | M | done |
| W96 | — | `install-node-enrollment-command` binds `gr8s.controllers::*core-write-active*`, a different symbol from the store's, so the binding has no effect (SBCL warns); decide what it should do | `src/controllers/scheduler.lisp` | S | done: binds the store's symbol, so a replicated enrollment publishes outside any write transaction |

### Tier 3: Common workloads

| Id | KEP | Goal | Where | Size | Status |
|---|---|---|---|---|---|
| W59 | [2885](https://kep.k8s.io/2885) | Field validation for merge and strategic-merge patches; workload rules as upstream | `src/apiserver/core-resource-http.lisp`, `workload-resources.lisp` | S | done |
| W60 | [365](https://kep.k8s.io/365) | Paging for Nodes and APIServices; Pod pages as a snapshot | `src/apiserver/node-watch.lisp`, `http.lisp` | S | done: Nodes page; APIServices still list whole, and Node and Pod pages are not snapshots |
| W61 | [555](https://kep.k8s.io/555) | Apply to `/scale` and the remaining status subresources | `src/apiserver/workload-http.lisp`, `crd-http.lisp`, `policy-http.lisp` | S | done: workload /scale; custom resources' /scale and the other status subresources still refuse apply |
| W62 | [1393](https://kep.k8s.io/1393) | Default binding of `system:service-account-issuer-discovery` to `system:serviceaccounts` | `src/resources/service-account.lisp` | S | done |
| W63 | [2579](https://kep.k8s.io/2579) | Pod Security warnings for workload templates and namespace label changes; exemptions configurable | `src/apiserver/pod-security-admission.lisp` | M | done: warnings and Pod updates; exemptions and defaults aren't configurable yet |
| W64 | [1904](https://kep.k8s.io/1904) | Pod and Node watches resume across restarts | `src/store/journal.lisp` | M | done: matches upstream, whose watch cache starts empty after a restart and answers older resourceVersions with 410 too; no code change |
| W65 | [1693](https://kep.k8s.io/1693) | Warnings for deprecated CRD versions | `src/apiserver/crd-http.lisp` | S | done |
| W66 | [2896](https://kep.k8s.io/2896) | OpenAPI v3 `?hash=` caching and ETags | `src/apiserver/crd-openapi.lisp` | S | done |
| W67 | [3673](https://kep.k8s.io/3673) | `maxParallelImagePulls` | `src/kubelet/container-images.lisp` | S | done |
| W68 | [4210](https://kep.k8s.io/4210) | Image garbage collection, with `imageMaximumGCAge` | `src/kubelet/` | M | done |
| W69 | [1040](https://kep.k8s.io/1040) | API Priority and Fairness: fair queuing, borrowing, zero-share levels | `src/apiserver/flowcontrol.lisp` | M | done: partial; shuffle-sharded fair queuing by flow, the rest is W98 |
| W98 | [1040](https://kep.k8s.io/1040) | API Priority and Fairness: seat borrowing (`lendablePercent`, `borrowingLimitPercent`), zero-share levels, request width, virtual-time dispatch | `src/apiserver/flowcontrol.lisp` | M | done: partial; seats lent on demand and zero-share levels, the rest is W100 |
| W100 | [1040](https://kep.k8s.io/1040) | API Priority and Fairness: request width (list and watch seats), virtual-time dispatch, seat reallocation from measured demand, lending by Exempt levels | `src/apiserver/flowcontrol.lisp` | M | done: partial; list requests take seats by the objects they return, the rest is W103 |
| W103 | [1040](https://kep.k8s.io/1040) | API Priority and Fairness: watch initialization and mutating-request width, virtual-time dispatch, seat reallocation from measured demand, lending by Exempt levels | `src/apiserver/flowcontrol.lisp` | M | done: W103a, W103b, W103c and W103d |
| W103a | [1040](https://kep.k8s.io/1040) | Work estimates as v1.37's: mutating requests take seats for the resource's watchers and hold them while events go out; lists take seats by the memory their objects use (`SizeBasedListCostEstimate`) | `src/apiserver/flowcontrol.lisp` | S | done |
| W103b | [1040](https://kep.k8s.io/1040) | A watch takes list-estimated seats while it initializes (sendInitialEvents, or resourceVersion unset or 0) | `src/apiserver/flowcontrol.lisp`, the watch handlers | M | done |
| W103c | [1040](https://kep.k8s.io/1040) | Virtual-time fair queuing: dispatch by each queue's virtual finish time, as upstream's queue set | `src/apiserver/flowcontrol.lisp` | M | done |
| W103d | [1040](https://kep.k8s.io/1040) | Seat reallocation from measured demand every 10s, and lending by Exempt levels | `src/apiserver/flowcontrol.lisp` | M | done |
| W70 | [4540](https://kep.k8s.io/4540) | CPU manager `strict-cpu-reservation` | `src/kubelet/resource-manager.lisp` | S | done |
| W71 | [693](https://kep.k8s.io/693) | Topology manager `best-effort`, `restricted` and container scope | `src/kubelet/resource-manager.lisp` | L | done: W71a, W71b and W71c |
| W71a | [693](https://kep.k8s.io/693) | Topology hints from the CPU, memory and device managers, merged as upstream's policies merge them; `best-effort` and `restricted` at Pod scope, with placements that span NUMA nodes (memory in NUMA groups, CPUs and devices aligned first) | `src/kubelet/topology-manager.lisp`, `src/kubelet/resource-manager.lisp`, `src/kubelet/device-plugins.lisp` | M | done |
| W71b | [693](https://kep.k8s.io/693) | Container scope, upstream's default: each container's own hint, CPUs, memory and devices, reusing init containers' CPUs | `src/kubelet/resource-manager.lisp` | M | done |
| W71c | [3545](https://kep.k8s.io/3545), [4622](https://kep.k8s.io/4622) | Topology manager options `prefer-closest-numa-nodes` (NUMA distances) and `max-allowable-numa-nodes` (8 by default): once placements span NUMA nodes, these are no longer replaced on purpose | `src/kubelet/topology-manager.lisp`, `src/kubelet/resource-topology.lisp` | S | done |
| W72 | [34](https://kep.k8s.io/34) | `--allowed-unsafe-sysctls`; refuse IPC sysctls with `hostIPC` | `src/kubelet/pod-host-settings.lisp` | S | done |
| W73 | [2411](https://kep.k8s.io/2411) | Container log size and count settings | `src/runtime/log-files.lisp` | S | done |
| W74 | [3573](https://kep.k8s.io/3573) | Device plugin `GetPreferredAllocation`; capacity counts every device | `src/kubelet/device-plugins.lisp` | M | done |
| W75 | [1495](https://kep.k8s.io/1495) | `dataSource` and `dataSourceRef` validated and kept in step (also 177) | `src/resources/storage-api.lisp` | S | done |
| W76 | [688](https://kep.k8s.io/688) | Pod overhead in a Pod-level cgroup | `src/runtime/containerd/cri.lisp` | M | done: partial; the sandbox gets the Pod's resources and overhead over CRI, enforcement is W97 |
| W97 | [688](https://kep.k8s.io/688) | Pod-level cgroups (`kubepods/<qos>/pod<uid>`) with the Pod's limits plus overhead, as the kubelet's pod container manager; also the Pod-wide `--pod-pids-limit` | `src/kubelet/`, `src/runtime/containerd/cri.lisp` | L | blocked: needs root to create and test cgroups, which the sandbox lacks. gr8s leaves the cgroup layout to containerd, so this needs a Pod cgroup hierarchy and `cgroup_parent`, tested as root |

### Tier 4: Completeness

| Id | KEP | Goal | Where | Size | Status |
|---|---|---|---|---|---|
| W77 | [3325](https://kep.k8s.io/3325) | SelfSubjectReview returns `extra` for every identity | `src/resources/auth-reviews.lisp` | S | done |
| W78 | [1748](https://kep.k8s.io/1748) | `/metrics/resources` on the scheduler | `src/controllers/scheduler-metrics.lisp` | S | done |
| W79 | [3466](https://kep.k8s.io/3466) | `/metrics/slis` | `src/apiserver/` | S | done: API server; the kubelet has none |
| W80 | [4205](https://kep.k8s.io/4205) | PSI in the Summary API | `src/kubelet/kubelet-stats.lisp` | S | done: node level; Pods and containers have no `psi` yet |
| W81 | [3619](https://kep.k8s.io/3619) | `status.containerStatuses[].user`; node `features.supplementalGroupsPolicy` | `src/kubelet/container-lifecycle.lisp` | S | done |
| W82 | [3857](https://kep.k8s.io/3857) | Recursive read-only status and node features | `src/kubelet/` | M | done |
| W83 | [127](https://kep.k8s.io/127) | Node `runtimeHandlers` features; ID range from `/etc/subuid` | `src/kubelet/user-namespaces.lisp` | M | done: partial; IDs from the kubelet user's subordinate range and `idsPerPod`, `runtimeHandlers` is W101 |
| W101 | [127](https://kep.k8s.io/127) | Nodes report `status.runtimeHandlers[].features.userNamespaces` (and `recursiveReadOnlyMounts`, with W82) | `src/apiserver/node-session.lisp` | M | done |
| W84 | [3695](https://kep.k8s.io/3695) | PodResources `Get` errors for a terminated Pod | `src/kubelet/pod-resources.lisp` | S | done |
| W85 | [2862](https://kep.k8s.io/2862) | `system:kubelet-api-admin` ClusterRole; serve `/pods`, `/configz` | `src/resources/default-cluster-roles.lisp`, `kubelet-server.lisp` | S | done: ClusterRole and health checks; `/pods`, `/runningpods` and `/configz` still 404 |
| W86 | [5207](https://kep.k8s.io/5207) | `metrics.k8s.io/v1` | `src/apiserver/resource-metrics-api.lisp` | S | done |
| W87 | [4817](https://kep.k8s.io/4817) | ResourceClaim `status.devices` checks and authorization | `src/resources/typed-apis.lisp` | S | done: validation; per-driver authorization still missing |
| W88 | [3352](https://kep.k8s.io/3352) | Discovery `freshness: Stale` and ETags | `src/apiserver/aggregated-discovery.lisp` | S | done |
| W89 | [2799](https://kep.k8s.io/2799) | Track and invalidate legacy token Secrets, or drop the path | `src/resources/service-account.lisp` | M | done: implemented as upstream (maintainer's decision) |
| W90 | [3836](https://kep.k8s.io/3836) | Node-wide proxy health endpoint | `src/network/pod-host-ports.lisp` | M | done |
| W91 | [2258](https://kep.k8s.io/2258) | Node log query | `src/apiserver/kubelet-server.lisp` | M | done |
| W92 | [5328](https://kep.k8s.io/5328) | Node declared features | `src/apiserver/node-session.lisp` | M | done |
| W104 | [1287](https://kep.k8s.io/1287) | Resize running non-sidecar init containers (`InPlacePodVerticalScalingInitContainers`, GA in v1.37), then declare the feature | `src/kubelet/pod-resize.lisp` | M | done |
| W105 | [5419](https://kep.k8s.io/5419) | Resize pod-level resources (`InPlacePodLevelResourcesVerticalScaling`, beta and on by default), then declare the feature | `src/kubelet/pod-resize.lisp` | M | done |
| W93 | [647](https://kep.k8s.io/647) | API server and kubelet tracing (also 2831) | `src/otel/` | M | done: partial; API server spans over OTLP/gRPC, kubelet tracing in W99 |
| W99 | [2831](https://kep.k8s.io/2831) | Kubelet tracing: spans for the node's work and CRI calls, with trace context passed to containerd | `src/kubelet/`, `src/otel/` | M | done: partial; Pod sync and CRI spans, trace context to the runtime (ag-gRPC 1.5.11); no kubelet HTTP server spans |
| W94 | [740](https://kep.k8s.io/740) | External service account token signer | `src/resources/service-account-tokens.lisp`, `src/resources/external-jwt-signer.lisp` | L | done: partial; no abstract sockets or ES512 keys |
| W95 | [2365](https://kep.k8s.io/2365) | IngressClass parameters validation | `src/resources/networking-api.lisp` | S | done |

### Gap list (after the work list)

What the release reviews still record as partial or missing, as work items, ranked as the
work list is: security, then silent misbehaviour, then completeness and observability.
[The gap loop](../.multigr8/gap-loop.md) works it one item at a time.

| Id | KEP | Goal | Where | Size | Status |
|---|---|---|---|---|---|
| G1 | [4817](https://kep.k8s.io/4817) | `update-device-status` authorization: a writer of `resourceclaims/status` sets only the `status.devices` entries of drivers it may update | `src/resources/typed-apis.lisp`, `src/resources/service-account.lisp` | S | done |
| G2 | [4381](https://kep.k8s.io/4381) | A node writes only its own ResourceSlices (NodeRestriction) | `src/resources/service-account.lisp`, `src/resources/typed-apis.lisp` | S | done |
| G3 | [4317](https://kep.k8s.io/4317) | PodCertificateRequest: validate status writes and require `sign` permission; accept upstream's key types | `src/controllers/pod-certificate-signer.lisp`, `src/resources/` | M | split into G3a and G3b |
| G3a | [4317](https://kep.k8s.io/4317) | Status writes validated as upstream (conditions, terminal immutability, the issued chain against the requested key, times and lifetime) and needing `sign` for the signer | `src/controllers/pod-certificate-signer.lisp` | M | done |
| G3b | [4317](https://kep.k8s.io/4317) | Accept upstream's key types: RSA 3072 and 4096, ECDSA P-256, P-384 and P-521, Ed25519, with proof of possession | `src/kubelet/pod-volume-projection.lisp`, `src/kubelet/pod-runtime-model.lisp` | M | done |
| G4 | [1855](https://kep.k8s.io/1855), [5538](https://kep.k8s.io/5538) | CSIDriver `tokenRequests`: give drivers `csi.storage.k8s.io/serviceAccount.tokens`, and `serviceAccountTokenInSecrets` | `src/kubelet/csi-node.lisp`, `src/resources/csi-api.lisp` | M | done (tokens since #792; validation and requiresRepublish here) |
| G5 | [4633](https://kep.k8s.io/4633) | AuthenticationConfiguration `anonymous.conditions`: anonymous access only for the configured paths | `src/resources/jwt-authenticator.lisp`, `src/apiserver/` | S | done (#895; stale row) |
| G6 | [2579](https://kep.k8s.io/2579) | Pod Security Admission: an invalid label value falls back to restricted; exemptions and defaults from an admission configuration | `src/resources/pod-admission-policy.lisp` | M | done |
| G7 | [3136](https://kep.k8s.io/3136) | `certificates.k8s.io/v1beta1` off by default, with `--runtime-config` to serve it | `src/apiserver/csr-http.lisp`, `src/server/main.lisp` | S | blocked: maintainer decision. v1beta1 was kept on purpose for clients that have not moved (Agent Substrate install); turning it off by default could break them |
| G8 | [1287](https://kep.k8s.io/1287) | Resize: don't lower a memory limit below current usage (stay in progress, as upstream); `PodResizeInProgress` reason `Error` on a failed update | `src/kubelet/pod-resize.lisp` | M | done |
| G9 | [3488](https://kep.k8s.io/3488) | ValidatingAdmissionPolicy `Audit` action and audit annotations in the audit log; compile expressions when the policy is written | `src/apiserver/admission-policies.lisp` | M | split into G9a and G9b |
| G9a | [3488](https://kep.k8s.io/3488) | `Audit` action and `auditAnnotations` in the audit log (and Pod Security's audit annotations) | `src/apiserver/admission-policies.lisp`, `src/apiserver/in-cluster-api.lisp` | M | done |
| G9b | [3488](https://kep.k8s.io/3488) | Compile policy expressions when the policy is written, refusing ones that don't compile, as upstream's validation does | `src/apiserver/admission-policies.lisp`, `src/resources/` | S | done |
| G10 | [3962](https://kep.k8s.io/3962) | MutatingAdmissionPolicy: type-check mutations in `status.typeChecking`; run on every operation the policy names | `src/apiserver/admission-policies.lisp` | M | done (v1 has no status; the gap was on-write validation; CONNECT left) |
| G11 | [4876](https://kep.k8s.io/4876) | CSINode allocatable count refreshed by `nodeAllocatableUpdatePeriodSeconds` and on `ResourceExhausted`; CSINode updates validated | `src/kubelet/csi-node.lisp`, `src/resources/storage-api.lisp` | M | done |
| G12 | [1790](https://kep.k8s.io/1790) | Write a claim's `status.allocatedResources` and `allocatedResourceStatuses` | `src/resources/storage-controller.lisp` | M | done (allocatedResources is the external-resizer's; the gaps were the node's statuses and status validation) |
| G13 | [3085](https://kep.k8s.io/3085) | `PodReadyToStartContainers` only once the node has started the sandbox | `src/apiserver/`, `src/kubelet/` | S | won't do: gr8s reports a bound Pod's status, with its conditions, before the node does, by design (`assigned-pods-report-every-declared-container-before-the-agent-does`); hiding them until the node reports changed ten tests' flows for no client-visible gain |
| G14 | [4368](https://kep.k8s.io/4368) | Job `managedBy` accepts upstream's values; the tracking finalizer stays for Jobs managed elsewhere | `src/controllers/job-controller.lisp` | S | done |
| G15 | [3838](https://kep.k8s.io/3838) | Gated Pods' directives changed only within upstream's limits (nodeSelector additions, narrowed node affinity) | `src/resources/pod-admission-policy.lisp` | S | done |
| G16 | [2185](https://kep.k8s.io/2185) | ReplicaSet scale-down ranks by logarithmic age buckets, UID last | `src/controllers/` | S | done |
| G17 | [365](https://kep.k8s.io/365) | Paging: APIServices honour `limit` and `continue`; Pod and Node pages carry `remainingItemCount` | `src/apiserver/` | M | done |
| G18 | [555](https://kep.k8s.io/555) | Server-side apply to the subresources that answer 415, and Scale writes' managers | `src/apiserver/` | M | split into G18a, G18b and G18c |
| G18a | [555](https://kep.k8s.io/555) | Custom resources' `/scale` takes apply; their Scale writes record a manager | `src/apiserver/crd-http.lisp` | S | done |
| G18b | [555](https://kep.k8s.io/555) | Apply to `nodes/status` and `resourcequotas/status` | `src/apiserver/` | S | done |
| G18c | [555](https://kep.k8s.io/555) | Apply to CSR `/status` and `/approval`, and CRD `/status` | `src/apiserver/` | S | done |
| G19 | [3751](https://kep.k8s.io/3751) | ResourceQuota `VolumeAttributesClass` scope (modification itself needs the CSI sidecars) | `src/resources/resource-quota.lisp` | S | done |
| G20 | [2862](https://kep.k8s.io/2862) | Kubelet `/pods`, `/runningpods` and `/configz` served, not 404 | `src/apiserver/kubelet-server.lisp` | S | done |
| G21 | [1698](https://kep.k8s.io/1698), [4369](https://kep.k8s.io/4369), [3902](https://kep.k8s.io/3902) | The events upstream records: a refused ephemeral claim, skipped environment keys, `TaintManagerEviction` | `src/resources/`, `src/kubelet/` | S | done (the env-key event no longer exists upstream) |
| G22 | [3257](https://kep.k8s.io/3257) | The `kubernetes.io/kube-apiserver-serving` ClusterTrustBundle; projections deduplicate certificates | `src/resources/` | S | done |
| G23 | [5055](https://kep.k8s.io/5055) | DeviceTaintRule `EvictionInProgress` status | `src/resources/` | S | done |
| G24 | [127](https://kep.k8s.io/127) | Refuse a `hostUsers: false` Pod on a node whose handler lacks `userNamespaces` | `src/controllers/scheduler.lisp` | S | done (refused by the kubelet, as upstream, not the scheduler) |
| G25 | [1769](https://kep.k8s.io/1769) | `--memory-manager-policy` and `--reserved-memory`: per-NUMA capacity less system reservations | `src/kubelet/resource-manager.lisp` | M | done (default left Static: maintainer decision) |
| G26 | [361](https://kep.k8s.io/361) | Ephemeral-storage allocatable less a reservation | `src/kubelet/` | S | done |
| G27 | [2400](https://kep.k8s.io/2400) | `failSwapOn`: a node with swap refuses to start unless told otherwise | `src/server/main.lisp` | S | done (default left false: maintainer decision) |
| G28 | [740](https://kep.k8s.io/740) | External token signer: abstract socket names and ES512 keys | `src/resources/external-jwt-signer.lisp`, `src/protocol/grpc-unix.lisp` | S | done |
| G29 | [2485](https://kep.k8s.io/2485) | CSI `SINGLE_NODE_SINGLE_WRITER` for ReadWriteOncePod | `src/kubelet/csi-node.lisp` | S | done |
| G30 | [3960](https://kep.k8s.io/3960) | An interruptible sleep hook | `src/kubelet/container-hooks.lisp` | S | done |
| G31 | [3756](https://kep.k8s.io/3756) | Find mounts the agent's records don't know after a lost store | `src/kubelet/` | M | split into G31a and G31b |
| G31a | [3756](https://kep.k8s.io/3756) | Node `status.volumesAttached` from the attached VolumeAttachments | `src/controllers/scheduler.lisp` | S | done |
| G31b | [3756](https://kep.k8s.io/3756) | Find and clean up volume mounts under the kubelet root that the agent's records don't know, after a lost store | `src/kubelet/` | M | done |
| G32 | [647](https://kep.k8s.io/647) | API server child spans (storage, admission, authorization) and trace context to webhooks and aggregated APIs | `src/otel/`, `src/apiserver/` | M | split into G32a and G32b |
| G32a | [647](https://kep.k8s.io/647) | Webhook call spans; trace context to webhooks and aggregated APIs | `src/apiserver/admission-webhooks.lisp`, `src/apiserver/api-aggregation.lisp` | S | done |
| G32b | [647](https://kep.k8s.io/647) | Storage and authorization child spans (the request span now starts before authorization) | `src/apiserver/`, `src/otel/` | M | done |
| G33 | [2831](https://kep.k8s.io/2831) | Kubelet HTTP server spans and `syncTerminatedPod` | `src/otel/`, `src/apiserver/kubelet-server.lisp` | S | done |
| G34 | [1693](https://kep.k8s.io/1693), [3466](https://kep.k8s.io/3466), [3695](https://kep.k8s.io/3695) | Metrics: `apiserver_requested_deprecated_apis`, the kubelet's `/metrics/slis`, `pod_resources_endpoint_*` | `src/apiserver/` | S | done (G34a, G34b, G34c) |
| G34a | [3466](https://kep.k8s.io/3466) | The kubelet's `/metrics/slis` | `src/apiserver/kubelet-server.lisp` | S | done |
| G34b | [1693](https://kep.k8s.io/1693) | `apiserver_requested_deprecated_apis` | `src/apiserver/` | S | done |
| G34c | [3695](https://kep.k8s.io/3695) | `pod_resources_endpoint_*` metrics | `src/kubelet/` | S | done |
| G35 | [4205](https://kep.k8s.io/4205) | PSI for Pods and containers in the Summary API | `src/kubelet/kubelet-stats.lisp` | S | open |
| G36 | [693](https://kep.k8s.io/693) | Topology manager: Pod-level CPU budgets at container scope; device hints after GetPreferredAllocation | `src/kubelet/resource-manager.lisp` | M | open |
| G37 | [277](https://kep.k8s.io/277) | An end-to-end `kubectl debug` test | `tests/` | S | open |
| G38 | [2365](https://kep.k8s.io/2365) | Something reads IngressClass parameters | `src/controllers/` | S | open |
| G39 | [1040](https://kep.k8s.io/1040) | APF suggested objects (see v1.30) | `src/apiserver/flowcontrol.lisp` | S | open |
| G40 | [614](https://kep.k8s.io/614) | SCTP `targetPort` rewriting (W47) and IPv6 ClusterIP NAT | `src/network/` | L | blocked: needs root for eBPF |
| G41 | [757](https://kep.k8s.io/757), [688](https://kep.k8s.io/688) | Pod-level PID limits and overhead (W97) | `src/kubelet/` | L | blocked: needs root for Pod cgroups |
| G42 | [24](https://kep.k8s.io/24) | AppArmor applied by the managed containerd (W21) | `src/kubelet/managed-containerd.lisp` | M | blocked: needs an AppArmor host |
| G43 | [1710](https://kep.k8s.io/1710) | SELinux relabeling and `-o context` mounts | `src/kubelet/managed-containerd.lisp` | M | blocked: needs SELinux on in the managed containerd and a host to test |
| G44 | [563](https://kep.k8s.io/563) | Dual-stack nodes: two host IPs, IPv6 WireGuard endpoints | `src/network/` | L | blocked: needs a dual-stack host |
| G45 | [3299](https://kep.k8s.io/3299) | KMS per-write data keys (W25) | `src/resources/secret-encryption.lisp` | M | blocked: maintainer to decide the two-release rollout |

## Method

KEP metadata comes from `kubernetes/enhancements` and feature gates from the
v1.37.2 tag of `kubernetes/kubernetes`. The scripts are in `scripts/kep-coverage/`:

```sh
git clone --depth 1 https://github.com/kubernetes/enhancements.git /tmp/enhancements
git clone --depth 1 --branch v1.37.2 --filter=blob:none --sparse \
    https://github.com/kubernetes/kubernetes.git /tmp/k8s
git -C /tmp/k8s sparse-checkout set --no-cone '/pkg/features/*.go' \
    '/staging/src/k8s.io/*/pkg/features/*.go'
python3 -I scripts/kep-coverage/kep_metadata.py /tmp/enhancements keps.json
python3 -I scripts/kep-coverage/feature_gates.py gates.json $(find /tmp/k8s -path '*features/*.go' ! -name '*_test.go')
```

For an older release, clone that release's tag and pass `--release` (for example
`--release 1.36`): upstream removes a gate a few releases after it goes GA, so a
newer source no longer lists it. Before v1.33 most gates
have no release in their spec; pass `--previous` with the output for the release
before, and a gate is dated by when its stage changed. A gate is dated by the release it reached its
stage in: upstream adds a second GA entry when it locks a gate to its default, and
that later entry doesn't count. A KEP whose gates went GA in different releases is
filed under the last one. Some kubelet KEPs add a CPU or topology manager policy
option under a shared gate; they count by the release in which upstream lists the
option as stable.

The "Not applicable" column also counts KEPs gr8s replaces on purpose.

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
- Two gates went GA in v1.37 without a KEP that names them:
  - `InPlacePodVerticalScalingInitContainers`, resizing running init
    containers, an extension of 1287, covered under [v1.35](#v135);
  - `PLEGOnDemandRelist`, an internal kubelet change with no API effect.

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
| [5207](https://kep.k8s.io/5207) | `metrics.k8s.io` API definition | **Code:** `src/apiserver/resource-metrics-api.lisp`, which serves the API natively in place of metrics-server, at `v1` (preferred) and `v1beta1`. **Test:** `resource-metrics-api-test.lisp`. |
| [4192](https://kep.k8s.io/4192) | Storage Version Migrator in-tree | **API:** served at `storagemigration.k8s.io/v1`. **Code:** `src/resources/typed-apis.lisp` `reconcile-storage-version-migrations`; `storage-version-migration-rewrite` stores every object no newer than the migration's checkpoint again, as upstream's empty patch does: a custom resource converted to its storage version, any other object as it stands, so Secrets are written with the current encryption key. An object changed since is left. As upstream, a CRD's `status.storedVersions` is left to its owner. **Tests:** `typed-apis-test.lisp` `storage-version-migrations-complete-for-served-resources-and-fail-for-unknown-ones`, `storage-version-migrations-rewrite-objects-at-the-storage-version`; conformance CRUD case. |
| [4951](https://kep.k8s.io/4951) | Configurable tolerance for HPA | `hpa-within-tolerance-p` uses each direction's `behavior` tolerance, and the API refuses a negative one. **Test:** `hpa-controller-test.lisp` `hpa-tolerance-comes-from-behavior-in-each-direction`. |
| [5004](https://kep.k8s.io/5004) | DRA Extended Resource | **Code:** DeviceClass `extendedResourceName` is validated (`typed-apis.lisp` `normalize-device-class-spec`). Whether an extended resource a DeviceClass provides (by that name, or as `deviceclass.resource.kubernetes.io/<class>`) is DRA-backed is decided per node, as upstream decides it. A node that advertises the resource serves it as a device-plugin resource, and `pod-fits-node-unlocked` counts it there. On any other node the scheduler plans a ResourceClaim for it (`pod-node-extended-resource-claim-unlocked`, `pod-dra-extended-requests`). At binding (`reserve-pod-dra-claims-unlocked`) the scheduler creates that claim: owned by the Pod, annotated `resource.kubernetes.io/extended-resource-claim`, with one ExactCount request per container and resource, allocated and reserved. It records the claim in `pod.status.extendedResourceClaimStatus`, as upstream's PreBind does. A claim that ResourceQuota would refuse makes the node unfit. The node prepares the claim and gives each container the devices of the requests its `requestMappings` name (`dra-node.lisp` `container-dra-cdi-device-ids`). **Tests:** `scheduler-test.lisp` `dra-devices-satisfy-extended-resource-requests`, `dra-backed-extended-resources-are-decided-per-node`, `nodes-give-containers-their-dra-extended-resource-devices`. Quota counts the claim's devices by DeviceClass and the Pod's extended-resource requests; upstream's extra charge for any part of the claim the Pod doesn't count is nothing while a claim mirrors its Pod. |
| [4817](https://kep.k8s.io/4817) | ResourceClaim `status.devices` | Stored and validated as upstream: each entry names an allocated device once, within the limits on conditions, data and networkData (`src/resources/typed-apis.lisp` `validate-resource-claim-device-statuses`). **Test:** `typed-apis-test.lisp` `resource-claim-device-statuses-are-validated`. Writes are authorized as upstream's granular status authorization does: a changed allocation or `reservedFor` needs `resourceclaims/binding`, and changed `status.devices` entries need `resourceclaims/driver` for each driver, with the `associated-node:` or `arbitrary-node:` verb (`authorize-resource-claim-status-write`; `resource-claim-status-writes-need-driver-and-binding-permission`). |
| [4317](https://kep.k8s.io/4317) | Pod Certificates | **API:** served at `certificates.k8s.io/v1`. **Code:** `src/controllers/pod-certificate-signer.lisp`; kubelet in `src/kubelet/pod-volume-projection.lisp` `pod-certificate-volume-files`. **Tests:** `pod-certificate-test.lisp`, `podcertificaterequest-test.lisp`; 7 conformance cases. Status writes are validated as upstream's `ValidatePodCertificateRequestStatusUpdate` (one True Issued, Denied or Failed condition; terminal statuses immutable; an issued chain certifying the requested key with notBefore, notAfter and beginRefreshAt consistent and a lifetime of 1 hour to `maxExpirationSeconds`) and need `sign` for the signer (`validate-pod-certificate-request-status`; `podcertificaterequest-test.lisp` `pod-certificate-request-status-writes-are-validated-and-need-sign-permission`). Every upstream `keyType` is accepted and generated on the node: RSA 3072 and 4096 (exponent 65537), ECDSA P-256, P-384 and P-521, Ed25519, each with a PKCS#8 key and a stub request signed as Go signs it (`generate-pod-certificate-key`, `pod-certificate-stub-pkcs10-request`; `pod-certificate-test.lisp` `pod-certificate-key-types-give-verifiable-requests-and-pkcs8-keys`). |
| [3257](https://kep.k8s.io/3257) | Cluster Trust Bundles | **API:** served at `certificates.k8s.io/v1`. **Code:** `src/resources/bootstrap-resources.lisp` `validate-cluster-trust-bundle`; projection in `src/kubelet/pod-volume-projection.lisp` `cluster-trust-bundle-volume-files`. Signer-linked bundles need `attest` (`confirm-cluster-trust-bundle-attest`). **Tests:** `clustertrustbundle-test.lisp`, including `signer-linked-bundles-need-attest-for-their-signer`; 11 conformance cases. The API server's serving CA is published as the `kubernetes.io/kube-apiserver-serving` bundle, named for its content and replacing a stale one, as upstream's publisher does (`ensure-kube-apiserver-serving-bundle`; `the-kube-apiserver-serving-bundle-is-published`), and a projection holds each certificate once across the bundles it selects (`projected-trust-bundles-hold-each-certificate-once`). |
| [5055](https://kep.k8s.io/5055) | DRA device taints and tolerations | **Code:** `src/controllers/scheduler.lisp` `dra-device-tolerated-p`. DeviceTaintRule served at `resource.k8s.io/v1` (`validate-device-taint-rule-spec`). **Tests:** `scheduler-test.lisp` `scheduler-skips-untolerated-dra-device-taints`; `typed-apis-test.lisp` `device-taint-rules-follow-the-v1-lifecycle`. DeviceTaintRules taint the devices their `deviceSelector` names for scheduling, and a NoExecute device taint evicts the Pods of a claim using the device that don't tolerate it, after any `tolerationSeconds` (`node-taints.lisp` `reconcile-device-taint-evictions`; `scheduler-test.lisp` `device-taint-rules-steer-scheduling-and-evict`). Each rule reports upstream's `EvictionInProgress` condition: `PodsPendingEviction`, `Completed` or `NotStarted` for NoExecute, `NoEffect` with what NoExecute would do for None, `OtherEffect` otherwise, with Pods evicted since the controller started, updated at most every ten seconds per generation (`reconcile-device-taint-rule-statuses`; `device-taint-rules-steer-scheduling-and-evict`). |

### Partial

| KEP | Title | Evidence | What is missing |
|---|---|---|---|
| [1710](https://kep.k8s.io/1710) | Skip SELinux relabeling of volumes | **Code:** `seLinuxChangePolicy` validated in `src/kubelet/pod-runtime-model.lisp`; `seLinuxOptions` passed to CRI (`cri-selinux-options`). **Test:** `pod-security-context-test.lisp`. | API only. The managed containerd runs with SELinux off, so nothing is relabeled or mounted with `-o context`, and CSIDriver `seLinuxMount` is ignored. See below. |
| [3085](https://kep.k8s.io/3085) | PodReadyToStartContainers condition | **Code:** `src/runtime/containerd/runtime.lisp` `pod-sandbox-ready-condition`; `src/kubelet/pod-conditions.lisp` `pod-ready-to-start-containers-status`. A finished Pod reports False, as upstream stops its sandbox. **Test:** `upstream-parity-test.lisp` `pod-ready-to-start-containers-follows-the-sandbox`. | The kubelet's conditions appear as soon as a Pod is bound, before any agent has seen it: a deliberate difference (G13), as gr8s reports a bound Pod's status before its node does. |
| [5328](https://kep.k8s.io/5328) | Node Declared Features | **Code:** `src/resources/node-declared-features.lisp`. Each agent declares the features it implements in its hello (`NodeHello.declared_features`, `+node-declared-features+`), stored on the node record and published as `status.declaredFeatures`; an older agent declares none. The scheduler places a Pod only on a node declaring every feature it needs (`pod-scheduling-required-features`, upstream's InferForScheduling), reporting "node(s) didn't match Pod's required features" after the default filters. A resize of a bound Pod needing a feature its node doesn't declare is refused as upstream's admission refuses it (`pod-update-required-features`, `refuse-pod-update-beyond-node-features`). **Tests:** `scheduler-test.lisp` `pods-needing-a-feature-go-only-to-nodes-that-declare-it`, `updates-needing-a-feature-the-node-lacks-are-refused`. | No check of DRA ResourceSlices against `DRANodeAllocatableResources` (alpha). `ExtendWebSocketsToKubelet` isn't declared: it describes a kubelet streaming server gr8s doesn't have. |

### Missing

| KEP | Title | Notes |
|---|---|---|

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

## v1.36

Not counted here:

- 1710 (SELinux relabeling): two of its gates went GA in v1.36, but the last,
  `SELinuxMount`, went GA in v1.37, so it is listed under [v1.37](#v137).
- 3751 (VolumeAttributesClass): its gate got a second GA entry in v1.36, but it
  went GA in v1.34.
- Four KEPs planned GA for v1.36 didn't ship it:
  - 3243 `matchLabelKeys` in PodTopologySpread: gates still beta
  - 4800 CPU manager uncore cache: its policy option still beta
  - 5234 DRA ResourceSlice mixins: gate not in v1.36.7
  - 5307 Container restart rules: gate still beta

### Implemented

| KEP | Title | Evidence |
|---|---|---|
| [4639](https://kep.k8s.io/4639) | OCI images as a volume source (`volumes[].image`) | **Code:** `src/kubelet/pod-runtime-model.lisp` `validate-image-volume-source`; `src/kubelet/pod-volumes.lisp` `container-image-volume-mount` pulls by the volume's pull policy with the Pod's pull secrets and mounts read-only through CRI, with `subPath`. **Tests:** `pod-volumes-test.lisp` `pods-reject-malformed-image-volumes`, `image-volumes-mount-the-pulled-image-read-only`, `image-volume-pull-failures-hold-the-container-as-its-own-image-would`. No integration test on a real node yet ([gaps](k3s-gap-inventory.md)). |
| [5018](https://kep.k8s.io/5018) | DRA admin access | **Code:** `src/resources/typed-apis.lisp` `validate-dra-admin-access` refuses `adminAccess` in a claim, template or allocation unless the namespace is labelled `resource.kubernetes.io/admin-access=true`, on every write including status. The scheduler doesn't count admin allocations as using a device. **Tests:** `typed-apis-test.lisp` `dra-admin-access-requires-the-namespace-opt-in-label`; `scheduler-test.lisp` `scheduler-shares-dra-devices-through-admin-access`. |
| [4265](https://kep.k8s.io/4265) | `procMount: Unmasked` | `Unmasked` is allowed only when `hostUsers` is false (`pod-runtime-model.lisp` `validate-runtime-pod-spec`); Pod Security baseline allows it with user namespaces from v1.35 (`pod-security-admission.lisp`). Every other container gets upstream's masked and read-only `/proc` and `/sys` paths over CRI (`pod-volumes.lisp` `cri-masked-and-readonly-paths`). **Tests:** `pod-security-context-test.lisp` `security-context-policy-fields-are-validated`, `the-runtime-masks-proc-unless-the-container-asks-for-unmasked`. |
| [4816](https://kep.k8s.io/4816) | DRA prioritized list (`firstAvailable`) | `src/controllers/scheduler.lisp` `dra-map-request-options-unlocked` tries subrequests in order and names results `request/subrequest`; constraints and config accept either name. `normalize-resource-claim-spec` requires exactly one of `exactly` and `firstAvailable`, and validates and defaults each subrequest as upstream (DNS-label names, unique, at most 8, a device class, `allocationMode: ExactCount` and `count: 1` by default). **Tests:** `scheduler-test.lisp` `scheduler-uses-the-first-satisfiable-dra-subrequest`, `scheduler-advances-first-available-after-constraint-rejection`; `typed-apis-test.lisp` `dra-subrequests-are-validated-and-defaulted`. |
| [2258](https://kep.k8s.io/2258) | Node log query | **Code:** `src/apiserver/kubelet-server.lisp` `kubelet-log-query-response`, behind `--enable-system-log-query` (upstream's `enableSystemLogQuery`, off by default): `parse-node-log-query` and `validate-node-log-query` read and check `query`, `sinceTime`, `untilTime`, `tailLines`, `pattern` and `boot` as upstream, answering 400 or 406; a service in the journal is read with `journalctl` (`journalctl-arguments`), others and files from `/var/log` without leaving it (`log-query-file-text`). **Tests:** `kubelet-server-test.lisp` `node-log-query-parses-and-validates-as-upstream`, `kubelet-answers-node-log-queries-when-enabled`. |
| [5538](https://kep.k8s.io/5538) | Service account tokens for CSI drivers in the secrets field | **Code:** `src/kubelet/csi-node.lisp` `csi-driver-request-fields` puts `csi.storage.k8s.io/serviceAccount.tokens` in the NodePublish secrets under `serviceAccountTokenInSecrets`, otherwise in the volume context; `src/resources/csi-api.lisp` `validate-csi-driver-token-requests` refuses the field without `tokenRequests`, as upstream. **Tests:** `csi-test.lisp` `csi-drivers-get-pod-details-and-tokens-only-when-they-ask`, `csi-driver-token-requests-are-validated-as-upstream`. |
| [4876](https://kep.k8s.io/4876) | Mutable CSINode allocatable count | **Code:** `src/kubelet/csi-node.lisp` `register-csi-plugin` reads `NodeGetInfo`, and `refresh-csi-plugin-allocatable` asks again every CSIDriver `nodeAllocatableUpdatePeriodSeconds` (at least 10, validated) and at once when an attach failed with `ResourceExhausted`, as upstream's kubelet does; `src/resources/csi-api.lisp` `update-node-csi-registrations` publishes `allocatable.count`. The scheduler refuses a node whose CSINode count a Pod's new CSI volumes would exceed (`storage-controller.lisp` `csi-volume-limit-failure`), as upstream's NodeVolumeLimits plugin. **Tests:** `csi-test.lisp` `node-registrations-publish-a-csinode-only-when-they-change`; `storage-api-test.lisp` `csi-volume-limits-keep-a-node-within-its-allocatable-count`. A CSINode driver entry may change only its `allocatable`, as upstream validates updates; a driver that re-registers with a new node ID has its entry replaced (`csi-node-driver-identity`). **Tests:** `csi-test.lisp` `drivers-that-ask-are-asked-again-for-their-volume-count`, `csinode-entries-change-only-their-allocatable-count`. |
| [2862](https://kep.k8s.io/2862) | Fine-grained kubelet API authorization | **Code:** `src/apiserver/kubelet-server.lisp` `kubelet-request-subresources` checks `nodes/pods`, `nodes/healthz` and `nodes/configz` before `nodes/proxy`; `kubelet-authorized-p` asks a SubjectAccessReview. The `system:kubelet-api-admin` ClusterRole grants every kubelet subresource, the fine-grained ones included (`service-account.lisp` `ensure-system-cluster-roles`); `/healthz`, `/healthz/ping`, `/healthz/log` and `/healthz/syncloop` are served. **Tests:** `kubelet-server-test.lisp` `kubelet-paths-map-to-the-kubelet-subresources`, `kubelet-listener-authenticates-authorizes-and-serves`. `/pods` (the node's bound Pods with their observed status), `/runningpods` (the runtime's running Pods and containers) and `/configz` (`{"kubeletconfig": ...}`) are served (`kubelet-serves-pods-running-pods-and-configz`). |
| [127](https://kep.k8s.io/127) | User namespaces (`hostUsers: false`) | **Code:** `src/kubelet/user-namespaces.lisp`: `validate-pod-host-users`, `containerd-user-namespace-host-id` (a stable 65536-ID block per Pod), `containerd-pod-user-namespace`, `map-mounts-into-user-namespace` (idmapped mounts); the started-Pods metrics. Pod Security relaxes `runAsNonRoot` for such Pods (`psa-user-namespace-p`). **Tests:** `user-namespaces-test.lisp` (6 tests); `pod-security-admission-test.lisp`. Pod IDs come from the subordinate range `getsubids` gives the user `kubelet`, checked as the kubelet checks it, and `--user-namespaces-ids-per-pod` sets `idsPerPod` (`configure-user-namespace-ids`; `user-namespaces-test.lisp` `user-namespaces-use-the-kubelet-users-subordinate-ids`). Nodes report `status.runtimeHandlers[].features` from the runtime's CRI Status (`cri-runtime-handlers`, `note-node-runtime-handlers`; `bootstrap-resource-test.lisp` `nodes-report-their-runtime-handlers-features`), and a `hostUsers: false` Pod is refused on a handler the runtime says lacks `userNamespaces`, with upstream's message (`containerd-pod-user-namespace`, `runtime-handler-user-namespaces-p`; `host-users-false-needs-a-handler-with-user-namespaces`). |
| [740](https://kep.k8s.io/740) | External signing of service account tokens | **Code:** `src/resources/external-jwt-signer.lisp`. `gr8s serve --service-account-signing-endpoint PATH` uses an ExternalJWTSigner gRPC service (`proto/externaljwt-v1.proto`, upstream's API) over a Unix socket instead of gr8s's own keys. Its Metadata bounds token lifetimes. Sign signs each token's claims, with the returned header checked as upstream's plugin checks it: alg, kid and typ only, typ JWT, a kid of at most 1KB, RS256 or ES256/384/512, and a key not excluded from OIDC discovery. Tokens are verified, and the OIDC JWKS and signing algorithms published, from FetchKeys' PKIX keys, refetched when the refresh hint passes or a token names an unknown key. **Tests:** `service-account-test.lisp` `an-external-signer-signs-and-its-keys-verify-and-are-published`, `an-external-signers-header-is-checked-as-upstream`. The endpoint may be an abstract socket, `@name` (`make-unix-grpc-channel`), and P-521 keys verify ES512 tokens and are published as P-521 JWKs (`an-es512-external-signer-is-reached-by-an-abstract-socket`). Legacy Secret-based tokens are signed with gr8s's own key, as upstream's controller-manager signs them with its key file. |
| [3695](https://kep.k8s.io/3695) | PodResources API: DRA resources and `Get` | **Code:** `src/kubelet/pod-resources.lisp`: `start-podresources-server` serves `List`, `Get` and `GetAllocatableResources` on the standard socket; `podresources-dynamic-resources` reports prepared claims per container. **Tests:** `resource-manager-test.lisp` `independent-upstream-client-decodes-dra-podresources`, `dra-reporting-requires-preparation-for-this-pod-and-filters-request-scopes`, `podresources-unix-endpoint-uses-standard-status-and-stops-with-open-client`. `Get` refuses a terminated Pod, as upstream (`podresources-get-refuses-a-terminated-pod`). The kubelet's `/metrics` carries upstream's `kubelet_pod_resources_endpoint_requests_*` and `kubelet_pod_resources_endpoint_errors_*` counters by `server_api_version`, each once it has counted (`call-counting-podresources-endpoint`, `podresources-metrics-text`). |

### Partial

| KEP | Title | Evidence | What is missing |
|---|---|---|---|
| [3962](https://kep.k8s.io/3962) | Mutating admission policies | **API:** `MutatingAdmissionPolicy` and its binding served at `admissionregistration.k8s.io/v1`. **Code:** `src/apiserver/admission-policies.lisp` `admission-run-mutating-policies`, `admission-mutation-result`: match constraints, bindings, params, variables, match conditions, failure policy, ApplyConfiguration and JSONPatch, run before mutating webhooks. `reinvocationPolicy: IfNeeded` reinvokes policies across policies and webhooks, as upstream's reinvoker does (`admission-mutate`). **Tests:** `typed-apis-test.lisp` `mutating-admission-policy-applies-configurations`; `admission-webhooks-test.lisp` `if-needed-policies-run-again-after-a-webhook-changes-the-object`, `if-needed-policies-run-again-after-a-later-policy`. ApplyConfiguration merges with server-side apply's structural rules by the resource's schema, so lists merge by key (`admission-mutation-result`, `apply-overlay`; `apply-configurations-merge-lists-by-their-keys`). On write, as upstream validates it, a policy needs a resource rule, may match only `*`, CREATE, UPDATE and CONNECT, and its matchConditions, variables and mutation expressions are compiled (`validate-mutating-admission-policy-rules`, `validate-mutating-admission-policy-expressions`; `mutating-admission-policies-are-validated-and-compiled-when-written`). Upstream's v1 MutatingAdmissionPolicy has no status, so there is no type checking to report. | Policies don't run on CONNECT, which upstream allows them to match. |
| [4205](https://kep.k8s.io/4205) | PSI metrics | **Code:** `src/kubelet/kubelet-cadvisor.lisp` `parse-pressure-totals` emits `container_pressure_{cpu,memory,io}_{waiting,stalled}_seconds_total`. **Tests:** `kubelet-cadvisor-test.lisp` `pressure-files-parse-as-the-kernel-writes-them`, `oom-kills-and-pressure-stalls-render-as-cadvisor-names-them`. The Summary API (`/stats/summary`) reports the node's CPU, memory and IO `psi` from `/proc/pressure` (`kubelet-stats.lisp` `measure-node-pressure`; `kubelet-stats-test.lisp` `node-pressure-reaches-the-summary-api`). | The Summary API has no `psi` for Pods or containers. |

### Missing

| KEP | Title | Notes |
|---|---|---|

### Not applicable

| KEP | Title | Why |
|---|---|---|
| [3476](https://kep.k8s.io/3476) | Volume group snapshots | Out-of-tree CRDs (`groupsnapshot.storage.k8s.io`) and controller from external-snapshotter, with no in-tree gate. gr8s doesn't ship them; they would install as ordinary CRDs (not tried). |
| [5073](https://kep.k8s.io/5073) | Declarative validation | How upstream generates its validation code; the API is unchanged. gr8s validates by hand, and only message wording can differ. |
| [4153](https://kep.k8s.io/4153) | Declarative validation (first design) | Superseded by 5073. |

### Smaller differences noticed

- **CSI Pod info:** `csi-pod-context` sends the Pod's name, namespace, UID and
  service account to every driver; upstream sends them only when the CSIDriver
  sets `podInfoOnMount: true`.
- **CSINode:** a node heartbeat whose driver list differs replaces
  `spec.drivers` wholesale, so a manual edit is reverted.
- **CSIDriver:** only `attachRequired`, `volumeLifecycleModes` and
  `fsGroupPolicy` are immutable.
- **Kubelet API:** the kubelet authorizes `/pods`, `/configz`, `/runningpods`,
  `/checkpoint`, `/statusz` and `/flagz` but doesn't serve them.

## v1.35

Not counted here:

- 2902 (CPU manager `distribute-cpus-across-numa`): planned GA in v1.35, but the
  option is still beta there.
- 4216 (image pull per runtime class): planned GA in v1.35, but its gate is
  still alpha.
- `SystemdWatchdog` went GA in v1.35 without a KEP; see the smaller differences.

### Implemented

| KEP | Title | Evidence |
|---|---|---|
| [3015](https://kep.k8s.io/3015) | `PreferSameZone` and `PreferSameNode` traffic distribution | **Code:** `src/controllers/services.lisp` accepts `PreferClose`, `PreferSameZone` and `PreferSameNode`; `src/controllers/endpointslice-controller.lisp` `endpointslice-pod-endpoint` writes `forZones`, plus `forNodes` for `PreferSameNode`; `service-topology-mode` and `categorize-service-endpoints` use hints only when every ready endpoint has one, as kube-proxy does, for the eBPF load balancer and node ports. **Tests:** `networking-test.lisp` `external-ips-source-ranges-and-traffic-distribution-are-validated`; `service-lb-test.lisp` `endpoints-follow-topology-hints-only-when-every-ready-one-has-them`. Nothing tests the hints the controller writes. |
| [5067](https://kep.k8s.io/5067) | Pod generation | **Code:** `src/store/persistence.lisp` `update-pod-unlocked` bumps `metadata.generation` on a spec change, ignoring client values; graceful deletion bumps it (`src/kubelet/pod-deletion.lisp`). The kubelet sets `status.observedGeneration` once it has acted on that version (`src/kubelet/reconciler.lisp`) and copies it into conditions (`pod-conditions.lisp`). **Tests:** `pod-deletion-test.lisp` `pod-generation-is-server-owned-and-observation-follows-real-reconciliation`; `api-defaults-test.lisp`. |
| [5504](https://kep.k8s.io/5504) | Comparable resource versions | Every resourceVersion is a decimal integer from a counter that only rises, across restarts (`src/store/journal.lisp` `next-pod-revision-unlocked` reserves ceilings durably), HA renumbering and snapshot restore (`store-snapshot-materialize.lisp`). The KEP promises order within one resource type, which holds. No test checks the KEP's criteria directly. |
| [3673](https://kep.k8s.io/3673) | Kubelet parallel image pull limit | **Code:** `src/kubelet/container-images.lisp` `start-image-pull` pulls in background threads, one at a time by default as upstream's `serializeImagePulls`; `--serialize-image-pulls false` and `--max-parallel-image-pulls N` set the limit (`image-pull-limit`). **Tests:** `pod-runtime-gaps-test.lisp` `image-pulls-run-in-the-background-and-report-failures`, `image-pulls-respect-the-parallel-limit`. |
| [4540](https://kep.k8s.io/4540) | CPU manager `strict-cpu-reservation` | `--cpu-manager-policy-options strict-cpu-reservation` keeps the reserved CPUs out of the shared pool too, so Burstable and BestEffort containers don't run on them (`src/kubelet/resource-manager.lisp` `resource-shared-cpus`; [resource management](resource-management.md)). **Test:** `resource-manager-test.lisp` `strict-cpu-reservation-keeps-shared-containers-off-reserved-cpus`. |
| [3619](https://kep.k8s.io/3619) | `supplementalGroupsPolicy` | **Code:** validated in `pod-runtime-model.lisp`; passed to CRI by `pod-volumes.lisp` `cri-supplemental-groups-policy`; the bundled containerd enforces `Strict`. `status.containerStatuses[].user.linux` reports the uid, gid and groups the runtime says the process has (`runtime.lisp` `containerd-container-status-object`), and nodes that run Pods publish `status.features.supplementalGroupsPolicy`. **Tests:** `pod-security-context-test.lisp` `apparmor-profiles-and-supplemental-group-policy-reach-the-runtime`; `containerd-test.lisp` `container-status-reports-the-process-identity`; `bootstrap-resource-test.lisp` `node-list-and-watch-share-a-revision-over-http`. |
| [4210](https://kep.k8s.io/4210) | Maximum image GC age | `src/kubelet/container-images.lisp` `plan-image-garbage-collection` and `collect-unused-images` remove unused images as the kubelet's image manager does: by disk use between `--image-gc-high-threshold` and `--image-gc-low-threshold` (85% and 80%), least recently used first, and with `--image-maximum-gc-age` by age; in-use, pinned and newly seen images are kept. It runs every five minutes and before any eviction for disk pressure. **Test:** `pod-runtime-gaps-test.lisp` `image-garbage-collection-follows-the-kubelets-rules`. |
| [4622](https://kep.k8s.io/4622) | Topology manager `max-allowable-numa-nodes` | **Code:** `src/kubelet/topology-manager.lisp` `parse-topology-policy-options` reads `--topology-manager-policy-options` as upstream does (at least 8). `resource-manager.lisp` `check-topology-manager-machine` refuses any policy but `none` on a machine with more NUMA nodes than that, as `NewManager` does. **Tests:** `resource-manager-test.lisp` `topology-policy-options-are-checked-as-upstream`, `more-numa-nodes-than-allowed-refuse-alignment`. |
| [4368](https://kep.k8s.io/4368) | Job `managedBy` | **Code:** `src/resources/batch-resources.lisp` validates the field and makes it immutable; `src/controllers/job-controller.lisp` `job-managed-here-p` skips Jobs managed elsewhere. **Test:** `job-indexed-test.lisp` `job-managed-elsewhere-gets-no-pods-or-status-from-this-controller`. `managedBy` is validated as upstream's `IsDomainPrefixedPath` (a DNS subdomain, then an HTTP path that may hold more slashes, at most 63 characters; `validate-job-managed-by`), and a deleting Job managed elsewhere keeps its Pods' tracking finalizers, which upstream leaves to that controller (`release-deleting-job-pods`; `a-deleting-job-managed-elsewhere-keeps-its-pods-tracking-finalizers`). |

### Partial

| KEP | Title | Evidence | What is missing |
|---|---|---|---|
| [1287](https://kep.k8s.io/1287) | In-place Pod resize, including running init containers (v1.37 gate) | **Code:** `src/kubelet/pod-resize.lisp`: `write-pod-resize-response` serves `pods/resize`; `validate-pod-resize` keeps the QoS class and refuses other resources; `pod-resize-verdict` decides Deferred or Infeasible, retrying deferred resizes by priority; `reconcile-container-updates` calls CRI `UpdateContainerResources` or restarts by `resizePolicy`. Status `resources`, `allocatedResources` and the `PodResizePending`/`PodResizeInProgress` conditions are set. Pod-level resources resize too (KEP-5419: `merge-pod-level-resize` allows only cpu and memory and refuses removals, as upstream; `reconcile-pod-level-resources` gives the running containers that take their limits from the Pod the new ones and calls CRI `UpdatePodSandboxResources`; `pod-level-resources-resize-in-place`). Ordinary init containers resize too (`InPlacePodVerticalScalingInitContainers`, GA in v1.37), unless their resize policy restarts them, which upstream forbids; a running one takes its new resources in place, and nodes declare the feature. Before any in-place change, each lowered memory limit (container or pod-level) is checked against usage read through CRI `ListContainerStats`, and a resize that would go at or below it, or whose CRI update fails, stays in progress with `PodResizeInProgress` reason `Error` and upstream's message (`pod-resize-memory-error`, `note-pod-resize-error`). **Tests:** `pod-runtime-gaps-test.lisp`, 10 tests (`running-containers-take-new-resources-in-place-and-report-what-was-applied`, `ordinary-init-containers-resize-unless-their-policy-restarts-them`, `a-memory-limit-is-not-lowered-below-usage-and-the-resize-reports-error`, `a-failed-in-place-update-reports-resize-error` and others). | `status.resources` reports what gr8s applied, not what the runtime reads back. Resizing a sidecar is untested. |

### Missing

None.

### Not applicable

| KEP | Title | Why |
|---|---|---|
| [3983](https://kep.k8s.io/3983) | Kubelet drop-in configuration directory | Replaced on purpose: gr8s has no KubeletConfiguration file; nodes take flags from `/etc/gr8s/*.env`, and systemd drop-ins layer them. Not written down as a difference yet. |
| [859](https://kep.k8s.io/859) | kubectl command headers | kubectl only. |
| [5468](https://kep.k8s.io/5468) | Invariant testing | Upstream's test process. |
| [5589](https://kep.k8s.io/5589) | Remove gogo protobuf | Upstream's dependencies; the wire format is unchanged. |

### Smaller differences noticed

- **Systemd watchdog:** gr8s sends `READY=1` and `EXTEND_TIMEOUT_USEC`
  (`src/server/main.lisp` `notify-service-manager`) but never `WATCHDOG=1`, so a
  unit given `WatchdogSec=` is killed. The shipped units set none.
- **3015:** a node learns its zone only from endpoints already on it
  (`service-node-zone`), not from its `topology.kubernetes.io/zone` label, so a
  node with no endpoints ignores zone hints and spreads traffic cluster-wide.
- **5504:** Pods and Nodes share one counter and everything else another, where
  etcd has one; a Pod's resourceVersion can't be compared with a ConfigMap's,
  which the KEP doesn't promise.

## v1.34

Not counted here:

- 3695 and 4568: some of their gates went GA in v1.34, the last ones later, so
  they are under [v1.36](#v136) and [v1.37](#v137).
- 3288 (split stdout and stderr logs): planned GA in v1.34, but its gate is still
  alpha. gr8s ignores `stream`, as upstream does with the gate off.
- 3063's classic control-plane controller mode was removed before v1.34; only
  structured allocation counts.

### Implemented

| KEP | Title | Evidence |
|---|---|---|
| [2340](https://kep.k8s.io/2340) | Consistent reads from cache | gr8s has no watch cache; the contract is that a read with no resourceVersion is current. `src/apiserver/server.lisp` `linearizable-read-request-p` waits for a Raft ReadIndex round (`raft-member-await-linearizable-read`) and answers 503 if it can't get one. **Tests:** `raft-read-test.lisp` `a-follower-reads-only-what-the-leader-says-is-current`, `only-a-read-that-names-no-version-must-be-current`. |
| [3939](https://kep.k8s.io/3939) | Job Pod replacement policy | **Code:** `src/resources/batch-resources.lisp` defaults and validates `podReplacementPolicy`; `src/controllers/job-controller.lisp` `job-only-replace-failed-p` holds back replacements; `status.terminating` is published. **Test:** `job-indexed-test.lisp` `replacement-policy-failed-waits-for-a-deleted-pod-to-stop`. |
| [4427](https://kep.k8s.io/4427) | Relaxed DNS search validation | **Code:** `src/kubelet/pod-dns-config.lisp` `valid-pod-dns-search-p` accepts `_` and a lone `.`. **Test:** `pod-dns-config-test.lisp` `pod-dns-config-validates-literal-addresses-searches-and-required-none-servers`. |
| [4818](https://kep.k8s.io/4818) | Zero-second sleep action | `sleep.seconds` of 0 is accepted and returns at once (`src/kubelet/container-hooks.lisp`). No test for 0 or for refusing -1. |
| [4940](https://kep.k8s.io/4940) | Pod Security baseline forbids probe and lifecycle `host` | **Code:** `src/apiserver/pod-security-admission.lisp` `psa-host-probe-p`, from policy version v1.34, for every probe and handler of every container kind. **Tests:** `pod-security-admission-test.lisp` `pod-security-versioned-policy-fixtures-match-upstream-boundaries`. |
| [5080](https://kep.k8s.io/5080) | Ordered namespace deletion | **Code:** `src/resources/namespace-lifecycle.lisp` `reconcile-namespace-deletion` deletes Pods first and everything else once none remain. **Test:** `typed-apis-test.lisp` `namespaces-terminate-through-their-finalizer`, which has no Pods, so the order itself is untested. |
| [1880](https://kep.k8s.io/1880) | Multiple Service CIDRs | **API:** ServiceCIDR and IPAddress at `networking.k8s.io/v1`, validated. **Code:** `src/controllers/services.lisp`: `ensure-default-service-cidr`; `allocate-service-ip-unlocked` allocates from every ServiceCIDR and records an IPAddress per ClusterIP; `reconcile-service-ip-addresses` repairs them; `reconcile-service-cidrs` adds `networking.k8s.io/service-cidr-finalizer` and holds a deleted ServiceCIDR, `Ready=False` with reason `Terminating`, while an address only it covers is in use. A ServiceCIDR being deleted doesn't count as covering one (upstream counts it). **Tests:** `networking-test.lisp` `cluster-ips-come-from-every-service-cidr-and-are-claimed`, `service-cidrs-are-protected-while-their-addresses-are-in-use`. |
| [3331](https://kep.k8s.io/3331) | Structured authentication configuration | **Code:** `src/resources/jwt-authenticator.lisp`: `gr8s serve --authentication-config` reads an `AuthenticationConfiguration`, checked as upstream checks it; bearer JWTs from its issuers authenticate after OIDC discovery and JWKS (`fetch-jwt-issuer-keys`, refetched on an unknown `kid`), an RS256/384/512, PS256/384/512 or ES256/384 signature, `iss`, `aud`, `exp`/`nbf` and `claimValidationRules`, then map to username, groups and uid by claim with prefixes or by CEL expression, with CEL `claimValidationRules`, `extra` and `userValidationRules` (`jwt-issuer-identity`, `authenticate-external-jwt`, `authenticate-bearer-token`). **Tests:** `jwt-authenticator-test.lisp`. The `anonymous` section lets unauthenticated requests through as `system:anonymous`, to the paths its conditions name (`anonymous-identity-for`), and the file is reloaded when it changes, an invalid change keeping the running configuration (`reload-authentication-configuration`). Without an `anonymous` section unauthenticated requests are refused, stricter than upstream's default. |
| [3063](https://kep.k8s.io/3063) | Dynamic resource allocation | **API:** DeviceClass, ResourceClaim, ResourceClaimTemplate and ResourceSlice at `resource.k8s.io/v1`. **Code:** `src/controllers/resource-claim-controller.lisp` makes claims from templates, owned by the Pod; the kubelet registers drivers and calls `NodePrepareResources`/`NodeUnprepareResources` with CDI (`src/kubelet/dra-node.lisp`). `release-finished-resource-claims` drops ended Pods from `reservedFor` and deallocates; allocated claims carry `resource.kubernetes.io/delete-protection`. **Tests:** `csi-test.lisp` `upstream-dra-driver-registers-publishes-prepares-and-unprepares`, `dra-claims-are-projected-only-to-their-reserved-pod`; `scheduler-test.lisp` `dra-claims-are-released-when-their-pods-go-and-protected-while-held`. The kubelet's unprepare isn't awaited before a released device is allocated again, which upstream doesn't wait for either. |
| [4601](https://kep.k8s.io/4601) | Authorize with field and label selectors | A list scoped by `metadata.name` is authorized as that name (`in-cluster-api.lisp` `field-selector-exact-name`), as upstream does. SubjectAccessReview selectors are validated (`validate-access-review-selector`; `typed-apis-test.lisp` `subject-access-review-selectors-are-validated`). The CEL authorizer library's resource checks take `fieldSelector()` and `labelSelector()`, passed to the authorizers as raw selectors (`admission-policies.lisp`; `crd-validation-rules-test.lisp` `cel-authorizer-checks-carry-field-and-label-selectors`). RBAC ignores selectors, as upstream's does. |
| [4381](https://kep.k8s.io/4381) | DRA structured parameters | **Code:** `src/controllers/scheduler.lisp` allocates from complete ResourceSlice pools with CEL selectors and constraints, then writes the allocation and `reservedFor`. **Tests:** `scheduler-test.lisp` `scheduler-allocates-an-unallocated-dra-claim-from-a-node-resource-slice`, `scheduler-applies-device-class-cel-selectors`, `dra-claims-are-shared-by-several-pods-up-to-the-limit`; `reservedFor` is at most 256 Pods, each once (`resource-claim-reserved-for-is-bounded-and-unique`). ResourceQuota counts claims' devices per DeviceClass, `<class>.deviceclass.resource.k8s.io/devices`, as upstream's claim evaluator (`resource-quota.lisp` `quota-resource-claim-usage`; `policy-api-test.lisp` `quota-counts-resource-claim-devices-by-device-class`). A node writes only its own ResourceSlices, as upstream's node authorizer and NodeRestriction allow (`node-authorizer-allows-p`, `node-restrict-resource-slice`; `typed-apis-test.lisp` `nodes-write-only-their-own-resource-slices`). |
| [4633](https://kep.k8s.io/4633) | Anonymous access only for configured endpoints | **Code:** `src/resources/jwt-authenticator.lisp` `parse-authentication-anonymous` reads the AuthenticationConfiguration `anonymous` section with upstream's validation (conditions only when enabled, unique non-empty paths); `anonymous-identity-for` gives `system:anonymous` in `system:unauthenticated` only for those paths, and only to a request with no credentials (`src/apiserver/in-cluster-api.lisp`); RBAC still decides. Anonymous is off by default. **Tests:** `jwt-authenticator-test.lisp` `anonymous-requests-follow-the-authentication-configuration`, `authentication-configuration-reloads-when-valid`. |
| [1790](https://kep.k8s.io/1790) | Recover from volume expansion failure | `validate-storage-update` (`src/resources/storage-api.lisp`) lets a bound claim's request come back down to anything more than its `status.capacity`, as upstream, and refuses less. **Test:** `storage-provisioner-test.lisp` `claims-recover-from-an-expansion-by-lowering-the-request`. The kubelet records node expansion as upstream's does: `NodeResizeInProgress` with a `NodeResizeError` condition ("failed to expand pvc with ...") on a failure it retries, `NodeResizeInfeasible` on a final one, and on success the new capacity with the status and resize conditions cleared (`storage-claim-node-resized`; `csi-test.lisp`). Status writes are validated as upstream's `ValidatePersistentVolumeClaimStatusUpdate`: `allocatedResourceStatuses` values among upstream's five, native keys only `storage`, `allocatedResources` valid quantities (`validate-claim-resize-status`; `storage-api-test.lisp` `claim-resize-status-writes-are-validated`). `allocatedResources` and the controller statuses are the CSI external-resizer's to write. |
| [3751](https://kep.k8s.io/3751) | VolumeAttributesClass | **API:** `storage.k8s.io/v1` with immutable `driverName` and `parameters`; the `kubernetes.io/vac-protection` finalizer (`src/controllers/storage-controller.lisp`). The static binder (`storage-volume-matches-claim-p`) matches a claim's class as upstream does. **Tests:** `storage-http-test.lisp` `volume-attributes-classes-follow-the-kubernetes-lifecycle`; `storage-api-test.lisp` `static-binding-honours-the-volume-attributes-class`. The `VolumeAttributesClass` ResourceQuota scope counts claims whose spec, current or target class satisfies it, only for claim resources, as upstream's PVC evaluator (`quota-matches-claim-p`; `policy-api-test.lisp` `volume-attributes-class-quota-scope-counts-matching-claims`). Modifying a volume to its class is the CSI external-resizer's, as upstream ([storage](persistent-storage.md)). |
| [4369](https://kep.k8s.io/4369) | Special characters in environment variable names | **Code:** `src/kubelet/env-files.lisp` `relaxed-environment-name-p` (printable ASCII except `=`), applied to `env[].name`, `envFrom.prefix` and `fileKeyRef.key` (`pod-runtime-model.lisp` `validate-environment-names`). **Test:** `pod-runtime-gaps-test.lisp` `environment-variable-names-follow-upstreams-relaxed-rule`. Upstream's v1.37 kubelet takes every ConfigMap and Secret key as a variable and records no `InvalidEnvironmentVariableNames` Event; gr8s does the same (a key can't hold `=`), so nothing is skipped to report. |
| [3902](https://kep.k8s.io/3902) | Taint eviction controller | **Code:** `src/resources/node-taints.lisp` `reconcile-node-taint-evictions`, with `tolerationSeconds` and the disruption guard. **Test:** `upstream-parity-test.lisp` `lifecycle-taints-evict-pods-from-a-node-that-has-gone`. Evictions raise upstream's `TaintManagerEviction` Events, "Marking for deletion Pod ..." and, when the taint no longer applies, "Cancelling deletion of Pod ..." (`record-pod-event`; `lifecycle-taints-evict-pods-from-a-node-that-has-gone`, `a-pod-no-longer-tainted-out-has-its-deletion-cancelled`). |
| [3960](https://kep.k8s.io/3960) | Sleep lifecycle action | **Code:** `src/kubelet/container-hooks.lisp` `validate-container-lifecycle-handler`, `run-container-hook`; preStop stops waiting at the grace deadline. **Test:** `pod-runtime-gaps-test.lisp` `lifecycle-handlers-need-one-supported-action`. The sleep itself ends early when a preStop hook's grace is cut or runs out, as upstream cancels it with the hook's context (`interruptible-sleep`; `a-sleep-hook-is-interruptible`). |
| [647](https://kep.k8s.io/647) | API server tracing | **Code:** `src/otel/apiserver-tracing.lisp`: `gr8s serve --tracing-config-file` reads a `TracingConfiguration` (endpoint, `samplingRatePerMillion`), checked as upstream checks it; each request gets a `KubernetesAPI` SERVER span joining its `traceparent` (`handle-http-request`), sampled parent-based then by trace ID ratio, exported in batches over OTLP/gRPC (`export-apiserver-spans`). **Tests:** `otel-test.lisp` `apiserver-tracing-configuration-is-read-and-checked-as-upstream`, `apiserver-spans-sample-by-parent-then-by-rate`, `apiserver-spans-reach-an-otlp-grpc-collector`, `api-requests-get-a-span-that-joins-the-callers-trace`. Webhook calls are child spans, upstream's "Call validating webhook" and "Call mutating webhook" with their configuration, webhook, resource, subresource, operation and UID, and the webhook gets their `traceparent`; an aggregated API gets the request span's `traceparent` (`call-admission-webhook-traced`, `aggregator-forwarded-headers`; `webhook-calls-are-child-spans-that-pass-the-trace-on`). The in-cluster listener starts the request span before authentication and authorization, so it covers them as upstream's does (`call-with-apiserver-request-span`). A traced request's store operations are child spans, "Create store", "Get store", "List store", "Update store" and "Delete store" with the resource, namespace and name, errors when they fail, as upstream's etcd3 store starts "Create etcd3" and the like (`with-storage-span`, `call-with-storage-span`; `traced-store-operations-are-child-spans`). |
| [2831](https://kep.k8s.io/2831) | Kubelet tracing | **Code:** `src/otel/kubelet-tracing.lisp`: `gr8s serve` and `gr8s agent` take `--kubelet-tracing-config-file`, the kubelet configuration's `tracing` block (endpoint, `samplingRatePerMillion`), checked as upstream checks it (`parse-tracing-configuration :embedded t`). Each pass over a Pod the node runs is a `syncPod` span, `syncTerminatingPod` while it is deleted, and `syncTerminatedPod` once its containers have stopped for good (`reconciler.lisp` `call-with-pod-sync-span`, `pod-sync-span-name`), and each CRI call a CLIENT span named for its method with otelgrpc's `rpc.*` attributes, a child of that pass, whose `traceparent` goes to the runtime in the call's metadata (`cri-tracing-interceptor`, hooked into CRI channels by `make-unix-grpc-channel :cri t`). Each request to the kubelet's HTTP server past authentication and authorization is a SERVER span named for its method and route, as otelrestful's filter starts one (`GET /pods`, `GET /logs/{logpath:*}`), joining the caller's `traceparent`, an error for a 5xx (`call-with-kubelet-server-span`, `kubelet-request-route`). Sampled parent-based then by trace ID ratio, exported as service `kubelet` over OTLP/gRPC. **Tests:** `otel-test.lisp` `kubelet-tracing-configuration-is-the-kubelet-tracing-block`, `cri-calls-are-client-spans-under-the-pod-sync-that-carry-its-trace`, `pod-syncs-are-spans-only-when-the-kubelet-is-traced`, `kubelet-spans-are-sampled-by-rate-and-exported-as-the-kubelet`, `kubelet-requests-are-server-spans-named-for-their-route`, `terminated-pod-syncs-are-sync-terminated-pod-spans`. The managed containerd runs without its own tracing (its `OTEL_*` variables are removed on purpose, `managed-containerd.lisp`), so it receives the trace context but exports nothing; an external containerd with tracing on continues the trace. Runtime tracing is the runtime's, not the kubelet's. |

### Partial

| KEP | Title | Evidence | What is missing |
|---|---|---|---|
| [2400](https://kep.k8s.io/2400) | Node swap | **Code:** `src/kubelet/container-resources.lisp`. On a node with swap, every container gets `memory.swap.max`. Under `NoSwap`, upstream's default, it's 0. Under `--memory-swap-behavior LimitedSwap`, a Burstable Pod's non-critical container that requests memory other than its limit gets its request's share of the node's memory, of the node's swap, as upstream's `calcSwapForBurstablePods` (`container-limited-swap-p`, `limited-swap-bytes`). Agents report their swap (`NodeHello.swap`), published as `status.nodeInfo.swap.capacity`. **Tests:** `container-resources-test.lisp` `containers-use-no-swap-on-a-node-with-swap`, `limited-swap-gives-burstable-containers-their-share`, `nodes-publish-the-swap-their-agents-report`. `--fail-swap-on true` refuses to start a node with swap, with upstream's message (`validate-node-resource-options`; `fail-swap-on-refuses-a-node-with-swap`). | gr8s defaults `--fail-swap-on` to `false` where upstream's kubelet defaults `failSwapOn` to true, as `NoSwap` already keeps containers out of swap (a maintainer decision). |

### Missing

| KEP | Title | Notes |
|---|---|---|

### Not applicable

| KEP | Title | Why |
|---|---|---|
| [4033](https://kep.k8s.io/4033) | Cgroup driver from CRI | Replaced on purpose: gr8s writes the managed containerd's configuration itself and leaves the cgroup layout to the runtime, so there's no kubelet driver to choose. Not written down yet. |
| [4247](https://kep.k8s.io/4247) | Scheduler queueing hints | Scheduler internals. gr8s retries pending Pods on every pass, about once a second. |
| [4330](https://kep.k8s.io/4330) | Compatibility versions | gr8s is one binary for one version; there is no `--emulated-version`. |
| [5100](https://kep.k8s.io/5100) | Windows kube-proxy DSR and overlay | gr8s has no Windows nodes and no kube-proxy. |
| [5116](https://kep.k8s.io/5116) | Streaming JSON for LIST | No wire change. gr8s still builds a whole list as one string (`src/apiserver/http.lisp` `json-response`). |
| [5241](https://kep.k8s.io/5241) | Beta feature gate promotion requirements | Upstream process. |

### Smaller differences noticed

- **Lifecycle `tcpSocket`:** gr8s refuses it in postStart and preStop; upstream
  accepts it (and it does nothing).
- **Indexed Jobs:** with `TerminatingOrFailed`, a terminating Pod's index isn't
  replaced until it stops; upstream replaces it at once.
- **5080:** a Pod deletion failing for a reason other than 404 or 409 raises
  instead of setting `NamespaceDeletionContentFailure`.
- **3902:** webhooks see taint evictions from `node-lifecycle-controller`, not
  `taint-eviction-controller`.

## v1.33

Not counted here:

- 1880 (multiple Service CIDRs): its last gate went GA later; it is under
  [v1.34](#v134).
- 2008 (container checkpointing) and 4176 (CPU manager `distribute-cpus-across-cores`):
  planned GA in v1.33, but still beta and alpha.
- Several CPU manager options share the `CPUManagerPolicyOptions` gate, which went
  GA in v1.33; only `full-pcpus-only` (2625) was stable then.
- `BtreeWatchCache` went GA without a KEP; gr8s has no watch cache.

### Implemented

| KEP | Title | Evidence |
|---|---|---|
| [753](https://kep.k8s.io/753) | Sidecar containers | **Code:** `src/kubelet/init-containers.lisp` `next-pod-container-specs` holds the next init container until a sidecar has started; `container-effective-restart-policy` always restarts sidecars; `pod-conditions.lisp` counts their readiness; `container-hooks.lisp` `stop-pod-sidecars-in-reverse` stops them after the applications, in reverse; `pod-spec-resource-totals` counts them in the scheduler's requests. **Tests:** `pod-runtime-gaps-test.lisp` `sidecars-start-first-and-keep-running-beside-later-containers`, `a-crashed-sidecar-restarts-under-any-pod-restart-policy`, `deletion-stops-applications-before-sidecars-and-runs-pre-stop-hooks`; `init-containers-test.lisp`. Untested: a startup probe holding the next container back, and the scheduler's sum with sidecars. |
| [3094](https://kep.k8s.io/3094) | Topology spread `nodeAffinityPolicy` and `nodeTaintsPolicy` | **Code:** `src/resources/pod-topology-spread.lisp` `topology-node-included-p`, used in both filtering and scoring. **Tests:** `pod-topology-spread-test.lisp` `node-inclusion-policies-choose-which-domains-count`. |
| [3850](https://kep.k8s.io/3850) | Job backoff limit per index | **Code:** `src/resources/batch-resources.lisp` validation; `src/controllers/job-controller.lisp` `account-job-observations` (per-index failures, `status.failedIndexes`, `FailIndex`), `job-terminal-decision`. **Tests:** `job-indexed-test.lisp` `per-index-limit-retries-one-index-and-records-the-failure-count`, `max-failed-indexes-stops-the-job-early`, `fail-index-rule-fails-the-index-without-a-retry`. |
| [3998](https://kep.k8s.io/3998) | Job success policy | **Code:** `validate-job-success-policy`; `src/controllers/job-policy.lisp` `job-success-policy-message`; `finish-job` sets `SuccessCriteriaMet`, stops the remaining Pods, then `Complete`. **Tests:** `job-indexed-test.lisp` `success-policy-completes-the-job-with-pending-indexes`, `success-policy-rule-matching`. |
| [4008](https://kep.k8s.io/4008) | CRD validation ratcheting | **Code:** `src/resources/crd-schema.lisp` `crd-validate-value` passes unchanged values, pairing properties and map-list entries with the old object; `crd-validation-rules.lisp` suppresses CEL failures on unchanged values unless the rule uses `oldSelf`. **Test:** none really: `crd-validation-rules-test.lisp` `rules-honor-message-fields-and-ratchet-unchanged-values` checks messages only. |
| [4444](https://kep.k8s.io/4444) | Service traffic distribution | See [3015 under v1.35](#v135): `PreferClose` is handled as `PreferSameZone`. |
| [3633](https://kep.k8s.io/3633) | `matchLabelKeys` and `mismatchLabelKeys` in Pod affinity | Validated (`src/resources/pod-affinity.lisp`); merged into each term's `labelSelector` as `In`/`NotIn` requirements from the Pod's labels at creation (`merge-pod-affinity-label-keys`), which the scheduler then applies. **Tests:** `policy-api-test.lisp` `pod-affinity-validation-refuses-malformed-terms`, `pod-affinity-label-keys-merge-into-the-selector-at-creation`. |
| [1495](https://kep.k8s.io/1495) | Volume populators | `dataSource` and `dataSourceRef` are stored and immutable; at creation each is copied to the other when alone (a cross-namespace `dataSourceRef` is refused, as without upstream's alpha gate), and both are validated as upstream (`storage-api.lisp` `normalize-claim-data-sources`); built-in provisioners leave such claims to an external one (`storage-claim-provisionable-p`). **Test:** `storage-api-test.lisp` `claim-data-sources-are-kept-in-step-and-validated`. |
| [2433](https://kep.k8s.io/2433) | Topology aware hints (`service.kubernetes.io/topology-mode: Auto`) | `src/controllers/endpointslice-controller.lisp` `allocate-topology-hints` gives ready endpoints `forZones` hints by each zone's share of the ready nodes' CPU, within 20% either way, moving endpoints from zones with surplus to zones short of their minimum, and drops hints when upstream's safeguards fail (a node or endpoint without a zone, fewer endpoints than zones, an overloaded zone). The annotation takes precedence over `trafficDistribution`; the data plane honours the hints. No events. **Test:** `endpointslices-test.lisp` `topology-mode-auto-allocates-zone-hints-by-cpu`. |
| [3857](https://kep.k8s.io/3857) | Recursive read-only mounts | **Code:** `pod-runtime-model.lisp` `validate-recursive-read-only-mount`; `pod-volumes.lisp` `container-mount-recursive-read-only-p` resolves `IfPossible` and `Enabled` by the Pod's runtime handler's CRI-reported support (`runtime-handler-recursive-read-only-p`), `Enabled` without it being a container configuration error, and sets CRI `recursive_read_only`; nodes report `status.runtimeHandlers[].features.recursiveReadOnlyMounts`; container statuses carry `volumeMounts` with the mode the runtime used (`attach-volume-mount-statuses`). **Tests:** `recursive-read-only-test.lisp`; `bootstrap-resource-test.lisp` `nodes-report-their-runtime-handlers-features`. A runtime whose CRI Status can't be read falls back to the kernel version. |
| [4193](https://kep.k8s.io/4193) | Bound service account token improvements | **Code:** `src/resources/service-account-tokens.lisp`: `mint-service-account-token` adds `jti`; `service-account-claims-extra` gives `credential-id`, Pod and node names and UIDs; projected tokens carry the node (`pod-token-node-claim`). **Test:** `typed-apis-test.lisp` `token-reviews-report-what-a-pod-bound-token-proves`. Since the review, tokens may be bound to Nodes and Node-bound tokens are checked against the live Node (`typed-apis-test.lisp` `token-reviews-report-what-a-pod-bound-token-proves`). |
| [2625](https://kep.k8s.io/2625) | CPU manager `full-pcpus-only` | Exclusive CPUs are taken a whole core at a time (`resource-pick-cpus`), and `--cpu-manager-policy-options full-pcpus-only` refuses a split core with `SMTAlignmentError`. **Test:** `resource-manager-test.lisp` `exclusive-cpus-take-whole-cores-and-full-pcpus-only-refuses-a-split`. |
| [2644](https://kep.k8s.io/2644) | Honor the PV reclaim policy | Provisioned Delete volumes carry `kubernetes.io/pv-controller` (`storage-provisioned-volume`), released after reclaim (`optional-delete-persistent-volume`) or when the policy changes. **Tests:** `work-queue-test.lisp` `a-volume-deleted-before-its-reclaim-waits-for-its-storage`, `a-retained-volume-does-not-wait-on-the-pv-controller`. |

### Partial

| KEP | Title | Evidence | What is missing |
|---|---|---|---|

### Missing

| KEP | Title | Notes |
|---|---|---|

### Not applicable

| KEP | Title | Why |
|---|---|---|
| [2589](https://kep.k8s.io/2589) | Portworx CSI migration | Upstream's in-tree volume plugins; gr8s has none. |
| [3866](https://kep.k8s.io/3866) | nftables kube-proxy | gr8s has no kube-proxy; its eBPF data plane replaces it on purpose ([networking](networking.md)). |

### Smaller differences noticed

- **4008:** `allOf`, `anyOf`, `oneOf` and `not` branches are checked without the
  old value.

## v1.32

Not counted here:

- 4193 and 4622: some of their gates or options went GA in v1.32, the rest later;
  they are under [v1.33](#v133) and [v1.35](#v135).
- 6007 (NUMA utilization topology options) shares the topology manager options gate,
  which went GA in v1.32, but its options are alpha.
- Two KEPs name their gates wrongly in `kep.yaml`: 3221
  (`StructuredAuthorizationConfiguration`) and 4026 (`CronJobsScheduledAnnotation`).
- `StrictCostEnforcementForVAP` and `StrictCostEnforcementForWebhooks` went GA
  without a KEP. gr8s enforces upstream's CEL cost limits at run time: a per-call
  limit, a shared budget per policy binding and one for match conditions
  (`cel-run-budgeted` in cl-cel; `src/apiserver/admission-policies.lisp`,
  `admission-webhooks.lisp`). Tests: `admission-webhooks-test.lisp`
  `cel-errors-follow-its-logic-and-budget`; `crd-validation-rules-test.lisp`
  `policy-expressions-share-a-runtime-budget`.

### Implemented

| KEP | Title | Evidence |
|---|---|---|
| [4017](https://kep.k8s.io/4017) | Pod index label | StatefulSet Pods get `apps.kubernetes.io/pod-index` (`src/controllers/statefulset-controller.lisp`); Indexed Job Pods get `batch.kubernetes.io/job-completion-index` as label and annotation (`job-controller.lisp` `apply-job-pod-index`). **Tests:** `statefulset-creates-pods-in-order-with-stable-identity`; `job-indexed-test.lisp` `indexed-pods-carry-index-identity-and-hostname`. |
| [4026](https://kep.k8s.io/4026) | CronJob scheduled timestamp annotation | `src/controllers/cronjob-controller.lisp` writes `batch.kubernetes.io/cronjob-scheduled-timestamp` in RFC 3339 in the CronJob's time zone. **Test:** `cronjob-test.lisp` `due-schedule-creates-one-owned-annotated-job` (UTC only). |
| [4358](https://kep.k8s.io/4358) | Custom resource field selectors | **Code:** `src/resources/crd-resources.lisp` `validate-crd-selectable-fields`; `crd-conversion.lisp` `crd-field-selector-test`, applied to list and watch at the requested version. **Test:** `crd-conversion-test.lisp` `field-selectors-read-the-requested-version`. |
| [4420](https://kep.k8s.io/4420) | Retry `generateName` | `create-core-resource` (`src/resources/core-resources.lisp`) and the Pod path (`assign-generated-pod-name-unlocked`) try 8 names under the store's write lock, then answer 409. **Test:** `generated-pod-names-test.lisp` `generated-pod-name-collisions-retry-without-overwriting-existing-uid`. |
| [1967](https://kep.k8s.io/1967) | Size memory-backed volumes | `src/kubelet/pod-volumes.lisp` `pod-memory-volume-bytes` sizes the tmpfs as upstream's `calculateEmptyDirMemorySize`: the node's allocatable memory, lowered to the Pod's memory limit and then to `sizeLimit`. **Tests:** `pod-volumes-test.lisp` `memory-emptydir-mounts-once-and-keeps-contents-across-container-attempts`, `unbounded-and-disk-emptydirs-choose-the-right-backing`; `storage-provisioner-test.lisp` `memory-empty-dirs-are-sized-by-the-smallest-limit`. |
| [3221](https://kep.k8s.io/3221) | Structured authorization configuration | **Code:** `src/apiserver/authorization-config.lisp`: `gr8s serve --authorization-config` reads an `AuthorizationConfiguration`, checked as upstream checks it, into an ordered chain of Node, RBAC, Webhook, AlwaysAllow and AlwaysDeny authorizers in which the first decision wins (`authorizer-chain-decision`, after `system:masters` as upstream). A Webhook asks its server with a SubjectAccessReview through its kubeconfig, may deny, is skipped when its CEL `matchConditions` don't select the request, caches for `authorizedTTL`/`unauthorizedTTL` and follows its `failurePolicy` (`webhook-authorizer-decision`). Without the file the chain is gr8s's fixed one. The file is reloaded when it changes, an invalid change keeping the running chain (`reload-authorization-configuration`); `InClusterConfig` is refused, as kube-apiserver refuses it; decisions, webhook evaluations and fail-opens, match condition errors and exclusions, and reloads of both this and the authentication file are counted with upstream's metric names (`authorization-metrics-text`). **Tests:** `authorization-config-test.lisp`. `apiserver_authorization_webhook_duration_seconds` isn't published. |
| [3545](https://kep.k8s.io/3545) | Topology manager `prefer-closest-numa-nodes` | **Code:** NUMA distances come from sysfs (`discover-resource-topology`). With the option, `better-topology-mask` chooses between masks of one width by average distance, as upstream's `Closest`, under any policy but `single-numa-node`. A machine without distances refuses the option. **Tests:** `resource-manager-test.lisp` `prefer-closest-numa-nodes-chooses-the-nearest-pair`, `more-numa-nodes-than-allowed-refuse-alignment`. |
| [1847](https://kep.k8s.io/1847) | StatefulSet PVC retention policy | **Code:** `src/resources/statefulset-resources.lisp` defaults and validates the policy; `statefulset-controller.lisp` `statefulset-claim-object` and `statefulset-scaled-claim-references` set claim owners. **Tests:** `statefulset-test.lisp` `statefulset-retention-keeps-or-deletes-claims-on-scale-down`, `statefulset-retention-collects-claims-with-the-set`. Since the review, owner references became reconciled on every sync (`statefulset-retention-changes-reach-existing-claims`). |
| [1860](https://kep.k8s.io/1860) | LoadBalancer `ipMode` | The eBPF plan skips ingress entries with `ipMode: Proxy` (`service-lb-controller.lisp` `service-external-addresses`), and gr8s's own load balancer publishes `Proxy`. **Tests:** `service-lb-test.lisp` `service-lb-plan-serves-external-addresses-from-shared-slots`. Since the review, `normalize-service-load-balancer-status` validates and defaults `ipMode` (`networking-test.lisp` `service-status-subresource-owns-status-and-collection-delete-matches-labels`). |

### Partial

| KEP | Title | Evidence | What is missing |
|---|---|---|---|
| [1769](https://kep.k8s.io/1769) | Memory manager | With `--topology-manager-policy single-numa-node`, `src/kubelet/resource-manager.lisp` `plan-node-pod-resources` places a Pod's memory and hugepages on one NUMA node with its CPUs and devices, sets CRI `cpuset_mems`, and refuses with `TopologyAffinityError` when nothing fits. Only Guaranteed Pods are pinned; others get a NUMA node only to align their plugin devices. **Tests:** `resource-manager-test.lisp` `numa-devices-cpus-memory-and-hugepages-share-one-affinity`, `only-guaranteed-pods-are-pinned-to-a-numa-node`. `--memory-manager-policy` (`Static`, gr8s's default, or `None`, which pins no memory) and `--reserved-memory` in upstream's format, taken out of each NUMA node's memory and hugepages (`parse-reserved-memory`, `apply-reserved-memory`; `reserved-memory-and-the-memory-manager-policy`, `memory-manager-flags-are-parsed-as-upstream`). | gr8s defaults to `Static` where upstream defaults to `None` (kept, so existing single-numa-node nodes keep their memory pinning; a maintainer decision). The reservations aren't checked against kube-reserved, system-reserved and the eviction threshold, which gr8s has no flags for. |

### Missing

None.

### Not applicable

| KEP | Title | Why |
|---|---|---|
| [3805](https://kep.k8s.io/3805) | kubectl server-side apply by default | kubectl only. |

### Smaller differences noticed

- **Indexed Jobs:** the injected `JOB_COMPLETION_INDEX` reads the Pod's label;
  upstream reads the annotation. The value is the same.
- **4358:** selectable field paths can't use bracketed names.

## v1.31

Not counted here: 3017's and 24's `kep.yaml` miss their gates
`PDBUnhealthyPodEvictionPolicy` and `AppArmorFields`; both went GA in v1.31 and
count here.

### Implemented

| KEP | Title | Evidence |
|---|---|---|
| [3017](https://kep.k8s.io/3017) | PDB `unhealthyPodEvictionPolicy` | **Code:** `src/resources/budget-resources.lisp` validates it; `src/apiserver/pod-eviction.lisp` `pod-eviction-budget-check` lets an unready Pod through under `AlwaysAllow`, or under `IfHealthyBudget` when the budget is healthy. **Tests:** `disruption-budget-test.lisp` `eviction-of-an-unready-pod-follows-the-unhealthy-policy`, `eviction-of-a-pod-not-running-skips-the-budget`. |
| [3335](https://kep.k8s.io/3335) | StatefulSet start ordinal | **Code:** `src/controllers/statefulset-controller.lisp` `statefulset-start-ordinal`. **Test:** `statefulset-test.lisp` `statefulset-honors-its-start-ordinal`. |
| [3715](https://kep.k8s.io/3715) | Elastic Indexed Jobs | **Code:** `batch-resources.lisp` `validate-job-completions-update`; `job-controller.lisp` `job-surplus-indexed-pods` removes Pods beyond the new completions. **Test:** `batch-resources-test.lisp` `indexed-jobs-scale-completions-only-in-tandem-with-parallelism` (validation only). |
| [4009](https://kep.k8s.io/4009) | CDI devices from device plugins | `src/kubelet/device-plugins.lisp` `device-plugin-container-config` collects the CDI names from `Allocate` (checkpointed with it); `src/runtime/containerd/cri.lisp` passes them in CRI `cdi_devices`. **Test:** `cri-test.lisp` `cri-container-config-carries-dra-cdi-devices` covers the CRI message; the device plugin path is untested. |
| [3762](https://kep.k8s.io/3762) | PV `lastPhaseTransitionTime` | Stamped at creation and when a `/status` write changes the phase without giving a new time (`src/resources/storage-api.lisp` `stamp-persistent-volume-phase-transition`), and on the controller's phase changes (`storage-controller.lisp` `storage-status`). **Test:** `storage-api-test.lisp` `persistent-volume-phase-transitions-are-timestamped`. |
| [3836](https://kep.k8s.io/3836) | Ingress connectivity reliability | **Code:** `src/network/pod-host-ports.lisp` `start-proxy-health-server`, `proxy-health-response`: each node serves kube-proxy's `:10256` `/healthz` and `/livez` once it has applied its Service state; `/healthz` fails, with `nodeEligible: false`, while the control plane says the node is tainted `ToBeDeletedByClusterAutoscaler` (`control-plane-runtime.lisp` `node-proxy-ineligible-p`, a snapshot field). Per-Service health check node ports for `externalTrafficPolicy: Local` as before. **Tests:** `networking-test.lisp` `node-wide-proxy-health-follows-the-nodes-eligibility`; `node-session-test.lisp` `snapshots-tell-a-node-it-is-being-removed`. Nodes have no `deletionTimestamp` in gr8s, so the taint is the only signal. |
| [3329](https://kep.k8s.io/3329) | Job Pod failure policy | **Code:** `batch-resources.lisp` validation; `src/controllers/job-policy.lisp` `job-pod-failure-action`; `job-controller.lisp` applies `FailJob`, `FailIndex`, `Ignore` and `Count`, with `FailureTarget` first. `DisruptionTarget` is set by the eviction API and scheduler preemption. **Tests:** `job-indexed-test.lisp` `fail-job-rule-fails-the-job-and-terminal-condition-waits-for-pods`, `ignore-rule-on-disruption-replaces-the-pod-without-counting`. Since the review, every disruption source sets `DisruptionTarget` (`record-pod-disruption-target`; `upstream-parity-test.lisp` `disruptions-carry-the-disruption-target-condition`). |
| [2185](https://kep.k8s.io/2185) | Random Pod selection on ReplicaSet scale-down | `src/controllers/workload-controller.lisp` `replica-set-deletion-order` ranks as upstream's `ActivePodsWithRanks`, ready and creation times compared in logarithmic age buckets (`logarithmic-age-rank`, the base-2 logarithm of the age in nanoseconds), Pods in one bucket by UID, an unstamped Pod newest, and sidecar restarts after regular ones. **Test:** `upstream-parity-test.lisp` `replica-set-scale-down-deletes-the-pods-upstream-would`. |

### Partial

| KEP | Title | Evidence | What is missing |
|---|---|---|---|
| [24](https://kep.k8s.io/24) | AppArmor | **Code:** `src/kubelet/pod-runtime-model.lisp` `validate-apparmor-profile`; `pod-effective-apparmor-profiles`; `pod-volumes.lisp` `cri-apparmor-profile`; nodes without AppArmor refuse Pods that need it (`pod-apparmor-failure`). **Tests:** `pod-security-context-test.lisp` `a-node-without-apparmor-refuses-pods-that-require-it`, `apparmor-profiles-and-supplemental-group-policy-reach-the-runtime`. | The managed containerd is configured with `disable_apparmor = true` (`managed-containerd.lisp`), so on an AppArmor host containers get no default profile and requested profiles aren't applied (security; not yet tried on such a host). The deprecated `container.apparmor.security.beta.kubernetes.io/*` annotations are checked by Pod Security but not copied to fields, and give no warning. |

### Missing

None.

### Not applicable

| KEP | Title | Why |
|---|---|---|
| [2395](https://kep.k8s.io/2395) | Removing in-tree cloud providers | gr8s has no in-tree provider. An external one is supported as upstream's kubelet does: `gr8s agent --cloud-provider external` (and `serve`'s) registers the Node with the `node.cloudprovider.kubernetes.io/uninitialized` NoSchedule taint, once (`record-node-cloud-provider`). A cloud controller manager can then write the Node's labels, `spec.providerID` (immutable once set, as upstream validates it, and also settable by `--provider-id`), and `status.addresses` through `nodes/status`, and remove the taint. No cloud controller manager has been run against gr8s yet ([cloud node provisioning](design-cloud-node-provisioning.md)). |
| [4569](https://kep.k8s.io/4569) | cgroup v1 maintenance mode | Replaced on purpose: gr8s needs cgroup v2 (`gr8s doctor` checks it). |

### Smaller differences noticed

- **4569:** the agent doesn't refuse to start on cgroup v1; it starts and then
  misbehaves (no socket load balancing, wrong stats).
- **3836:** the health check node port always reports `serviceProxyHealthy: true`.
- **3335:** a new Pod's revision under a `partition` is decided against
  `start + partition`; upstream may compare the ordinal with the partition alone
  (not checked).

## v1.30

Not counted here:

- 3352 and 3488 don't list the gates that went GA (`AggregatedDiscoveryEndpoint`,
  `ValidatingAdmissionPolicy`); both count here.
- `ZeroLimitedNominalConcurrencyShares` went GA for API Priority and Fairness,
  whose KEP (1040) went GA earlier; see the smaller differences.

### Implemented

| KEP | Title | Evidence |
|---|---|---|
| [2681](https://kep.k8s.io/2681) | Pod `status.hostIPs` | `src/apiserver/pod-status-http.lisp` `add-pod-host-address` sets `hostIP` and `hostIPs`; the downward API takes both. **Tests:** `pod-status-http-test.lisp` `assigned-pods-publish-the-nodes-address`. Nodes have one IPv4 address, so there is never a second entry ([gaps](k3s-gap-inventory.md): dual-stack is partial). |
| [3022](https://kep.k8s.io/3022) | `minDomains` in topology spread | `src/resources/pod-topology-spread.lisp` `topology-spread-minimum` treats the minimum as 0 with fewer eligible domains. **Tests:** `pod-topology-spread-test.lisp` `min-domains-counts-missing-domains-as-empty`. |
| [3352](https://kep.k8s.io/3352) | Aggregated discovery | `src/apiserver/aggregated-discovery.lisp` serves `apidiscovery.k8s.io/v2` for `/api` and `/apis`, aggregated APIs included. The document carries an ETag that answers `If-None-Match` with 304, and an aggregated version whose server is unavailable is served from its last document as `Stale`. **Tests:** `server-side-apply-test.lisp` `aggregated-discovery-describes-builtin-and-custom-resources`; `http-test.lisp` `legacy-discovery-fallback-for-aggregated-discovery-clients`. `server-side-apply-test.lisp` `aggregated-discovery-marks-unavailable-servers-stale`. |
| [3521](https://kep.k8s.io/3521) | Pod scheduling gates | Gates validated on create and only removable (`pod-admission-policy.lisp` `validate-pod-policy-update`); the scheduler skips gated Pods and binding refuses them; `PodScheduled=False/SchedulingGated`. **Test:** `pod-readiness-gates-test.lisp` `scheduling-gates-hold-a-pod-until-they-are-all-removed`. |
| [3716](https://kep.k8s.io/3716) | Admission webhook `matchConditions` | `src/apiserver/admission-webhooks.lisp` `admission-conditions-result`, with `failurePolicy` governing errors; `admission-resources.lisp` `normalize-admission-match-conditions` validates and compiles them. **Tests:** `admission-webhooks-test.lisp` `match-conditions-select-and-failure-policy-governs-their-errors`. |
| [2799](https://kep.k8s.io/2799) | Fewer Secret-based service account tokens | No token Secrets are generated; Pods get projected tokens. A `kubernetes.io/service-account-token` Secret made by hand is filled with a non-expiring legacy token, the CA and its namespace (`service-account.lisp` `reconcile-legacy-token-secrets`), and deleted when its account goes or is replaced. Its token authenticates to the API server only while the Secret stands, holds that token and isn't marked `legacy-token-invalid-since`, and while the account is the same, and records `kubernetes.io/legacy-token-last-used` (`service-account-tokens.lisp` `verify-legacy-service-account-jwt`). Retiring the signing key that signed one invalidates it. **Test:** `service-account-test.lisp` `legacy-token-secrets-are-filled-checked-and-revoked`. |
| [1610](https://kep.k8s.io/1610) | `ContainerResource` HPA metrics | `src/controllers/hpa-controller.lisp` `hpa-resource-proposal` uses the named container's usage and request. Since the review, a missing container is a missing metric and the source is validated (`hpa-controller-test.lisp` `container-resource-metrics-naming-an-absent-container-scale-nothing`). |
| [3488](https://kep.k8s.io/3488) | ValidatingAdmissionPolicy | `src/apiserver/admission-policies.lisp`: matching, bindings, params, variables, match conditions, `Deny`, `Warn` and `Audit`, `failurePolicy`, `status.typeChecking`, the authorizer. Custom resource parameters are read at the version the policy names (`admission-policy-param-type`). **Tests:** `typed-apis-test.lisp` `validating-admission-policy-denies-selected-writes`, `validating-admission-policy-reads-custom-resource-parameters`; `crd-validation-rules-test.lisp` `policies-report-type-checking-in-status`, `policy-expressions-share-a-runtime-budget`. `Audit` failures and `auditAnnotations` go to the request's audit event (`--audit-log-path`) as upstream publishes them: `validation.policy.admission.k8s.io/validation_failure` and `policy/key`, evaluated before a denial (`publish-admission-policy-audit-annotations`; `typed-apis-test.lisp` `validating-admission-policy-audit-goes-to-the-audit-event`, `audit-events-carry-admission-annotations`). Expressions are compiled when the policy is written, as upstream's validation does: matchConditions, variables, validations (bool), messageExpressions (string) and auditAnnotation values (string or null), with `params` declared only under a `paramKind` (`validate-admission-policy-expressions`; `validating-admission-policy-expressions-are-compiled-when-written`). |
| [3838](https://kep.k8s.io/3838) | Mutable scheduling directives of gated Pods | **Code:** `src/resources/pod-admission-policy.lisp` `validate-pod-spec-update` allows a client only images, a lowered deadline, added tolerations, removed gates and, while gated, scheduling directives within upstream's limits (`validate-gated-pod-directive-update`): nodeSelector entries only added, required node affinity only narrowed (no terms added or removed once there are some; each term keeps its expressions and only gains more), preferred node affinity free, pod affinity and anti-affinity unchanged. **Tests:** `http-test.lisp` `pod-updates-change-only-what-upstream-allows`, `gated-pod-directives-change-only-within-upstreams-limits`. |
| [3756](https://kep.k8s.io/3756) | Volume reconstruction after a kubelet restart | Replaced by durable records: the agent keeps its Pods and per-volume records (CSI `vol_data.json`) and cleans up from them after a restart (`cleanup-pod-volumes`). **Tests:** `csi-test.lisp` `the-last-pod-using-a-volume-unstages-it`; `agent-runtime-test.lisp`. Nodes report `status.volumesInUse`, and `reconcile-volume-attachments` holds a detach until the node has unmounted the volume (`volume-attachment-detach-held-p`; `csi-test.lisp` `attachments-wait-for-the-node-to-stop-using-the-volume`); `status.volumesAttached` lists the CSI volumes attached to the node, as upstream's attach/detach controller keeps it (`reconcile-node-volumes-attached`; `nodes-report-their-attached-volumes`). Volumes of Pods the node no longer knows (a lost store, or a reboot that took their sandboxes) are found on disk, under the kubelet root's `pods/` and the log root, and cleaned up: CSI volumes unpublished from their `vol_data.json` records, the rest unmounted and removed (`cleanup-orphaned-pod-volumes`; `orphaned-pod-volumes-are-found-and-cleaned-up`). |

### Partial

| KEP | Title | Evidence | What is missing |
|---|---|---|---|

### Not applicable

| KEP | Title | Why |
|---|---|---|
| [1441](https://kep.k8s.io/1441) | kubectl debug | kubectl only (gr8s serves ephemeral containers). |
| [2305](https://kep.k8s.io/2305) | Metrics cardinality enforcement | No component-base metrics; gr8s's metrics have fixed labels. |
| [3141](https://kep.k8s.io/3141) | Prevent volume mode conversion | Enforced by the external snapshotter. |
| [3458](https://kep.k8s.io/3458) | Cloud controller manager node predicates | gr8s has no cloud controller manager. |
| [3638](https://kep.k8s.io/3638) | kubectl plugin subcommands | kubectl only. |
| [3705](https://kep.k8s.io/3705) | Cloud dual-stack `--node-ip` | No cloud provider; nodes have one IPv4 address. |
| [3895](https://kep.k8s.io/3895) | `kubectl delete -i` | kubectl only. |
| [4402](https://kep.k8s.io/4402) | Go workspaces | Upstream's build. |

### Smaller differences noticed

- **API Priority and Fairness:** implemented (`src/apiserver/flowcontrol.lisp`:
  classification, seats, shuffle-sharded fair queuing by flow, 429s, mandatory objects,
  response headers, lending and borrowing within `lendablePercent` and
  `borrowingLimitPercent`), but queues are served by fewest requests running rather
  than virtual finish time, idle seats are lent on demand rather than reallocated from
  measured demand every 10 seconds, Exempt levels lend nothing, and only list requests
  take more than one seat. The
  suggested objects aren't installed, and edited mandatory objects aren't reset.
- **3352:** `freshness` is always `Current`; an unavailable aggregated API is
  left out rather than listed `Stale`. No ETag.
- **Node addresses:** no `Hostname` entry in `status.addresses`.

## v1.29

Not counted here: 3294 (provisioning from snapshots in other namespaces) was
planned GA in v1.29; its gate lives in the external snapshotter and was still alpha.
365's and 3299's `kep.yaml` miss gates that went GA here (`RemainingItemCount`,
`KMSv2KDF`).

### Implemented

| KEP | Title | Evidence |
|---|---|---|
| [727](https://kep.k8s.io/727) | Kubelet resource metrics endpoint | `src/kubelet/kubelet-stats.lisp` `kubelet-resource-metrics-text`, served at `/metrics/resource` and authorized as `nodes/metrics`. **Tests:** `kubelet-stats-test.lisp` `resource-metrics-match-the-kubelet-text`; `kubelet-server-test.lisp` `kubelet-scrape-failure-reports-the-error-metric`. |
| [2876](https://kep.k8s.io/2876) | CRD validation rules (CEL) | `src/resources/crd-validation-rules.lisp`: all rule fields, estimated cost limits per rule and per CRD, runtime budget, transition rules, ratcheting. **Tests:** `crd-validation-rules-test.lisp` `rules-are-compiled-when-a-definition-is-admitted`, `rules-run-with-their-costs-on-writes`, `transition-rules-compare-with-the-old-object`. |
| [2879](https://kep.k8s.io/2879) | Job `status.ready` | `src/controllers/job-controller.lisp` counts ready active Pods. No test. |
| [3668](https://kep.k8s.io/3668) | Reserved NodePort ranges | `src/controllers/services.lisp` `service-range-static-band`; `assign-service-node-ports` allocates above the static band first. **Test:** `upstream-parity-test.lisp` `service-addresses-and-node-ports-come-from-above-the-static-band` (the band only). |
| [3107](https://kep.k8s.io/3107) | NodeExpandSecret | **Code:** `src/kubelet/csi-node.lisp` `expand-csi-volumes` calls `NodeExpandVolume` with the PV's `nodeExpandSecretRef` for a published volume whose claim waits for the node; `src/resources/storage-controller.lisp` `apply-node-volume-expansions` records the result on the claim. **Test:** `csi-test.lisp` `resized-csi-claims-are-expanded-on-their-node`. |
| [2485](https://kep.k8s.io/2485) | ReadWriteOncePod | Validated (`storage-api.lisp` `validate-storage-access-modes`); the scheduler refuses a node while another assigned Pod uses the claim (`storage-controller.lisp` `pod-node-storage-failure`; `read-write-once-pod-claims-go-to-the-first-pod-scheduled`). As upstream's VolumeRestrictions in preemption, a lower-priority Pod on a node holding the claim is a victim there (`node-preemptable-p`, `node-preemption-victims-unlocked`; `a-higher-priority-pod-preempts-the-holder-of-its-read-write-once-pod-claim`). A CSI driver with the `SINGLE_NODE_MULTI_WRITER` node capability gets ReadWriteOncePod as `SINGLE_NODE_SINGLE_WRITER` and ReadWriteOnce as `SINGLE_NODE_MULTI_WRITER`, as upstream's kubelet maps them; others get `SINGLE_NODE_WRITER` (`csi-access-mode`; `csi-test.lisp` `read-write-once-pod-is-single-node-single-writer-for-capable-drivers`). |
| [3466](https://kep.k8s.io/3466) | Component health SLIs | The API server serves `/metrics/slis`: `kubernetes_healthcheck`, each health check's current result, and `kubernetes_healthchecks_total`, how often each has passed or failed (`server.lisp` `health-sli-metrics-text`). The kubelet serves its own: its `/healthz` checks (`ping`, `log`, `syncloop`) as `type="healthz"` once `/healthz` has run them, as upstream's slis registry has them (`kubelet-server.lisp` `kubelet-sli-metrics-text`). **Tests:** `http-test.lisp` `health-checks-are-reported-as-slis`, `kubelet-server-test.lisp` `kubelet-listener-authenticates-authorizes-and-serves`. |

### Partial

| KEP | Title | Evidence | What is missing |
|---|---|---|---|
| [365](https://kep.k8s.io/365) | Paginated lists | Built-in and custom resources page through `template-list-page` with signed tokens, snapshots at the token's revision, `remainingItemCount`, and 410 with a fresh token when expired. **Tests:** `core-resource-http-test.lisp` `core-resource-http-selectors-pagination-and-expiration`; `durable-resource-watches-test.lisp` `durable-resource-history-expires-with-a-replacement-token`; `crd-api-test.lisp` `custom-lists-and-continue-tokens-cannot-replay-a-previous-definition`. Nodes and Pods page with the same tokens, resuming after the last name (`node-watch.lisp` `node-list-page`; `bootstrap-resource-test.lisp` `node-lists-page-with-limit-and-continue`). APIServices page the same way (`apiservice-list-page`), and unselected Node, Pod and APIService pages carry `remainingItemCount` (`bootstrap-resource-test.lisp` `apiservice-and-pod-lists-page-with-limit-and-continue`). | Node, Pod and APIService pages after the first show the objects as they are then, not a snapshot at the token's revision. |
| [1040](https://kep.k8s.io/1040) | API Priority and Fairness | `src/apiserver/flowcontrol.lisp`: classification, seats per level, queueing, 429s, mandatory objects. **Tests:** `crd-validation-rules-test.lisp` `requests-classify-by-flow-schema-and-report-it`, `priority-levels-share-seats-and-queue-or-refuse-the-rest`. Fair queuing as upstream's queue set does it. A flow (FlowSchema and `distinguisherMethod` user or namespace) is shuffle-sharded onto `handSize` of the level's queues, and joins the one with the least work waiting, looked at from a turning offset. Virtual time advances at the seats asked for, at most the level's, per active queue. Each request's work is its seats for 3ms plus its final seats for their latency, and the queue whose head would finish first in virtual time goes next. A queue is credited or charged when a request's real service time differs from 3ms (`flowcontrol-deal-hand`, `flowcontrol-choose-queue`, `flowcontrol-sync-time`, `flowcontrol-dispatch`; `priority-levels-queue-flows-fairly`, `fair-queuing-dispatches-by-virtual-finish-time`). Seats are reallocated every 10 seconds from measured demand, as upstream's updateBorrowing does. Each level's seat demand (seats running plus waiting) is integrated over time; its average plus standard deviation is smoothed, and its peak is kept. An Exempt level keeps the most it used. Each limited level keeps at least its unlendable seats and as many of its own as it used, and the nominal seats are shared out by smoothed demand within each level's borrowing limit, as computeConcurrencyAllocation does. A level runs within that current limit, which starts at half its lendable seats lent, and a request wider than the limit runs when nothing else does (`flowcontrol-note-demand`, `flowcontrol-reallocate`, `flowcontrol-allocate`; `priority-levels-lend-idle-seats-and-zero-share-levels-borrow`). Work is estimated as v1.37's estimators estimate it (`flowcontrol-request-estimate`). A list takes a seat per 100KB its objects use, up to 1MB, since every list is served from memory as from upstream's watch cache (`SizeBasedListCostEstimate`; `wide-list-requests-take-more-seats`). A create, update, patch or delete takes a seat per ten watches open on its resource, up to ten, and holds them 5ms per seat of the work after it ends (`flowcontrol-mutating-estimate`; `mutating-requests-take-seats-for-their-watchers`). A watch in a limited level holds seats until it has sent its initial events: a list's worth when it sends them (`sendInitialEvents`, or resourceVersion unset or 0), else one. The watch handlers, the flows stream and proxied aggregated watches signal initialization, as upstream's watch initialization signal (`flowcontrol-call-with-watch`; `watches-hold-seats-only-while-they-initialize`). | No suggested objects; see [v1.30](#v130). |
| [3299](https://kep.k8s.io/3299) | KMS v2 | `src/protocol/kms-v2.lisp` speaks upstream's plugin protocol; `src/resources/secret-encryption.lisp` wraps a data key with the plugin and follows key ID rotation; the `kms-providers` health check. Configured by flags instead of an EncryptionConfiguration file, on purpose ([Secrets](configmap-secret-api.md)). **Tests:** `kms-v2-test.lisp` (7 tests). | One data key encrypts every Secret until the KMS key rotates: no per-write key derivation (`KMSv2KDF`), so random-nonce reuse limits aren't bounded. Only Secrets are encrypted. |

### Missing

| KEP | Title | Notes |
|---|---|---|

### Smaller differences noticed

- **Gaps documentation:** [the gaps inventory](k3s-gap-inventory.md) and
  [certificate management](certificate-management.md) still say external KMS is
  outside support; it is supported.
- **3668:** `healthCheckNodePort` is allocated from the bottom of the range, inside
  the static band.
- **365:** lists always include an empty `continue`; upstream omits it.
- **727:** on a collection error, every other series is dropped; upstream reports
  what it has.

## v1.28

Not counted here: 2799's first gates went GA in v1.28, its last in v1.30, where it is
listed. 3327 (CPU manager `align-by-socket`) was planned GA in v1.28 but is still
alpha.

### Implemented

| KEP | Title | Evidence |
|---|---|---|
| [606](https://kep.k8s.io/606) | PodResources API: device assignments | `src/kubelet/pod-resources.lisp` `podresources-devices`: resource name, device IDs and NUMA topology per container, on the standard socket (mode 0600). **Tests:** `resource-manager-test.lisp` `podresources-reflects-real-reservations-and-allocatable-includes-assigned`. |
| [1884](https://kep.k8s.io/1884) | PodResources API: CPU and memory assignments | `podresources-pod` reports exclusive `cpu_ids`; `podresources-memory` reports memory and hugepage blocks with NUMA topology, under `single-numa-node` (gr8s's form of the memory manager, see 1769 under [v1.32](#v132)). **Test:** `numa-devices-cpus-memory-and-hugepages-share-one-affinity`. |
| [2403](https://kep.k8s.io/2403) | PodResources API: allocatable resources | `podresources-allocatable`: healthy devices, CPUs less reserved ones under the static policy, memory and hugepages per NUMA node. **Test:** `podresources-unix-endpoint-uses-standard-status-and-stops-with-open-client`. |
| [1669](https://kep.k8s.io/1669) | Proxy terminating endpoints | `src/controllers/endpointslice-controller.lisp` `endpointslice-pod-endpoint` writes `serving` and `terminating`; `categorize-service-endpoints` falls back to serving terminating endpoints as kube-proxy does. **Tests:** `service-lb-test.lisp` `endpoints-fall-back-to-serving-terminating-ones`, `endpoints-categorize-by-traffic-policy`. |
| [2238](https://kep.k8s.io/2238) | Probe-level `terminationGracePeriodSeconds` | `src/kubelet/container-probe-spec.lisp` `validate-container-probe`; `container-probe-manager.lisp` `checkpoint-container-probes` uses it for the kill, persisting the deadline. **Tests:** `container-probe-manager-test.lisp` `failed-probe-stop-reuses-absolute-deadline-after-runtime-reconstruction`. |
| [2595](https://kep.k8s.io/2595) | Expanded DNS configuration | `src/kubelet/pod-dns-config.lisp` `validate-pod-dns-spec` (32 searches, 2048 characters); `pod-dns-fit-limits` trims the merged list. **Test:** `pod-dns-config-test.lisp` `pod-dns-config-validates-literal-addresses-searches-and-required-none-servers`. |
| [3333](https://kep.k8s.io/3333) | Retroactive default StorageClass | `src/resources/storage-controller.lisp` `reconcile-storage-bindings` gives unbound claims with no class the current default; `""` opts out. **Test:** `storage-api-test.lisp` `retroactive-default-class-respects-explicit-opt-out`. |
| [3325](https://kep.k8s.io/3325) | SelfSubjectReview | `src/resources/auth-reviews.lisp` answers `selfsubjectreviews` with the caller's user info, `extra` included for every identity: a service account's, a certificate user's `credential-id`, an impersonated user's (`user-info-object`); every authenticated user may ask. **Test:** `typed-apis-test.lisp` `user-info-reports-every-identitys-extra`. |
| [2268](https://kep.k8s.io/2268) | Non-graceful node shutdown | **Code:** `src/controllers/garbage-collection.lisp` `collect-terminating-pods-on-out-of-service-nodes` force-deletes the terminating Pods of a not-ready Node tainted `node.kubernetes.io/out-of-service`, marking them Failed with `DisruptionTarget` (`DeletionByPodGC`); `src/resources/csi-api.lisp` `volume-attachment-detach-held-p` then lets their volumes detach though the node never unmounted them. **Tests:** `garbage-collection-test.lisp` `terminating-pods-on-out-of-service-nodes-are-force-deleted`; `csi-test.lisp` `attachments-wait-for-the-node-to-stop-using-the-volume`. |

### Partial

None.

### Missing

None.

### Not applicable

| KEP | Title | Why |
|---|---|---|
| [1440](https://kep.k8s.io/1440) | kubectl events | kubectl only. |
| [3178](https://kep.k8s.io/3178) | iptables chain ownership | gr8s has no kube-proxy or iptables. |
| [3453](https://kep.k8s.io/3453) | Minimal iptables-restore | gr8s has no kube-proxy or iptables. |
| [3498](https://kep.k8s.io/3498) | Metrics stability levels | Upstream's metrics framework. |
| [3685](https://kep.k8s.io/3685) | EndpointSlice reconciler in staging | Upstream's code layout. |
| [3935](https://kep.k8s.io/3935) | Oldest node, newest control plane | Replaced on purpose: agents speak gr8s's node protocol, which must match exactly (`ensure-node-protocol-version`), and `gr8s upgrade apply` upgrades servers, then agents. No written skew policy yet. |

### Smaller differences noticed

- **Volume detach:** after a Pod on an unreachable node is force-deleted,
  `reconcile-volume-attachments` detaches its volumes at once, with no wait for
  unmount (upstream waits up to 6 minutes) and no fencing.
- **1669:** `serving` also requires the Node to be Ready.
- **606:** no request rate limit on the PodResources socket.

## v1.27

Not counted here: 2438 (dual-stack API server Service) and 2804 (consolidated
workload conditions) were planned GA in v1.27, but their gates never reached it.

### Implemented

| KEP | Title | Evidence |
|---|---|---|
| [2053](https://kep.k8s.io/2053) | Hugepages in the downward API | `src/kubelet/pod-runtime-model.lisp` `validate-resource-field-reference`; `pod-volume-projection.lisp` `downward-resource-value`, for env and volumes. **Test:** `hugepages-test.lisp` `hugepage-downward-references-use-byte-reservations-and-zero-for-unset-sizes`. |
| [2727](https://kep.k8s.io/2727) | gRPC probes | `src/kubelet/container-probe-transport.lisp` `run-grpc-container-probe` calls `grpc.health.v1.Health/Check`; only `SERVING` passes. **Tests:** `container-probe-test.lisp` `grpc-probes-call-the-standard-health-method-and-require-serving`. |
| [3140](https://kep.k8s.io/3140) | CronJob `timeZone` | `src/resources/cronjob-resources.lisp` validates IANA names (with cl-cronexpr's `load-cron-zone`, which refuses path tricks) and refuses `TZ=` in schedules; the controller schedules in the zone. **Tests:** `cronjob-test.lisp` `cronjob-defaults-and-admission-refusals`; `cron-schedule-test.lisp` `time-zone-names-are-validated`. Needs tzdata on the host. |
| [3726](https://kep.k8s.io/3726) | Standard application protocols | The KEP defines `kubernetes.io/h2c`, `ws` and `wss` without new validation; `appProtocol` is checked as a qualified name on Services and EndpointSlices and copied by the controller. No test. |
| [2926](https://kep.k8s.io/2926) | Mutable scheduling directives of suspended Jobs | `src/resources/batch-resources.lisp` `job-template-immutable-view` lets labels, annotations, `nodeSelector`, `tolerations`, `affinity` and `schedulingGates` change on a suspended Job that never started. **Test:** `batch-resources-test.lisp` `suspended-jobs-accept-the-template-changes-kubernetes-allows`. |
| [2896](https://kep.k8s.io/2896) | OpenAPI v3 | `/openapi/v3` lists built-in, custom and aggregated group versions (`src/apiserver/crd-openapi.lisp`), each served. Each URL carries a `?hash=` that changes with its document (`openapi-v3-document-hash`), and documents follow upstream's caching contract (`openapi-v3-cache-response`): a current hash may be cached forever (`public, immutable`), a stale one gets 301 to the current URL, an unhashed request `no-cache`, and a matching `If-None-Match` 304. The hash is a digest of what the document depends on, not of its bytes. **Tests:** `openapi-test.lisp` `openapi-v3-documents-publish-the-upstream-schemas-of-their-version`, `openapi-v3-documents-follow-the-caching-contract`. |
| [1748](https://kep.k8s.io/1748) | Pod resource metrics | `/metrics/resources` serves `kube_pod_resource_request` and `kube_pod_resource_limit` for every unfinished Pod, with upstream's labels and units (`scheduler-metrics.lisp` `scheduler-resource-metrics-text`). **Test:** `scheduler-metrics-test.lisp` `scheduler-resource-metrics-report-pod-requests-and-limits`. |
| [2885](https://kep.k8s.io/2885) | Server-side field validation | `fieldValidation` is parsed for every request; `src/apiserver/field-validation.lisp` `apply-typed-field-validation` reports unknown fields at any depth and duplicate fields on create, update and every patch of a built-in kind (`core-resource-http.lisp` `patch-field-validation`), refusing with 400 under `Strict`, warning under `Warn` and dropping silently under `Ignore`; custom resources and apply too, apply warning of repeated keys under `Warn`. **Tests:** `crd-api-test.lisp` `custom-strict-field-validation-is-executable-and-published`; `server-side-apply-test.lisp` `upstream-field-validation-flow-against-its-own-schema`, `patches-of-built-in-kinds-honour-field-validation`. |
| [2413](https://kep.k8s.io/2413) | Seccomp by default | `--seccomp-default true` gives containers without a profile `RuntimeDefault` (`pod-volumes.lisp` `cri-seccomp-profile`). **Test:** `pod-volumes-test.lisp` `seccomp-default-confines-containers-that-name-no-profile`. |

### Partial

| KEP | Title | Evidence | What is missing |
|---|---|---|---|
| [693](https://kep.k8s.io/693) | Topology manager | `none`, `best-effort`, `restricted` and `single-numa-node`, at container scope (the default, `plan-container-scope-pod-resources`: each container's own hint and placement, init containers' CPUs reused as `cpusToReuse`) or Pod scope. `src/kubelet/topology-manager.lisp` has the hints and `merge-topology-hints`, the policies' Merge with upstream's HintMerger comparison. The CPU, memory and device managers' hints are `cpu-topology-hints`, `memory-topology-hints` (NUMA groups that don't overlap) and `device-topology-hints` in `src/kubelet/resource-manager.lisp`. Placement is `plan-node-pod-resources`: CPUs and devices come from the hint's NUMA nodes first, and memory is extended as upstream's static memory manager extends it. A refused Pod gets `TopologyAffinityError`. **Tests:** `resource-manager-test.lisp` `topology-hints-merge-as-upstreams-policies`, `best-effort-spans-numa-nodes-that-restricted-refuses`, `restricted-pins-memory-to-a-group-of-numa-nodes-that-others-cannot-share`, `memory-groups-must-not-overlap`, `disjoint-provider-hints-are-rejected-without-reservations`, `container-scope-aligns-each-container-to-its-own-numa-node`, `container-scope-reuses-a-finished-init-containers-cpus`, `policies-place-pods-on-a-synthetic-two-socket-machine` (each policy and scope from a two-socket machine read from a fake sysfs). | A Pod with a Pod-level CPU budget is placed at Pod scope. At container scope, later containers' device hints assume the devices chosen for earlier ones, before GetPreferredAllocation is asked. |

### Missing

| KEP | Title | Notes |
|---|---|---|

### Not applicable

| KEP | Title | Why |
|---|---|---|
| [2091](https://kep.k8s.io/2091) | AdminNetworkPolicy | Out-of-tree CRDs (network-policy-api); not shipped. |
| [2227](https://kep.k8s.io/2227) | kubectl default container | kubectl only (the annotation needs nothing from the server). |
| [2906](https://kep.k8s.io/2906) | Kustomize function catalog | kubectl only. |
| [3000](https://kep.k8s.io/3000) | Artifact distribution | Upstream's release process. |
| [3720](https://kep.k8s.io/3720) | Freezing `k8s.gcr.io` | Upstream's release process. |
| [3744](https://kep.k8s.io/3744) | Supported Go versions | Upstream's release process. |

### Smaller differences noticed

- **2053:** only canonical hugepage sizes are accepted (`hugepages-2048Ki` is
  refused); upstream accepts any parseable size (not checked).
- **3726:** the gateway proxy ignores a backend's `appProtocol` (no h2c to
  backends).

## v1.26

Not counted here: 2799's first gate went GA in v1.26, its last in v1.30. 3130 (KMS
observability) was planned GA in v1.26 but was replaced. 1435's gate is named
`MixedProtocolLBService`, not as in its `kep.yaml`. `ConsistentHTTPGetHandlers`
went GA without a KEP; see the smaller differences.

### Implemented

| KEP | Title | Evidence |
|---|---|---|
| [1435](https://kep.k8s.io/1435) | Mixed protocols in LoadBalancer Services | Nothing refuses TCP and UDP together; `src/controllers/service-lb-controller.lisp` keys listeners by protocol and port. **Tests:** `service-lb-test.lisp` `service-lb-status-advertises-ready-node-addresses` and the mixed TCP and UDP plan. `ingress[].ports` isn't published (optional). |
| [1672](https://kep.k8s.io/1672) | Terminating endpoints in EndpointSlices | See 1669 under [v1.28](#v128). **Test:** `endpointslices-test.lisp` `endpointslices-partition-real-observations-and-recover-without-journal-churn`. |
| [2086](https://kep.k8s.io/2086) | Service `internalTrafficPolicy` | Validated and defaulted (`services.lisp`); `categorize-service-endpoints` gives `Local` only this node's endpoints, and the eBPF program leaves traffic with none undelivered, as kube-proxy drops it. **Tests:** `service-lb-test.lisp` `endpoints-categorize-by-traffic-policy`. |
| [2133](https://kep.k8s.io/2133) | Kubelet credential providers | `src/kubelet/image-pull-credentials.lisp` `load-image-credential-providers`, `credential-provider-response-entries`, with caching by image, registry or globally; service account token mode too (`node-session.lisp` `credential-token-response`). **Tests:** `image-pull-credentials-test.lisp` (6 tests). |
| [2307](https://kep.k8s.io/2307) | Job tracking with finalizers | `src/controllers/job-controller.lisp`: the `batch.kubernetes.io/job-tracking` finalizer, `status.uncountedTerminatedPods` written before a finalizer is released. **Tests:** `job-controller-test.lisp` `job-terminal-accounting-does-not-release-tracking-before-durable-write`, `job-reopen-recovers-a-committed-uncounted-failure-before-finalizer-removal`. |
| [3070](https://kep.k8s.io/3070) | Reserved Service IP range | `services.lisp` `service-range-static-band`; `allocate-service-ip-unlocked` takes the dynamic band first. **Test:** `upstream-parity-test.lisp` `service-addresses-and-node-ports-come-from-above-the-static-band`. |
| [3570](https://kep.k8s.io/3570) | CPU manager | `src/kubelet/resource-manager.lisp`: `none` and `static`, exclusive CPUs for Guaranteed integer requests, reserved CPUs in the shared pool, init CPUs reused, `cpu_manager_state` and a checkpoint. **Tests:** `resource-manager-test.lisp` `dedicated-cpus-are-exclusive-persistent-and-released`, `ordinary-init-cpus-are-reused-while-sidecars-remain-exclusive`. CPUs are taken lowest first rather than packed by socket and core (see 2625 under [v1.33](#v133)). |
| [2317](https://kep.k8s.io/2317) | fsGroup handed to CSI drivers | A Pod's fsGroup reaches a CSI volume when its CSIDriver's `fsGroupPolicy` applies it (`File` always, `None` never, `ReadWriteOnceWithFSType` with an fsType and a ReadWriteOnce mode): in `volume_mount_group` to a driver with `VOLUME_MOUNT_GROUP`, otherwise by changing the published tree's ownership, honouring `fsGroupChangePolicy: OnRootMismatch` (`src/kubelet/csi-node.lisp` `csi-fs-group-applies-p`, `set-csi-volume-ownership`). **Test:** `csi-test.lisp` `csi-volumes-get-the-pods-fs-group-per-policy`. |
| [3573](https://kep.k8s.io/3573) | Device plugins | `src/kubelet/device-plugins.lisp`: registration, ListAndWatch health, `Allocate` once per container, checkpointed, `PreStartContainer`, validated container config. A plugin offering `GetPreferredAllocation` chooses among the free, aligned devices, its answer taken within them and filled from the rest (`preferred-plugin-devices`). The Node's capacity counts every device and its allocatable the healthy ones (`device-plugin-capacity-entries`, `note-node-device-capacity`). **Tests:** `device-plugins-test.lisp` `registered-plugins-stream-health-and-return-real-allocation-rpcs`, `device-allocations-are-exclusive-durable-and-reused-on-retry`, `plugins-choose-their-preferred-devices-and-capacity-counts-every-device`. |

### Partial

None.

### Missing

None.

### Not applicable

| KEP | Title | Why |
|---|---|---|
| [1491](https://kep.k8s.io/1491) | vSphere CSI migration | No in-tree volume plugins. |
| [1885](https://kep.k8s.io/1885) | Azure File CSI migration | No in-tree volume plugins. |
| [1981](https://kep.k8s.io/1981) | Windows privileged containers | No Windows nodes. |
| [2572](https://kep.k8s.io/2572) | Release cadence | Upstream's process. |
| [2845](https://kep.k8s.io/2845) | klog flags | Upstream's components' flags. |

### Smaller differences noticed

- **Lifecycle `httpGet`:** built like probes, as `ConsistentHTTPGetHandlers`
  requires, but sent with `User-Agent: kube-probe/...` instead of
  `kube-lifecycle/...`, and without the HTTPS-to-HTTP fallback.
- **Credential provider tokens:** a node can get a token for any audience for its
  Pods; upstream limits it to audiences the Pod already uses or the node is
  granted (`request-serviceaccounts-token-audience`).
- **1435:** a port that collides gets no listener and no ingress, rather than a
  per-port error.

## v1.25

Not counted here: 361's `kep.yaml` lists no gate; `LocalStorageCapacityIsolation`
went GA in v1.25.

### Implemented

| KEP | Title | Evidence |
|---|---|---|
| [596](https://kep.k8s.io/596) | CSI ephemeral inline volumes | `src/kubelet/csi-node.lisp` `materialize-inline-csi-volume` requires the driver's `Ephemeral` mode, uses upstream's volume handle and sends `csi.storage.k8s.io/ephemeral=true`. **Tests:** `csi-test.lisp` `inline-volumes-require-a-driver-that-allows-them`. |
| [1591](https://kep.k8s.io/1591) | DaemonSet `maxSurge` | `src/controllers/daemonset-controller.lisp` `surge-daemon-pods`, `daemon-excess-pods` (old Pod removed once the new one is available). **Tests:** `rc-daemonset-test.lisp` `daemonset-surge-starts-the-new-pod-before-removing-the-old`. |
| [2079](https://kep.k8s.io/2079) | NetworkPolicy `endPort` | Validated (`src/network/network-policy.lisp` `validate-network-policy-port`) and enforced: ranges become exact prefixes in the eBPF policy tries (`np-port-prefixes`). **Tests:** `network-policy-resolution-test.lisp` `npr-port-ranges-become-exact-prefix-covers`. |
| [2254](https://kep.k8s.io/2254) | cgroup v2 | gr8s requires cgroup v2 and reads its files for limits and stats (`kubelet-cadvisor.lisp`, `kubelet-stats.lisp`); `gr8s doctor` checks it. **Tests:** `container-resources-test.lisp` `limits-become-the-kubelets-cgroup-values`. |
| [2599](https://kep.k8s.io/2599) | StatefulSet `minReadySeconds` | `src/controllers/statefulset-controller.lisp`: `availableReplicas`, ordered scale-up and rolling updates wait for availability. No StatefulSet test. |
| [2802](https://kep.k8s.io/2802) | Pod OS field | `src/kubelet/pod-host-settings.lisp` `validate-windows-pod-spec`; nodes refuse other OSes (`PodOSNotSupported`); Pod Security restricted exempts Windows Pods from v1.25. **Test:** `pod-runtime-gaps-test.lisp` `pod-os-is-validated-by-the-api-and-enforced-by-the-node`. |
| [2579](https://kep.k8s.io/2579) | Pod Security Admission | `src/apiserver/pod-security-admission.lisp`: labels validated, versions, enforce on Pods and ephemeral containers, warnings, the baseline and restricted checks. **Tests:** `pod-security-admission-test.lisp` `pod-security-namespace-modes-enforce-warn-and-exempt`, `pod-security-versioned-policy-fixtures-match-upstream-boundaries`, `pod-security-is-enforced-through-the-http-api`. Workload templates get warn and audit (`warn-pod-security-template`), a namespace's enforce change warns about existing Pods (`warn-pod-security-namespace-change`), and an update that leaves a Pod's spec alone isn't evaluated (`pod-security-warns-about-templates-and-existing-pods`). Labels resolve as upstream's `PolicyToEvaluate`: a stored invalid enforce level falls back to restricted, audit and warn to privileged, a version to latest, and warn follows a stricter enforce (`pod-security-policy`; `pod-security-labels-resolve-with-upstream-fallbacks`, `pod-security-falls-back-to-restricted-for-a-stored-invalid-label`). `--admission-control-config-file` takes the PodSecurity plugin's `PodSecurityConfiguration` defaults and exemptions, validated as upstream, and an exempt namespace with a policy is warned (`load-admission-control-config-file`; `pod-security-admission-configuration-sets-defaults-and-exemptions`). Upstream's audit annotations (`pod-security.kubernetes.io/enforce-policy`, `audit-violations`, `exempt`, `error`) go to the request's audit event (`psa-audit-annotation`; `pod-security-namespace-modes-enforce-warn-and-exempt`). |
| [361](https://kep.k8s.io/361) | Local ephemeral storage isolation | Nodes report `ephemeral-storage`; the scheduler, quota and LimitRange use it; the kubelet evicts for container, Pod and emptyDir limits (`reconciler.lisp` `evict-pod-for-storage`). **Tests:** `policy-api-test.lisp` `node-evicts-pods-exceeding-ephemeral-storage-limits`. Logs are counted and disk pressure evicts (`select-disk-eviction-pod`; `upstream-parity-test.lisp` `disk-pressure-evicts-the-pods-the-kubelet-would`). Allocatable is the filesystem less the disk eviction threshold, as upstream subtracts the hard `nodefs.available` threshold (`node-ephemeral-storage-allocatable`; `resource-manager-test.lisp` `ephemeral-storage-allocatable-leaves-the-eviction-threshold`). There are no `--kube-reserved`/`--system-reserved` flags for any resource. |

### Partial

| KEP | Title | Evidence | What is missing |
|---|---|---|---|
| [277](https://kep.k8s.io/277) | Ephemeral containers | `pods/ephemeralcontainers` (`src/kubelet/pod-ephemeral.lisp`): add-only, Pod Security re-checked, target PID namespace shared, separate statuses. **Tests:** `pod-runtime-gaps-test.lisp` `ephemeral-containers-may-only-be-added`, `ephemeral-containers-join-their-target-pid-namespace`. | No end-to-end `kubectl debug` test. |

### Not applicable

| KEP | Title | Why |
|---|---|---|
| [625](https://kep.k8s.io/625) | CSI migration | No in-tree volume plugins. |
| [785](https://kep.k8s.io/785) | Scheduler component config | gr8s's scheduler is configured by gr8s, not KubeSchedulerConfiguration. |
| [1487](https://kep.k8s.io/1487) | AWS EBS CSI migration | No in-tree volume plugins. |
| [1488](https://kep.k8s.io/1488) | GCE PD CSI migration | No in-tree volume plugins. |
| [1867](https://kep.k8s.io/1867) | Remove accelerator usage metrics | gr8s never had them. |
| [2853](https://kep.k8s.io/2853) | Default branch rename | Upstream's process. |
| [2891](https://kep.k8s.io/2891) | Simplified scheduler config | As 785. |

## v1.24

Not counted here: 1972 (exec probe timeouts) lists v1.24 as stable, but its gate
went GA earlier; gr8s passes `timeoutSeconds` to CRI `ExecSync`
(`container-probe-transport.lisp` `execute-container-probe`). 2255 (Pod deletion
cost) and 2025 (Konnectivity from nodes) were planned GA in v1.24 but weren't.

### Implemented

| KEP | Title | Evidence |
|---|---|---|
| [902](https://kep.k8s.io/902) | Non-preempting PriorityClasses | `preemptionPolicy` defaulted, validated, immutable (`policy-resources.lisp`) and copied to Pods; the scheduler honours it (`pod-preemption-allowed-p`). **Test:** `policy-api-test.lisp` `preemption-respects-policy-and-equal-priority`. |
| [1164](https://kep.k8s.io/1164) | Remove `selfLink` | Never set. **Test:** `batch-resources-test.lisp` `typed-template-metadata-with-empty-server-fields-is-accepted`. |
| [1258](https://kep.k8s.io/1258) | Default topology spread | `src/resources/pod-topology-spread.lisp` `+system-default-spread-constraints+`, `pod-default-spread-selector-unlocked`. **Test:** `upstream-parity-test.lisp` `a-pod-without-spread-constraints-gets-upstreams-defaults-only-when-something-selects-it`. |
| [1864](https://kep.k8s.io/1864) | `allocateLoadBalancerNodePorts` | `src/controllers/services.lisp` `service-node-ports-needed-p`, `assign-service-node-ports`; quota follows it. **Tests:** `networking-test.lisp` `load-balancer-services-allocate-node-ports-unless-told-not-to`. |
| [1959](https://kep.k8s.io/1959) | `loadBalancerClass` | Validated and immutable (`services.lisp`); gr8s's load balancer handles only Services with no class (`gr8s-load-balancer-service-p`). **Test:** `service-lb-test.lisp` `service-lb-status-advertises-ready-node-addresses`. |
| [2214](https://kep.k8s.io/2214) | Indexed Jobs | `src/controllers/job-controller.lisp` `apply-job-pod-index`, `add-job-index-environment`; `completedIndexes` in upstream's form. **Tests:** `job-indexed-test.lisp` `indexed-completion-tracks-each-index-once`, `job-index-sets-round-trip-in-kubernetes-form`. |
| [2232](https://kep.k8s.io/2232) | Suspended Jobs | The Job controller deletes active Pods, clears `startTime` and sets `Suspended`; resuming restarts the deadline. **Test:** `job-controller-test.lisp` `suspension-removes-pods-and-resuming-recreates-them`. |
| [2249](https://kep.k8s.io/2249) | Pod affinity `namespaceSelector` | `src/resources/pod-affinity.lisp` `affinity-term-namespace-matches-p`; the `CrossNamespacePodAffinity` quota scope. **Tests:** `policy-api-test.lisp` `pod-affinity-terms-select-by-namespace`, `quota-cross-namespace-affinity-scope-counts-only-reaching-pods`. |
| [2784](https://kep.k8s.io/2784) | CSR `expirationSeconds` | Validated (at least 600, `csr-resources.lisp`); the signer issues the shorter of it and its maximum (`csr-signer.lisp` `sign-approved-csr-certificate`). No test of the minimum or of the issued certificate's expiry. |
| [1923](https://kep.k8s.io/1923) | Prefer the nominated node | After preempting, `%schedule-pod` places a Pod on its nominated node whenever it still fits, before ranking the others (`scheduler.lisp`). **Test:** `policy-api-test.lisp` `scheduler-tries-the-nominated-node-first`. |
| [1472](https://kep.k8s.io/1472) | Storage capacity tracking | For a late-bound claim it would provision, the scheduler requires, when the provisioner's CSIDriver sets `storageCapacity`, a CSIStorageCapacity of the claim's class whose `nodeTopology` reaches the node and whose `maximumVolumeSize` (else `capacity`) holds the request, as upstream's `hasEnoughCapacity` (`storage-controller.lisp` `storage-capacity-sufficient-p`). **Test:** `csi-test.lisp` `late-bound-claims-need-storage-capacity-on-the-node`. |
| [1904](https://kep.k8s.io/1904) | Watch resumption after a restart | Stored resources keep their history across restarts, so old resourceVersions resume (`core-resources.lisp`, `podtemplate-history.lisp`); bookmarks carry the store's revision every 20 seconds. Pod and Node watches from before a restart get 410 and relist, as upstream's do: its watch cache starts from a fresh list after a restart and answers an older resourceVersion with `too old resource version`. The case the KEP fixes, a cache behind its clients, can't arise: Pod revisions resume past a reserved block (`load-pod-revision`), never behind one already issued. **Tests:** `durable-resource-watches-test.lisp` `durable-list-pages-survive-mixed-resource-mutations-and-restart`; `pod-watch-test.lisp` `watch-list-ends-initial-events-with-a-bookmark-on-every-storage-path`, `restart-expires-old-watches-and-never-reuses-a-revision`. |

### Partial

| KEP | Title | Evidence | What is missing |
|---|---|---|---|
| [284](https://kep.k8s.io/284) | Volume expansion | Growth only where the class allows it (`storage-api.lisp` `storage-claim-expandable-p`); gr8s's provisioners record the new size (capacity is advisory). **Test:** `storage-provisioner-test.lisp` `claims-grow-only-where-their-class-allows`. | CSI depends on the external resizer, which sets `Resizing` and `FileSystemResizePending`; the agent then grows the filesystem with `NodeExpandVolume` and the control plane records the new capacity (`csi-node.lisp` `expand-csi-volumes`, `storage-controller.lisp` `apply-node-volume-expansions`). gr8s's own provisioners set no resize conditions. An unbound claim's request can change freely. |
| [688](https://kep.k8s.io/688) | Pod overhead | Copied from the RuntimeClass at admission and checked (`pod-admission-policy.lisp`); counted by the scheduler, quota and resource manager (`pod-spec-resource-totals`). **Tests:** `policy-api-test.lisp` `runtime-class-admission-resolves-handler-overhead-and-scheduling`. | The sandbox gets the Pod's resources and overhead in `LinuxPodSandboxConfig`, as the kubelet sends them (`container-resources.lisp` `pod-sandbox-linux-resources`; `container-resources-test.lisp` `sandboxes-carry-the-pods-resources-and-overhead`), so VM-based runtimes can size for them. They aren't enforced: gr8s creates no Pod-level cgroup, so the overhead limits nothing (W97). |
| [3136](https://kep.k8s.io/3136) | Beta APIs off by default | gr8s serves no beta API of upstream's by default but one. | `certificates.k8s.io/v1beta1` (PodCertificateRequest) is served and in discovery by default (`csr-http.lisp`), where upstream has it off; no `--runtime-config`. Not listed as a difference. |

### Missing

None.

### Not applicable

| KEP | Title | Why |
|---|---|---|
| [1489](https://kep.k8s.io/1489) | Cinder CSI migration | No in-tree volume plugins. |
| [1490](https://kep.k8s.io/1490) | Azure Disk CSI migration | No in-tree volume plugins. |
| [2436](https://kep.k8s.io/2436) | Controller manager leader migration | No cloud controller manager. |
| [2458](https://kep.k8s.io/2458) | Scheduler fit strategy | Scheduler configuration gr8s doesn't have. |
| [2464](https://kep.k8s.io/2464) | kubetest2 | Upstream's CI. |

## v1.23

1682's and 1698's `kep.yaml` name their gates wrongly (`CSIVolumeFSGroupPolicy`,
`GenericEphemeralVolume` went GA here).

### Implemented

| KEP | Title | Evidence |
|---|---|---|
| [592](https://kep.k8s.io/592) | Job `ttlSecondsAfterFinished` | `src/controllers/job-controller.lisp` `collect-finished-job` deletes a finished Job after its TTL, in the foreground, as upstream's controller does. **Test:** `job-indexed-test.lisp` `ttl-after-finished-deletes-the-job`. |
| [695](https://kep.k8s.io/695) | `fsGroupChangePolicy` | `src/kubelet/storage-volumes.lisp` `apply-volume-fs-group` skips the recursive change under `OnRootMismatch` when the root already matches, without following links. **Test:** `storage-api-test.lisp` `local-volumes-take-the-pods-fs-group-without-following-links`. Applies to local volumes; CSI volumes get no fsGroup (1682). |
| [2702](https://kep.k8s.io/2702) | HPA `autoscaling/v2` | `src/apiserver/autoscaling-api.lisp` serves `v1` and `v2` only; `hpa-controller.lisp` implements resource metrics and `behavior`. **Tests:** `hpa-controller-test.lisp` `hpa-stabilization-holds-back-a-flapping-recommendation`, `hpa-rate-policies-limit-how-far-one-period-moves`. `Pods`, `Object` and `External` metrics are reported as unmeasurable: there is no custom or external metrics API. |
| [1682](https://kep.k8s.io/1682) | CSIDriver `fsGroupPolicy` | Defaulted, validated and immutable (`csi-api.lisp`), and applied to CSI volumes (see 2317 under [v1.26](#v126)). |
| [1698](https://kep.k8s.io/1698) | Generic ephemeral volumes | `src/resources/storage-controller.lisp` `storage-ensure-ephemeral-claims` creates `<pod>-<volume>` owned by the Pod and never adopts another; the kubelet refuses a claim the Pod doesn't own; claims go with the Pod. Claims are admitted against ResourceQuota. **Tests:** `storage-provisioner-test.lisp` `generic-ephemeral-volumes-get-an-owned-claim-that-binds-and-is-collected`, `generic-ephemeral-volumes-never-adopt-an-existing-claim`, `generic-ephemeral-claims-are-held-to-resource-quota`. A refused claim also raises upstream's `FailedBinding` Warning on the Pod, `ephemeral volume NAME: ...` (`reconcile-storage-bindings`; `generic-ephemeral-claims-are-held-to-resource-quota`). |

### Partial

| KEP | Title | Evidence | What is missing |
|---|---|---|---|
| [563](https://kep.k8s.io/563) | Dual-stack | Services: `ipFamilyPolicy`, `ipFamilies`, `clusterIPs`, moving between single and dual stack (`services.lisp` `normalize-service-cluster-addresses`); per-family node Pod CIDRs and Pod IPs; EndpointSlices per family. **Tests:** `services-test.lisp` `services-upgrade-and-downgrade-dual-stack-without-changing-the-primary`; `pod-pool-test.lisp`; `endpointslices-test.lisp` `endpointslices-partition-dual-stack-pod-addresses-by-service-family`. | Nodes have one IPv4 address, so `hostIPs` and host-network Pods' `podIPs` have one entry; WireGuard endpoints are IPv4 only. Dual-stack acceptance testing is outstanding ([gaps](k3s-gap-inventory.md)). |
| [2365](https://kep.k8s.io/2365) | IngressClass namespaced parameters | `networking-api.lisp` `normalize-ingress-class` defaults `scope` to `Cluster`, and `validate-ingress-class-parameters` checks `kind`, `name`, `apiGroup`, `scope` and `namespace` as upstream. **Test:** `networking-test.lisp` `ingress-class-parameters-are-validated`. | Nothing reads the parameters. |

### Not applicable

| KEP | Title | Why |
|---|---|---|
| [1138](https://kep.k8s.io/1138) | IPv6 to beta | Superseded by dual-stack (563). |
| [1933](https://kep.k8s.io/1933) | Credential logging static analysis | Upstream's CI. |
| [2420](https://kep.k8s.io/2420) | Build maintenance | Upstream's build. |
| [2527](https://kep.k8s.io/2527) | Status and non-observable state | Guidance for API authors. |

## v1.22

Not counted here: 1845 (volume capacity priority) was planned GA in v1.22 but is
still alpha. 1539's and 1797's `kep.yaml` name their gates differently
(`HugePageStorageMediumSize`, `SetHostnameAsFQDN`).

### Implemented

| KEP | Title | Evidence |
|---|---|---|
| [19](https://kep.k8s.io/19) | CronJob `batch/v1` | `src/controllers/cronjob-controller.lisp` `reconcile-cronjob`: concurrency policies, `startingDeadlineSeconds`, missed schedules (latest only, `TooManyMissedTimes` above 100), suspend, history limits, `lastScheduleTime` and `lastSuccessfulTime`. **Tests:** `cronjob-test.lisp` (6 tests, one per policy and limit). |
| [752](https://kep.k8s.io/752) | EndpointSlice `discovery.k8s.io/v1` | `src/controllers/endpointslice-controller.lisp`: 100 endpoints per slice, by family and port set, `managed-by`; mirroring of custom Endpoints behind selectorless Services (`endpoints-controller.lisp`). **Tests:** `endpointslices-test.lisp` `endpointslices-bound-chunks-and-honor-publish-not-ready`; `networking-test.lisp` `manual-endpoints-survive-and-mirror-only-behind-selectorless-services`. |
| [1205](https://kep.k8s.io/1205) | Bound service account tokens | `src/resources/service-account-tokens.lisp`: tokens bound to Pod and node, renewed at 80% of their life, refused once the bound object is gone (`service-account-claims-bound-live-p`); `kube-root-ca.crt` in every namespace. **Tests:** `service-account-test.lisp` `deleting-and-recreating-the-secret-revokes-its-token`; `pod-volume-projection-test.lisp` `a-healthy-pods-reconcile-pass-refreshes-its-volumes`. No test that a Pod's token stops working once the Pod is deleted. |
| [1539](https://kep.k8s.io/1539) | HugePages | `src/kubelet/container-resources.lisp`: sizes and multiples validated, limits to CRI (hugetlb cgroup), real pools as capacity; hugetlbfs emptyDirs (`ensure-pod-hugepage-volume`). **Tests:** `hugepages-test.lisp` (4 tests). |
| [1797](https://kep.k8s.io/1797) | `setHostnameAsFQDN` | `src/kubelet/pod-hostname.lisp` `pod-sandbox-hostname`, with upstream's 64-character error. **Test:** `pod-hostname-test.lisp` `set-hostname-as-fqdn-names-the-sandbox-by-its-fqdn`. |
| [2161](https://kep.k8s.io/2161) | `kubernetes.io/metadata.name` namespace label | `src/resources/namespace-lifecycle.lisp` sets it on every write. **Test:** `bootstrap-resource-test.lisp` `namespaces-carry-their-name-as-a-label`. |
| [1855](https://kep.k8s.io/1855) | Service account tokens for CSI drivers | **Code:** the control plane mints a token per `tokenRequests` audience (`src/resources/service-account-tokens.lisp` `pod-csi-token-entries`); the kubelet passes them as `csi.storage.k8s.io/serviceAccount.tokens` (`csi-driver-request-fields`) and, for `requiresRepublish` drivers, publishes the volume again every minute so the driver gets refreshed tokens (`republish-csi-volumes`). CSIDriver validation matches upstream: distinct audiences, 10 minutes to 2^32 seconds (`validate-csi-driver-token-requests`). **Tests:** `csi-test.lisp` `csi-drivers-get-pod-details-and-tokens-only-when-they-ask`, `requires-republish-drivers-are-published-again-for-fresh-tokens`, `csi-driver-token-requests-are-validated-as-upstream`. |
| [1693](https://kep.k8s.io/1693) | Deprecated API warnings | Warning headers exist (`field-validation.lisp` `add-warning-header`), and webhook warnings are relayed. A request for a deprecated CRD version warns with its `deprecationWarning`, or upstream's default naming the version to use (`crd-http.lisp` `crd-deprecation-warning`). The one deprecated built-in version gr8s serves, `certificates.k8s.io/v1beta1` PodCertificateRequest (deprecated in v1.37, removed in v1.40), warns with upstream's message (`apiserver-metrics.lisp` `+deprecated-builtin-apis+`). Either sets `apiserver_requested_deprecated_apis` by group, version, resource, subresource and `removed_release`, and the `k8s.io/deprecated` and `k8s.io/removed-release` audit annotations (`note-deprecated-api-request`). **Tests:** `crd-api-test.lisp` `deprecated-crd-versions-warn-their-clients`, `apiserver-metrics-test.lisp` `deprecated-api-requests-warn-and-are-counted`. |

### Partial

| KEP | Title | Evidence | What is missing |
|---|---|---|---|
| [555](https://kep.k8s.io/555) | Server-side apply | `src/apiserver/server-side-apply.lisp`: managed fields, conflicts until forced, list types and map keys, update managers; built-in, custom and Pod and workload status. **Tests:** `server-side-apply-test.lisp` `apply-reports-conflicts-between-managers-until-forced`, `map-lists-merge-by-key-and-prune-only-what-a-manager-owned`. A workload's `/scale` takes apply, owning `spec.replicas` under subresource `scale`, and its Scale writes record their manager (`scale-apply-owns-replicas-and-scale-writes-record-a-manager`). A custom resource's `/scale` takes apply too, owning its `specReplicasPath` under subresource `scale`, and its other Scale writes record their manager (`dispatch-crd-scale`; `custom-resource-scale-apply-owns-the-replicas-path`). `resourcequotas/status` takes apply with ownership under subresource `status`, its other writes recording their manager, and `nodes/status` takes apply, merging what it declares, as Node status keeps no managed fields (`status-apply-to-resource-quotas-and-nodes`). CSR `/status` and `/approval` (which owns `status`) and a CRD's `/status` take apply too, their other writes recording an Update manager (`apply-subresource-configuration`; `csr-api-test.lisp` `csr-and-crd-status-subresources-take-apply`). | Node status keeps no managed fields. No CBOR apply. |

### Missing

| KEP | Title | Notes |
|---|---|---|

### Not applicable

| KEP | Title | Why |
|---|---|---|
| [541](https://kep.k8s.io/541) | Client exec credential providers | client-go and kubectl. |
| [1122](https://kep.k8s.io/1122) | CSI on Windows | No Windows nodes. |
| [1451](https://kep.k8s.io/1451) | Multiple scheduler profiles | No scheduler configuration. Pods naming another `schedulerName` are left for that scheduler to bind (`pod-for-this-scheduler-p`). |
| [2818](https://kep.k8s.io/2818) | Container image promoter builds | Upstream's release process. |
| [2907](https://kep.k8s.io/2907) | Secrets Store CSI driver | An out-of-tree driver; installs as any CSI driver. |

### Smaller differences noticed

- **752:** mirrored slices aren't split at 100 endpoints, and there is no 1000-address
  cap or `endpoints.kubernetes.io/over-capacity` on Endpoints.

## v1.21

Not counted here: 19, 752, 1205 and 1884 had gates go GA in v1.21 but their last
later; they are under later releases. Several KEPs here don't list their gates in
`kep.yaml` (`Sysctls`, `RunAsGroup`, the node-role gates); they are matched by hand.

### Implemented

| KEP | Title | Evidence |
|---|---|---|
| [85](https://kep.k8s.io/85) | PodDisruptionBudget `policy/v1` | `src/controllers/disruption-controller.lisp` `reconcile-disruption-budget` (status, `DisruptionAllowed`, the v1 empty-selector rule); `src/apiserver/pod-eviction.lisp` spends the budget, 429 with the upstream cause. **Tests:** `disruption-budget-test.lisp` (about 17), e.g. `eviction-spends-the-budget-and-is-refused-with-the-disruption-cause`. |
| [213](https://kep.k8s.io/213) | `runAsGroup` | `src/kubelet/pod-volumes.lisp` `containerd-pod-security-context` sets CRI `run_as_group` from the Pod or container. **Test:** `pod-volumes-test.lisp` `effective-cri-identity-and-downward-environment-follow-pod-fields`. |
| [1412](https://kep.k8s.io/1412) | Immutable Secrets and ConfigMaps | `src/resources/core-resources.lisp` `core-resource-immutable-p`: only metadata may change. **Test:** `core-resources-test.lisp` `immutable-core-resources-permit-only-metadata-updates`. |
| [2200](https://kep.k8s.io/2200) | Block `externalIPs` | Stricter than upstream's default, on purpose: a new external IP needs `create` on `services/externalips` (`src/controllers/services.lisp` `confirm-service-external-ips-authorized`), against CVE-2020-8554; special and colliding addresses are refused. No test of the refusal; not listed in [security deviations](security-deviations.md). |
| [1143](https://kep.k8s.io/1143) | Node role labels | Role labels have no special meaning; nodes can't write Node objects at all, which is stricter than NodeRestriction. A node labelled `node.kubernetes.io/exclude-from-external-load-balancers` is left out of the load balancer's published addresses (`service-lb-controller.lisp` `service-load-balancer-ingress`). **Test:** `service-lb-test.lisp` `service-lb-status-leaves-out-excluded-nodes`. |
| [1393](https://kep.k8s.io/1393) | Service account issuer discovery | `/.well-known/openid-configuration` and `/openid/v1/jwks` are served (`service-account-tokens.lisp` `openid-configuration-response`); the `system:service-account-issuer-discovery` ClusterRole is bound to `system:serviceaccounts` by default, as upstream's bootstrap policy (`service-account.lisp` `ensure-system-cluster-roles`). **Test:** `typed-apis-test.lisp` `bootstrap-cluster-roles-grant-oidc-discovery-when-bound`. |
| [34](https://kep.k8s.io/34) | Sysctls | Validated (`pod-host-settings.lisp` `validate-pod-sysctls`) and passed to the sandbox; nodes accept the safe set and those `--allowed-unsafe-sysctls` names, refusing a `net.` one with `hostNetwork` and an IPC one with `hostIPC` (`pod-forbidden-sysctl-failure`). **Tests:** `pod-runtime-gaps-test.lisp` `nodes-refuse-sysctls-beyond-the-safe-set`. |
| [2411](https://kep.k8s.io/2411) | CRI container log rotation | `src/runtime/log-files.lisp` `rotate-log-file`, CRI `ReopenContainerLog`; `--container-log-max-size` and `--container-log-max-files` set the kubelet's `containerLogMaxSize` and `containerLogMaxFiles` (default 10Mi and 5). **Tests:** `pod-logs-test.lisp` `a-log-past-its-size-is-rotated-and-the-newest-kept`, `container-log-limits-are-configurable`. |

### Partial

None.

### Not applicable

| KEP | Title | Why |
|---|---|---|
| [1209](https://kep.k8s.io/1209) | Metrics stability framework | Upstream's metrics framework. |
| [1295](https://kep.k8s.io/1295) | `insecureSkipTLSVerifyBackend` | Logs come over gr8s's node session, not HTTPS to a kubelet; the parameter is ignored. |
| [2129](https://kep.k8s.io/2129) | cAdvisor JSON metrics | Removal of an endpoint gr8s never had. |
| [2155](https://kep.k8s.io/2155) | client-go apply | Client library. |

### Smaller differences noticed

- **213:** the sandbox's own security context gets no `run_as_group`.
- **752:** EndpointSlice `nodeName` (gate `EndpointSliceNodeName`, GA here) is set;
  no test checks it.

## v1.20

Not counted here: 1205's first gates went GA in v1.20. Startup probes (gate
`StartupProbe`) went GA here with no KEP of their own: implemented
(`container-probe-manager.lisp` `probe-target-started-p`; test
`container-probe-manager-test.lisp`
`startup-suppresses-other-probes-and-stops-executing-after-success`).

### Implemented

| KEP | Title | Evidence |
|---|---|---|
| [585](https://kep.k8s.io/585) | RuntimeClass | `src/resources/policy-resources.lisp` `normalize-runtime-class`; `pod-admission-policy.lisp` `admit-pod-runtime-class` copies overhead and merges scheduling; the handler reaches CRI `RunPodSandbox`. **Tests:** `policy-api-test.lisp` `runtime-class-admission-resolves-handler-overhead-and-scheduling`. |
| [1507](https://kep.k8s.io/1507) | `appProtocol` | Validated on Services and EndpointSlices and copied to slices and Endpoints. No dedicated test. |
| [1972](https://kep.k8s.io/1972) | Exec probe timeouts | `container-probe-transport.lisp` `execute-container-probe` passes `timeoutSeconds` to CRI `ExecSync`. **Tests:** `container-probe-test.lisp` `exec-probes-distinguish-real-cri-status-from-command-results`. |
| [177](https://kep.k8s.io/177) | Volume snapshots (in-tree part) | A claim's `dataSource` is validated (see 1495 under [v1.33](#v133)), immutable, and left to the CSI provisioner (`storage-claim-provisionable-p`, `annotate-claim-for-external-provisioner`). **Test:** `csi-test.lisp` `claims-of-a-csi-class-are-handed-to-its-external-provisioner` (without a data source). |

### Partial

| KEP | Title | Evidence | What is missing |
|---|---|---|---|
| [614](https://kep.k8s.io/614) | SCTP | Accepted for Services, container ports and NetworkPolicy; ClusterIPs by TC NAT (`service-sctp-nat.lisp`), NodePorts and host ports by a relay, policy compiled for protocol 132. **Tests:** `service-lb-test.lisp` `sctp-nat-compiles-forward-and-reverse-classifiers`; `networking-test.lisp` `sctp-port-forwarder-relays-an-association`. | A Service whose `targetPort` differs from `port` silently drops SCTP; ClusterIP NAT is IPv4 only. No test of SCTP policy enforcement. |
| [757](https://kep.k8s.io/757) | PID limiting | Nodes report `PIDPressure` and get the `pid-pressure` taint (`agent-node-pid-pressure-p`). | `--pod-pids-limit` sets `pids.max` on each container, not each Pod (no Pod-level cgroup; [resource management](resource-management.md)). No PID reservation, and PID pressure evicts nothing. |

### Not applicable

| KEP | Title | Why |
|---|---|---|
| [1001](https://kep.k8s.io/1001) | containerd on Windows | No Windows nodes. |
| [1020](https://kep.k8s.io/1020) | kubectl code to staging | Upstream's layout. |
| [1611](https://kep.k8s.io/1611) | NetworkPolicy test DSL | Upstream's tests. |
| [1900](https://kep.k8s.io/1900) | CSI snapshot webhook | Out of tree. |
| [1929](https://kep.k8s.io/1929) | Declarative defaults | How upstream writes its defaults. |
| [2261](https://kep.k8s.io/2261) | Mount library to staging | Upstream's layout. |

### Smaller differences noticed

- **614:** [the API reference](kubernetes-surface.md) says SCTP host ports aren't
  relayed; [networking](networking.md) and the code say they are.

## v1.19

| KEP | Title | Scope and status | Evidence |
|---|---|---|---|
| [266](https://kep.k8s.io/266) | Kubelet certificate bootstrap and rotation | Replaced on purpose | Agents enrol over gr8s's node protocol with a join token; renewed certificates arrive in the session hello (`src/agent/session.lisp` `install-hello-credentials`), bundle first ([certificates](certificate-management.md)). Renewal keeps the key, and leaves can't be revoked ([F11](security-deviations.md)). |
| [383](https://kep.k8s.io/383) | `events.k8s.io/v1` | Implemented | One stored Event shown through both APIs (`src/resources/events.lisp`), with the v1 validation. **Tests:** `events-test.lisp` `event-versions-share-identity-selectors-patches-and-unconditional-updates`. |
| [576](https://kep.k8s.io/576) | Server-side dry run (gate `DryRun`) | Implemented | `core-resource-dry-run-p`, through every write path and webhooks (`sideEffects` checked). **Tests:** `dry-run-reaches-webhooks-without-storing`, `dry-run-core-resource-writes-do-not-persist-or-consume-revisions`. |
| [895](https://kep.k8s.io/895) | Pod topology spread | Implemented | `src/resources/pod-topology-spread.lisp`. **Tests:** `pod-topology-spread-test.lisp`. |
| [1453](https://kep.k8s.io/1453) | Ingress `networking.k8s.io/v1` and the default IngressClass | Implemented | `networking-api.lisp` `apply-default-ingress-class`; the built-in controller matches its class. **Test:** `networking-test.lisp` `ingress-gets-the-newest-default-class-on-create`. |
| [624](https://kep.k8s.io/624) | Scheduling framework | Not applicable | kube-scheduler's plugin API. |
| [1635](https://kep.k8s.io/1635) | Require transition from beta | Not applicable | Upstream's API policy. |

## v1.18

| Feature | Scope and status | Evidence | What is missing |
|---|---|---|---|
| Raw block volumes (`BlockVolume`, `CSIBlockVolume`) | Missing | `volumeDevices` is refused (`src/model/parsing.lisp` `parse-container`), so it fails closed ([storage](persistent-storage.md)). | `volumeMode: Block` claims can bind but can't be used. |
| CSIDriver object (`CSIDriverRegistry`) | Partial | `attachRequired: false` skips the VolumeAttachment (`csi-node.lisp`). | `podInfoOnMount` is ignored (Pod details always sent), `requiresRepublish` and `tokenRequests` are missing, `fsGroupPolicy` does nothing. |
| `externalTrafficPolicy` for external IPs (`ExternalPolicyForExternalIP`) | Partial | External IPs use the external endpoint set, which honours `Local` (`service-lb-controller.lisp` `service-external-addresses`). | External IPs are served only to clients on each node (the socket hook); nothing forwards inbound traffic from off the node to them. |
| Taint-based evictions (`TaintBasedEvictions`) | Implemented | `node-taints.lisp` `node-lifecycle-taints`, `reconcile-node-taint-evictions`; default 300-second tolerations (`api-defaults.lisp`). **Tests:** `api-defaults-test.lisp` `created-pods-tolerate-not-ready-and-unreachable-nodes-for-five-minutes`. | |
| Volume cloning (`VolumePVCDataSource`) | Partial | Passed through to the CSI provisioner, immutable. | No validation of `dataSource` or `dataSourceRef` (see 1495 under [v1.33](#v133)); whether `dataSourceRef.namespace` can clone across namespaces depends on the sidecar. |
| [1024](https://kep.k8s.io/1024) NodeLocal DNSCache; Windows GMSA and `runAsUserName`; [2291](https://kep.k8s.io/2291); [2450](https://kep.k8s.io/2450) | Not applicable | An add-on; Windows; upstream's CI; kube-proxy. | |

## v1.17

| Feature | Scope and status | Evidence | What is missing |
|---|---|---|---|
| DaemonSet Pods scheduled by the scheduler (`ScheduleDaemonSetPods`) | Implemented | DaemonSet Pods are created without `nodeName`, pinned to their node by a required node affinity term on `metadata.name` (`daemonset-controller.lisp` `replace-daemon-pod-node-affinity`, as upstream's `ReplaceDaemonSetPodNodeNameNodeAffinity`), with the DaemonSet tolerations, and the scheduler binds them; the controller counts a Pod not yet bound for the node its affinity names (`daemon-pod-target-node`, as `GetTargetNodeName`). So a Pod that doesn't fit waits Pending instead of failing, and the scheduler's gates, preemption, volume topology and the rest apply. **Test:** `rc-daemonset-test.lisp` `daemonset-pods-are-pinned-by-affinity-and-bound-by-the-scheduler`. | |
| Volume attach limits (`AttachVolumeLimit`, `CSINodeInfo`) | Implemented | CSINode is published with `allocatable.count`, and the scheduler keeps each driver's volumes on a node within it (see 4876 under [v1.36](#v136)). | |
| CRD defaulting (`CustomResourceDefaulting`) | Implemented | `crd-schema.lisp`, on write and read. **Tests:** `crd-schema-test.lisp` `custom-schema-defaulting-pruning-and-validation-are-real`. | |
| Node leases (`NodeLease`) | Implemented | `src/resources/node-lease.lisp` renews a `kube-node-lease` Lease per node from heartbeats; node health comes from the session itself. | |
| `shareProcessNamespace` | Implemented | `pod-host-settings.lisp` `pod-pid-namespace-mode`. | |
| Quota scope selectors (`ResourceQuotaScopeSelectors`) | Implemented | `resource-quota.lisp` `quota-selector-term-matches-pod-p`. | |
| Taints from node conditions (`TaintNodesByCondition`) | Implemented | `node-lifecycle-taints`. | |
| `subPathExpr` (`VolumeSubpathEnvExpansion`) | Implemented | `src/kubelet/pod-subpaths.lisp`, refusing `..` and absolute results. | |
| Watch bookmarks (`WatchBookmark`) | Implemented | `podtemplate-watch.lisp`. | |
| [980](https://kep.k8s.io/980) LoadBalancer cleanup finalizer; [714](https://kep.k8s.io/714) | Not applicable | gr8s's load balancer holds no external resource; upstream's tests. | |

## v1.16

| Feature | Scope and status | Evidence |
|---|---|---|
| CRD OpenAPI publishing | Implemented | `src/apiserver/crd-openapi.lisp`, v2 and v3. **Test:** `crd-api-test.lisp` `custom-strict-field-validation-is-executable-and-published`. |
| CRD `status` and `scale` subresources | Implemented | `crd-http.lisp`; the HPA scales custom resources. **Tests:** `custom-scale-subresource-reads-and-writes-replicas`, `hpa-scales-a-custom-resource-through-its-scale-subresource`. |
| CRD validation and pruning | Implemented | `src/resources/crd-structural.lisp`, `crd-schema.lisp`. **Tests:** `crd-schema-test.lisp` `crd-structural-constraints-reject-inert-or-ambiguous-declarations`. |
| CRD conversion webhooks | Implemented | `src/resources/crd-conversion.lisp` `crd-webhook-convert`, checking the response. **Test:** `crd-conversion-test.lisp` `conversion-webhook-backs-reads-writes-and-mixed-lists`. |
| [758](https://kep.k8s.io/758) Ingress `v1beta1` | Not applicable | Superseded by 1453. |

## v1.15

Only [2448](https://kep.k8s.io/2448) (kube-proxy cleanup), not applicable: gr8s has no
kube-proxy.

## v1.14

| Feature | Scope and status | Evidence |
|---|---|---|
| [504](https://kep.k8s.io/504) Pod DNS configuration | Implemented | `src/kubelet/pod-dns-config.lisp`. **Test:** `pod-dns-none-actually-overrides-all-node-defaults-in-cri`. |
| [580](https://kep.k8s.io/580) Pod readiness gates | Implemented | `pod-runtime-model.lisp`. **Tests:** `pod-readiness-gates-test.lisp` `ready-waits-for-every-readiness-gate-condition`. |
| HugePages | Implemented | See 1539 under [v1.22](#v122). |
| Local persistent volumes | Implemented | `storage-api.lisp` requires node affinity; scheduler, binder and kubelet honour it. **Test:** `storage-api-test.lisp` `delayed-binding-follows-real-consumer-node-and-volume-affinity`. |
| Pod priority and preemption | Implemented | `policy-resources.lisp` (system classes), admission, `scheduler.lisp` preemption. **Tests:** `policy-api-test.lisp` `preemption-removes-only-enough-lower-priority-pods`. |
| [2447](https://kep.k8s.io/2447) Optional service proxy | Implemented | `service-lb-controller.lisp` `service-proxied-p` honours `service-proxy-name` and `headless`. **Test:** `service-lb-test.lisp` `services-labelled-for-another-proxy-are-left-alone`. |
| [2290](https://kep.k8s.io/2290) | Not applicable | Upstream's CI. |
