# Changelog

Notable changes to gr8s. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions combine
the Kubernetes API version with a gr8s release suffix (see
[Versioning](README.md#versioning)).

## [Unreleased]

## [v1.38.0-gr8s.3] — 2027-01-01

### Added

- The cert-manager `acme` issuer validates by DNS-01 through Route 53, so it can issue
  wildcard certificates and certificates for names an ACME server cannot reach
  (podster-wwmw). A solver's `dns01.route53` names the hosted zone and the Secret
  holding the access key; wildcard names go through it, and other names still use
  HTTP-01 when the issuer has that solver. See "A wildcard, or a name only the cluster
  resolves" in docs/networking.md, including the IAM policy that bounds who can get
  what.

### Fixed

- A proxied reply that can have no body (304, 204, 1xx) is no longer followed by a
  chunked terminator (podster-j32u). A browser revalidating its cached files through a
  Gateway got a 304 for each and then read the stray bytes as the start of its next
  reply, so pages hung on a normal reload. The Pod proxy, API aggregation and the
  leader relay shared the fault. A 204 from a backend that sends no Content-Length now
  closes its connection.

## [v1.38.0-gr8s.2] — 2026-12-27

### Added

- The egress SSH bastion gives a shell, not only a command (podster-vwqy). `ssh HOST`
  from a sandbox now gets an interactive shell on the host, with a terminal of the
  client's type and size when it asks for one; `ssh -t HOST COMMAND` gets a terminal
  too. Size changes and signals reach the host while it runs. The key still never
  enters the sandbox, and nothing is forwarded: no ports, agent or X11.

### Changed

- `gr8s doctor` judges a NetworkPolicy drop by rules that read the policies, so a
  connection the policy admits, retried before its peer's address was known, is no
  longer reported as one to allow (podster-omyn).
- `gr8s doctor` reports a finished Pod whose container still runs as its node's
  fault, not a recovery (podster-1wxq).
- `gr8s doctor` says what ran low for an eviction, and gives one line for the
  leftovers of one node (podster-7y4z).
- `gr8s doctor` reports replicas that crash the same way as one problem
  (podster-dgyl).

## [v1.38.0-gr8s.1] — 2026-12-18

### Fixed

- A node whose Gateway listener thread had died could never serve that Gateway again (podster-iafg). Stopping the listener left its socket bound, so every later pass failed with `ADDRESS-IN-USE`, and the node's TCP and TLS listeners never started: the node dropped out of the Gateway's addresses and clients that reach it by that node lost the service. Stopping a listener now always releases its port.

## [v1.38.0-gr8s.0] — 2026-12-17

gr8s moves to Kubernetes 1.38.0, released 2026-12-16. `/version`, each Node's
`kubeletVersion` and the banner report v1.38.0, and probes send `kube-probe/1.38`.
The certified-conformance selection for 1.38 is 467 specs. This release hasn't run
it yet, so the conformance claim stays at v1.37 (462/462) until it has.

### Changed

- StatefulSet `updateStrategy: Recreate` and container `lifecycle.stopSignal` are
  on, as upstream turns on StatefulSetRecreateStrategy and ContainerStopSignals in 1.38
  (podster-i18c.4, podster-i18c.5). In 1.37 releases the API refused Recreate and
  dropped `stopSignal`.
- The OpenAPI documents (`/openapi/v2`, `/openapi/v3`) are upstream v1.38.0's.
- The API server stores the fields v1.38 turns on by default: atomic-write volume
  `user` and `defaultUser`, `emptyDir.mode`, gRPC probe `mode`, HTTP probe `protocol`,
  Node `spec.podPreemptionPolicy` and `status.nodeInfo.runningInUserNamespace`, HPA
  condition `observedGeneration`, TokenRequest `attestations`, DeviceTaintSelector
  `all` and DRA counter requirements (podster-i18c.1). Like an upstream API server, it
  still drops the fields whose gate 1.38 leaves off, such as Pod `podNetwork`,
  `hostCgroupNamespace`, `securityContext.cgroupOptions` and `seccompProfile.oci`,
  Deployment and Job `scheduling`, and `podFailurePolicy` rule `name`. Some of the
  fields it now stores aren't acted on yet: the emptyDir mode, probe TLS and h2c, and
  volume users are tracked as podster-i18c.8 to podster-i18c.11.

## [v1.37.2-gr8s.34] — 2026-12-10

### Fixed

- The Gateway and the API server's Pod and Service proxies forward a response body that has no length, chunked or ended by the close, as it arrives. Before, they waited for 16 KiB of it, so a server-sent event stream reached the browser in 16 KiB lumps: multigr8's page opens with a 26 KiB burst of events, got the first 16 KiB, and showed its sessions as deleted until more piled up. Such a body may also stay quiet for five minutes, as Envoy's stream idle timeout, where a backend silent for 10 s was cut, the connect timeout SBCL also applies to reads. Bodies with a Content-Length are copied as before.

## [v1.37.2-gr8s.33] — 2026-12-10

### Fixed

- A finished Pod's `gr8s.io/NetworkReady` readiness gate keeps the value it last had once its sandbox is stopped. Since v1.37.2-gr8s.32 it turned False with reason `NetworkPolicyPending` when the stopped sandbox freed the Pod's address; on the lab cluster 16 finished Pods did. `gr8s doctor diagnose` no longer reports a Pod that has finished for being not ready or for an unmet readiness gate: it is never Ready again.

## [v1.37.2-gr8s.32] — 2026-12-09

### Changed

- `gr8s doctor diagnose` reports a Pod's dropped link-local discovery traffic -- IPv6 neighbour discovery, and mDNS, WS-Discovery, LLMNR or SSDP from an `fe80::` address -- as one note, shown with `--notes`, instead of a problem for every neighbour and port that advised allowing a link-local address. Drops from other link-local ports and from Pods are still problems. The failed Pods of a deleted controller are one problem again, grouped by the controller their `ownerReferences` name, and a Pod that won't be restarted is reported under the container failure that caused it. On the lab cluster the report went from 62 problems to 18.
- `gr8s doctor diagnose` groups Pods that name no owner but were made alike -- the same finding, namespace and name up to the last hyphen, and the same labels apart from ones holding their own names -- as one problem: "The same on 12 Pods named NAME-*, which name no owner". On the lab cluster the report went from 18 problems to 7.
- `gr8s doctor diagnose` says what it knows about a container that exited with an error and was not restarted: its exit code, when it ended, the last lines it wrote, and the command for the rest of its log. Runs that exited with different codes are separate problems, and a line the log rules recognise -- a name that does not resolve, a refused connection, a full disk -- is the cause, with the exit listed under it. On the lab cluster 12 failed builds that were one problem are now a push failure, a name that does not resolve and two failed verify steps.
- `gr8s doctor diagnose` names the NetworkPolicies that isolate a Pod now when a drop's record names none, or says that none does. A drop on a database port, such as PostgreSQL's 5432, names the database and comes before other drops. Drops at a Pod that has finished are one note saying its network is still in place, not problems.
- `gr8s doctor diagnose` no longer reports a StatefulSet with the `OnDelete` update strategy for having fewer Pods of its current revision: the controller only advances `currentRevision` for `RollingUpdate`. A Service for OpenBao's or Vault's standby Pods that is empty because its one Pod leads is a note, and so is its empty EndpointSlice. A warning that several Pods' owners raise is printed once, and a title that is too long shortens the resource's name instead of cutting off what is wrong.
- `deploy/grafana/README.md` says to turn off kube-prometheus-stack's own API server scrape (`kubeApiServer.enabled=false`), which otherwise shows every control-plane member twice in the dashboard.

### Fixed

- A Pod that has finished, Succeeded or Failed with no container to run again, has its sandbox stopped, as the kubelet stops it: its network is torn down and its address freed, while its containers and their logs stay until the Pod is deleted. Before, a finished Pod kept its veth up and its address held until it was deleted; on the lab cluster, build Pods that failed six days earlier still did, and still received traffic.
- The API server drops a null field from an object's metadata, as an upstream API server does when it decodes ObjectMeta, instead of storing and serving it. An operator that removed its owner by replacing `ownerReferences` with null left `"ownerReferences": null`, which clients that expect a list fail on; a create with `labels: null` was rejected and is now accepted. Objects already stored with a null lose it at their next write.
- `gr8s doctor diagnose` no longer calls its report incomplete because a finished Pod names a PersistentVolumeClaim that has since been deleted: a finished Pod needs nothing more. It no longer fails on an object whose `ownerReferences`, or any other list, is `null`.

## [v1.37.2-gr8s.31] — 2026-12-09

### Fixed

- An agent finds and cleans up the volumes of Pods it no longer knows, for example after a lost store or a reboot that took their sandboxes, as upstream's kubelet cleans up orphaned Pod volumes (KEP-3756). CSI volumes are unpublished from their on-disk records, and the rest are unmounted and removed. Before, they stayed mounted forever.
- A `sleep` lifecycle hook now stops early when its preStop grace period is cut short or runs out, as upstream's kubelet cancels it (KEP-3960). Before, the hook's thread slept on until its full time had passed.
- A node's allocatable `ephemeral-storage` is its filesystem less the disk eviction threshold, as upstream's allocatable subtracts the hard `nodefs.available` threshold (KEP-361). Before, allocatable was the whole filesystem, so the scheduler could place Pods on space the kubelet then evicted them to reclaim.
- A Pod with `hostUsers: false` is refused on a runtime handler that its CRI Status says lacks user namespaces, with upstream's message, "can't set `spec.hostUsers: false`, RuntimeClass handler ... does not support user namespaces" (KEP-127). Before, gr8s asked the runtime for a user namespace it couldn't make. A runtime that reports no handlers is still trusted.
- APIService lists honour `limit` and `continue` (KEP-365). Before, they returned every APIService at once. Unselected pages of Nodes, Pods and APIServices now carry `remainingItemCount`, as upstream's do.
- A scheduling-gated Pod's placement rules can change only within upstream's limits (KEP-3838): `nodeSelector` entries may only be added, required node affinity may only be narrowed, and pod affinity, pod anti-affinity and existing tolerations stay as they are. Before, all of `nodeSelector`, `affinity` and `tolerations` could be changed freely while the Pod was gated.
- Job `spec.managedBy` accepts what upstream accepts (KEP-4368): a domain, then a path that may contain more slashes, such as `example.com/team/job-controller`. While a Job managed by another controller is being deleted, its Pods keep their job-tracking finalizers for that controller to remove, as upstream does.
- A failed CSI node expansion is recorded as upstream's kubelet records one (KEP-1790). A failure gr8s will retry leaves the claim at `NodeResizeInProgress` with a `NodeResizeError` condition reading "failed to expand pvc with ...". Before, gr8s wrote `NodeResizeFailed`, a value upstream's API refuses. Claim status writes are now validated as upstream does: `allocatedResourceStatuses` must take upstream's values, with `storage` as the only native key, and `allocatedResources` must hold valid quantities.
- A MutatingAdmissionPolicy is validated when it is written, as upstream validates it (KEP-3962). It needs at least one resource rule and may match only `*`, CREATE, UPDATE and CONNECT, and its match conditions, variables and mutation expressions are compiled. A policy that fails is refused, where before it was stored and failed each matching request.
- A ValidatingAdmissionPolicy's CEL expressions are compiled when the policy is written, as upstream does (KEP-3488). A policy with an expression that doesn't parse, refers to an undeclared variable (such as `params` without a `paramKind`) or has the wrong result type is refused with a `compilation failed` error on its field. Before, such a policy was stored and then failed every matching request.
- In-place Pod resize no longer lowers a memory limit to or below what the container, or the Pod, is using (KEP-1287). As upstream does, the resize stays in progress with a `PodResizeInProgress` condition with reason `Error` and upstream's message, and goes ahead once usage drops. Before, the lower limit was applied and could OOM-kill the container. A failed CRI update now reports the same condition instead of failing the Pod's sync.
- PodCertificateRequest status writes are validated as upstream validates them (KEP-4317), and the writer needs `sign` permission for the request's signer. The built-in signer's certificates no longer outlive `spec.maxExpirationSeconds`: their five-minute backdating counted on top of the lifetime.
- A node writes only its own ResourceSlices (KEP-4381), as upstream's node authorizer and NodeRestriction admission allow. A node identity may create slices, but only with its own `spec.nodeName`; it may get, update, patch and delete only the slices that name it.
- ResourceClaim status writes are authorized as upstream's granular status authorization does (KEP-4817). A changed allocation or `reservedFor` needs `resourceclaims/binding`. Changed `status.devices` entries need `resourceclaims/driver` for each driver, with the `associated-node:` or `arbitrary-node:` verb. Before, any writer of `resourceclaims/status` could set any driver's entries.
- A higher-priority Pod preempts a lower-priority Pod holding a ReadWriteOncePod claim it needs, on that Pod's node, as upstream's scheduler does (KEP-2485). Before, the conflict made the node ineligible even for preemption.

### Changed

- A node starts the Pods assigned to it in parallel, up to eight at once, instead of one at a time. A new snapshot no longer sends its pass back to the first Pod, and a superseded pass no longer waits for its slowest Pod before the next one starts. Deleting Pods still finish before any Pod is created. On a 2-vCPU node, 49 Pods applied at once were all Ready in 22 s instead of 41 s, with a p95 start of 5 s instead of 36 s (#979).
- An idle node does far less periodic work. Each pass lists the node's sandboxes and containers once, as the kubelet's relist does, and fully reconciles only a Pod whose containers changed, that has probes, or whose resync is due; the resync is every 30 s, where the kubelet's is a minute. Snapshots reuse the encodings of unchanged Pods and objects instead of rebuilding them for every Pod write (#979, #980).
- A node repairs its network when the kernel reports a route, link or VXLAN forwarding entry gone, within a second, and otherwise every 60 s. Before, it re-applied the network and every Pod's dataplane tables every second. With the change above, 49 idle Pods on a 2-vCPU node keep gr8s at 6.2% of the node instead of 9.9%, and a 10-minute window after starting them averages 18.3% CPU instead of 45.8% (#980).
- containerd runs `gr8s-cni`, a small static relay shipped with the runtime binaries, as its CNI plugin. Before, `gr8s serve` wrote an uncompressed copy of its own image at every start for containerd to run, which took about 10 s and 500 MB, and each sandbox's CNI call cost 0.16 s of CPU (#979).
- CSI drivers that report the `SINGLE_NODE_MULTI_WRITER` node capability get a ReadWriteOncePod volume as `SINGLE_NODE_SINGLE_WRITER` and a ReadWriteOnce volume as `SINGLE_NODE_MULTI_WRITER`, as upstream's kubelet maps them (KEP-2485). Other drivers still get `SINGLE_NODE_WRITER` for both.
- A ReplicaSet scaling down picks which Pods to delete as upstream does (KEP-2185). Ready and creation times are compared in logarithmic age buckets, and Pods in the same bucket are chosen by UID, so among Pods of similar age the choice is effectively random rather than always the youngest. A Pod with no creation time counts as the newest, and sidecar restart counts break ties after regular containers'.
- API Priority and Fairness reallocates seats among priority levels every 10 seconds from measured demand, as upstream does (KEP-1040). This replaces gr8s's per-request borrowing. Each level's seat demand is integrated and smoothed. Exempt levels keep what they used. Limited levels share the nominal seats by demand within their lendable and borrowing limits, and run within the resulting limit.
- API Priority and Fairness queues requests by virtual finish time, as upstream's queue set does (KEP-1040). A request joins the queue in its hand with the least work waiting. The queue whose next request would finish first in virtual time is served next, so a cheap request no longer waits behind an expensive one from another flow.
- API Priority and Fairness estimates work as v1.37 does (KEP-1040). A create, update, patch or delete takes one seat for every ten watches open on its resource, up to ten. It holds those seats a few milliseconds after it ends, while its events go out. A list takes one seat per 100KB of memory its objects use (`SizeBasedListCostEstimate`), up to ten, instead of one seat per 100 objects.
- DRA-backed extended resources (KEP-5004) are decided per node, as upstream decides them. A node that advertises the resource serves it as a device-plugin resource; on any other node a DeviceClass serves it. The scheduler creates the Pod's extended-resource ResourceClaim when it binds the Pod, already allocated. Before, the claim was made before scheduling whenever no node in the cluster advertised the resource.
- Topology manager container scope (KEP-693), upstream's default for `--topology-manager-scope`. Each container, init containers first, gets its own NUMA placement, so one Pod's containers may sit on different NUMA nodes. An application container may reuse a finished init container's CPUs. `--topology-manager-scope pod` keeps one placement per Pod.

### Added

- PodResources endpoint metrics (KEP-3695): the kubelet's `/metrics` carries upstream's `kubelet_pod_resources_endpoint_requests_total`, `_requests_list`, `_requests_get`, `_requests_get_allocatable` and the matching `_errors_*` counters by `server_api_version`, counted as the `List`, `Get` and `GetAllocatableResources` calls are served (G34c).
- Deprecated API metrics (KEP-1693): a request for a deprecated CRD version or for `certificates.k8s.io/v1beta1` PodCertificateRequest (deprecated in v1.37, removed in v1.40) sets `apiserver_requested_deprecated_apis` and the `k8s.io/deprecated` and `k8s.io/removed-release` audit annotations; the v1beta1 request also gets upstream's deprecation warning (G34b).
- The kubelet serves `/metrics/slis` (KEP-3466): `kubernetes_healthcheck` and `kubernetes_healthchecks_total` for its `/healthz` checks (`ping`, `log`, `syncloop`), recorded each time `/healthz` runs them, as upstream's kubelet does (G34a).
- Kubelet tracing (KEP-2831): each authorized request to the kubelet's HTTP server is a SERVER span named for its method and route (`GET /pods`, `GET /logs/{logpath:*}`), as upstream's otelrestful filter starts one, joining the caller's `traceparent`; a pass over a Pod whose containers have stopped for good is a `syncTerminatedPod` span (G33).
- API server tracing (KEP-647): the in-cluster listener starts a request's `KubernetesAPI` span before authentication and authorization, so the span covers them as upstream's does, and a traced request's store operations are child spans ("Create store", "Get store", "List store", "Update store", "Delete store") with the resource, namespace and name, marked as errors when they fail. Untraced requests and controllers pay one nil check (G32b).
- API server tracing follows a request into admission webhooks and aggregated APIs (KEP-647). Each webhook call is a child span, "Call validating webhook" or "Call mutating webhook", with upstream's attributes, and the webhook receives that span's `traceparent`. An aggregated API server receives the request span's `traceparent`, so both join the caller's trace.
- A Node's `status.volumesAttached` lists the CSI volumes attached to it, as upstream's attach/detach controller keeps it (KEP-3756). Each entry is named `kubernetes.io/csi/DRIVER^HANDLE`, and the list is recomputed from the VolumeAttachments that report the volume attached.
- `--service-account-signing-endpoint` takes an abstract Unix socket, `@name`, as upstream does (KEP-740). An external signer's P-521 keys verify ES512 tokens and are published as P-521 keys in the OIDC JWKS. External OIDC issuers' P-521 keys verify ES512 tokens too.
- `gr8s serve` and `gr8s agent` take `--fail-swap-on true`, which refuses to start a node that has swap, with upstream's message (KEP-2400). The default stays `false`, because `NoSwap` already gives containers no swap.
- `gr8s serve` and `gr8s agent` take `--memory-manager-policy` and `--reserved-memory` (KEP-1769). `--memory-manager-policy None` leaves memory unpinned while CPUs and devices still align. `Static`, the default, pins memory as before. `--reserved-memory 0:memory=1Gi,hugepages-2Mi=64Mi;1:memory=1Gi`, in upstream's format, keeps memory and hugepages on each NUMA node for the system.
- A DeviceTaintRule reports its `EvictionInProgress` condition as upstream's device taint eviction controller does (KEP-5055). For NoExecute the reason is `PodsPendingEviction` (with how many Pods in how many namespaces), `Completed` or `NotStarted`. For None it is `NoEffect`, with the devices selected and the Pods NoExecute would evict. Any other effect gets `OtherEffect`. The message also counts the Pods evicted since the controller started.
- The API server's serving CA is published as the `kubernetes.io/kube-apiserver-serving` ClusterTrustBundle, as upstream's publisher does (KEP-3257). Pods can mount it with a `clusterTrustBundle` projection by signer name. A projection that selects several bundles now holds each certificate only once.
- gr8s records two Events that upstream does. A generic ephemeral volume claim that can't be created, for example over quota, raises a `FailedBinding` Warning on its Pod (KEP-1698). Taint evictions raise `TaintManagerEviction` Events: "Marking for deletion Pod ..." when a Pod is evicted, and "Cancelling deletion of Pod ..." when its taint stops applying first (KEP-3902).
- The kubelet endpoint serves `/pods`, `/runningpods` and `/configz` to authorized callers, as upstream's kubelet does (KEP-2862). `/pods` lists the Pods bound to the node with their observed status, `/runningpods` lists the Pods and containers the runtime is running, and `/configz` shows the node's kubelet settings under `kubeletconfig`. Before, all three answered 404 after authorization.
- ResourceQuota takes the `VolumeAttributesClass` scope (KEP-3751). In `scopes` or `scopeSelector`, with In, NotIn, Exists or DoesNotExist, it counts the claims that refer to a class in their spec, as their current class, or as the target of a modification, as upstream's evaluator does. It may be used only with claim resources.
- Server-side apply works on a CertificateSigningRequest's `/status` and `/approval` and on a CustomResourceDefinition's `/status`, owning what it declares under that subresource (KEP-555). Other writes to those subresources now record their field manager. Applies to custom resources' `/status` and `/scale` now use the resource's schema to merge lists; before, it was silently ignored.
- Server-side apply works on `resourcequotas/status` and `nodes/status` (KEP-555). A ResourceQuota status apply owns the fields it declares under subresource `status`, and other status writes record their field manager. A Node status apply merges what it declares. Before, both answered 415.
- A custom resource's `/scale` subresource takes server-side apply (KEP-555). The apply owns the CRD's `specReplicasPath` under subresource `scale` and conflicts with that field's other managers until forced. Its other Scale writes now record their field manager. Before, apply there answered 415.
- A node refreshes the volume count a CSI driver allows (CSINode `allocatable.count`) as upstream's kubelet does (KEP-4876). It calls `NodeGetInfo` again every CSIDriver `nodeAllocatableUpdatePeriodSeconds`, and at once when an attach fails with `ResourceExhausted`. The period must be at least 10 seconds. A CSINode driver entry may change only its allocatable count, and a driver that re-registers with a new node ID has its entry replaced.
- ValidatingAdmissionPolicy's `Audit` action and `auditAnnotations` now reach the audit log (`--audit-log-path`), as upstream records them (KEP-3488). Failed validations appear under `validation.policy.admission.k8s.io/validation_failure`, and each annotation appears as `policy/key`, also for a denied request. Pod Security admission's audit annotations (`pod-security.kubernetes.io/enforce-policy`, `audit-violations`, `exempt`) go there too, instead of to stderr. Before, `Audit` did nothing.
- Pod Security admission takes its defaults and exemptions from `gr8s serve --admission-control-config-file`, whose `PodSecurityConfiguration` is validated as upstream validates it (KEP-2579). An invalid label value already stored on a namespace now falls back as upstream's does: enforce to `restricted`, audit and warn to `privileged`. Before, it made every Pod creation in that namespace fail. Without a warn label, warn now follows a stricter enforce level. An exempt namespace that sets a policy gets a warning that the policy is ignored.
- CSI drivers that set `requiresRepublish` have their volumes published again every minute, so they get the Pod's refreshed service account tokens (KEP-1855). CSIDriver `tokenRequests` is validated as upstream does: audiences must be distinct and tokens must live 10 minutes to 2^32 seconds. `serviceAccountTokenInSecrets` is refused without `tokenRequests` (KEP-5538).
- Pod certificates accept every key type upstream allows (KEP-4317): RSA 3072 and 4096, ECDSA P-256, P-384 and P-521, and Ed25519. The node generates the key, writes it as PKCS#8 and signs the stub request with the algorithm Go would use. Before this, only ECDSA P-256 was accepted.
- The CEL authorizer library's resource checks take `fieldSelector()` and `labelSelector()` (KEP-4601), as upstream's authz library does. The selectors reach the authorizers with the check's other attributes, so admission policies that use them now compile.
- Swap (KEP-2400): `--memory-swap-behavior LimitedSwap` gives a Burstable container that requests memory a share of the node's swap, in proportion to its request, as upstream does. `NoSwap` remains the default. Nodes publish their swap as `status.nodeInfo.swap.capacity`.
- External service account token signing (KEP-740): `gr8s serve --service-account-signing-endpoint PATH` signs service account tokens through an ExternalJWTSigner gRPC service on a Unix socket, using upstream's API. The signer's Metadata bounds token lifetimes, and its header is checked as upstream checks it. Its FetchKeys keys verify tokens and are published in the OIDC JWKS.
- Pod-level resources (`spec.resources`) can be resized in place (KEP-5419, `InPlacePodLevelResourcesVerticalScaling`), and nodes declare the feature. As upstream, only CPU and memory may change, and nothing may be removed. A running container that takes its limits from the Pod gets the new ones, and the sandbox is updated through CRI. Before, a resize's pod-level resources were silently ignored.
- Running ordinary (non-sidecar) init containers can be resized in place (`InPlacePodVerticalScalingInitContainers`, GA in v1.37), and nodes declare the feature. As upstream, such a resize is refused when the container's resize policy is `RestartContainer`.
- Node declared features (KEP-5328). Each agent declares the node features it implements, published as the Node's `status.declaredFeatures`; an older agent declares none. The scheduler places a Pod only on a node that declares every feature the Pod needs: today, a container restart rule with the `RestartAllContainers` action. A resize that needs a feature the Pod's node doesn't declare is refused with upstream's message.
- API Priority and Fairness charges a watch for its initialization, as upstream does (KEP-1040). In a limited priority level, a watch holds seats until it has sent its initial events: a list's worth when it sends them, otherwise one.
- ResourceQuota counts the devices ResourceClaims request from each DeviceClass, `<class>.deviceclass.resource.k8s.io/devices`, as upstream does: a request's count, the most of a request's alternatives, and 32 for All. This includes the claims made for DRA-backed extended resources.
- `--topology-manager-policy-options` with upstream's `prefer-closest-numa-nodes` (KEP-3545), which uses NUMA distances from sysfs, and `max-allowable-numa-nodes` (KEP-4622). As upstream does, a topology policy other than `none` now refuses to start on a machine with more than 8 NUMA nodes, unless `max-allowable-numa-nodes` raises the limit.
- Topology manager `best-effort` and `restricted` policies (KEP-693). The CPU, memory and device managers give NUMA hints, which are merged as upstream merges them. Placements may span NUMA nodes: memory can be pinned to a group of nodes that no other Pod shares, and CPUs and devices are taken from the chosen nodes first. `single-numa-node` now uses the same hints.

## [v1.37.2-gr8s.30] — 2026-12-05

### Fixed

- An HA follower waits for a slow leader's answer to a write it forwarded (podster-zo9j).
  The follower's connection to the leader also limited every read to 2 s, so a leader
  that took longer to start its answer had the follower answer 504 while the leader
  went on to carry out the write: on the lab cluster, Pod writes through a follower
  took 5–7 s and failed with "The Raft leader was sent this request and did not
  answer" though the Pod was created. Only connecting is limited to 2 s now; the answer
  is limited as before by `*leader-relay-answer-seconds*`.

## [v1.37.2-gr8s.29] — 2026-12-05

### Added

- Kubelet tracing (KEP-2831): `--kubelet-tracing-config-file` on `gr8s serve` and `gr8s
  agent` takes the kubelet configuration's `tracing` block. Each Pod sync becomes a
  `syncPod` (or `syncTerminatingPod`) span. Each CRI call becomes a child CLIENT span
  that sends its `traceparent` to the runtime. Spans are exported over OTLP/gRPC as
  service `kubelet`. Requires ag-gRPC 1.5.11, whose client interceptors now run.

### Fixed

- The doctor reads objects holding a string over 1 MiB (podster-nha3). A ConfigMap's
  `binaryData` carrying an 830 KB tarball is a 1.1 MB base64 string, which the doctor's
  JSON reader refused with `Maximum string length exceeded`, so it reported it couldn't
  check the ConfigMap. Both the doctor's API reader and its kubectl reader now accept
  strings as long as the 8 MiB response they already allow.
- The doctor no longer reports finished Pods as unable to set up their sandbox
  (podster-s6x0). Since a finished Pod's `PodReadyToStartContainers` turned False, as
  upstream's does, every Succeeded or Failed Pod was listed as "sandbox and network are
  not set up yet": on the lab cluster, 17 completed Job and build Pods looked stuck for
  a day or more.

## [v1.37.2-gr8s.28] — 2026-12-05

### Added

- `gr8s dashboard` has a Stop button at the end of its tab bar (podster-r44h). After
  you confirm, it ends the dashboard process, its Agent and REPL sessions with it, and
  the page says goodbye. Only the dashboard's own page can stop it.
- The agents `gr8s dashboard`'s Agent tab starts get the cluster's own MCP servers
  beside `gr8s mcp` (podster-giew). A cluster-scoped `DashboardMCPServer`
  (`deploy/crds/dashboardmcpservers.dashboard.gr8s.io.yaml`) names a Service speaking
  MCP's streamable HTTP, such as Grafana's mcp-grafana; the dashboard reaches it
  through `services/proxy` as the reader and serves it on a loopback port of its own,
  behind a secret path, for Claude Code, Codex and the `{mcp-config}` placeholder.
- A Pod can request an extended resource that DRA devices provide (KEP-5004). A
  DeviceClass names one in `extendedResourceName`, and every class also provides
  `deviceclass.resource.kubernetes.io/<class>`. When no node advertises the resource
  through a device plugin, the Pod gets a ResourceClaim for those devices, recorded in
  `pod.status.extendedResourceClaimStatus`, and the scheduler allocates it.
  Previously such a Pod stayed unschedulable.
- `--authorization-config` is reloaded when the file changes, as kube-apiserver
  reloads it (KEP-3221); an invalid change is logged and the running chain kept.
  `/metrics` now reports `apiserver_authorization_decisions_total`, the webhook
  evaluation and fail-open counters, match condition errors and exclusions, and the
  automatic reload counters and timestamps for both the authorization and the
  authentication configuration.
- `gr8s serve --authorization-config` accepts an `AuthorizationConfiguration`: an ordered
  chain of Node, RBAC, Webhook, AlwaysAllow and AlwaysDeny authorizers, where the first
  to allow or deny decides (KEP-3221). Webhook authorizers ask an external policy
  engine with a SubjectAccessReview and can deny what RBAC would allow. They support
  CEL `matchConditions`, decision caching and `failurePolicy`. Previously the
  authorizer chain was fixed, with no way to add a webhook.
- `--authentication-config` now supports the `anonymous` section, reloads the file
  when it changes, and verifies PS256/PS384/PS512 and ES384 tokens (KEP-3331). With
  `anonymous` enabled, unauthenticated requests become `system:anonymous`, everywhere
  or only on the paths its `conditions` list, and RBAC decides. An invalid change to
  the file is logged and the running configuration kept, as kube-apiserver does.
- JWT authentication configurations accept CEL, as upstream's do (KEP-3331): claim
  mappings by `expression` (username, groups, uid), `extra` fields from
  `valueExpression`, expression `claimValidationRules`, and `userValidationRules` over
  the mapped user. Expressions compile when `--authentication-config` is read, with
  upstream's checks, including that a username expression reading `claims.email` also
  checks `claims.email_verified`. Previously a file with CEL was refused.
- `gr8s serve --authentication-config` accepts an `AuthenticationConfiguration`, so
  bearer JWTs from external OIDC issuers authenticate users, as kube-apiserver's JWT
  authenticator does (KEP-3331). Keys come from OIDC discovery and the issuer's JWKS.
  Tokens are checked for signature (RS256, RS384, RS512, ES256), issuer, audience,
  expiry and `claimValidationRules`. Username, groups and uid map from claims with
  their prefixes. Previously only client certificates and ServiceAccount tokens
  authenticated.
- Every node now serves kube-proxy's node-wide health endpoints on port 10256
  (KEP-3836). `/livez` reports whether the node's Service proxying has synced.
  `/healthz` also returns 503, with `nodeEligible: false`, while the Node is tainted
  `ToBeDeletedByClusterAutoscaler`, so external load balancers stop sending it
  traffic before it goes. Previously nothing listened on that port.

### Fixed

- `gr8s dashboard` checks the whole cluster only while its Network view is watched
  (podster-lnfb). Once that tab had been opened, its doctor surveyed every resource, and
  listed flows in each namespace, every minute until the process exited, and it re-read
  the cluster's shape every 5 s; each forgotten dashboard added as much again. The doctor
  and the favicons now run only while the page polls, a reader coming back gets a fresh
  survey at once, and the shape is re-read every minute meanwhile.
- A stopping `gr8s dashboard` exits within seconds (podster-y013). It waited for the
  Network view's threads with no limit, and its doctor, part way through checking the
  whole cluster, could hold it for good: Ctrl-C and SIGTERM seemed to do nothing. The
  view's topology thread now sees a stop at once, the others are given 2 s each, and the
  process exits 5 s after a stop whatever is still running.
- Listing one namespace's flows no longer moves every node's recent flow events to
  the API server (podster-qw3h). The server fetched and parsed them all, and named each
  one's peer, only to keep the namespace's: 0.4–0.8 s for a namespace with none, and
  half of an HA member's request time while `gr8s dashboard` checked the cluster. Each
  node now sends only the events of the namespace's Pods or with one of their addresses.
  A node from before this sends them all, and the server filters as it did.
- Only the HA leader records an APIService's `Available` condition (podster-x1x5).
  Every member wrote what its own check found, so members that failed differently
  rewrote the condition in turn every second or two, and each rewrite woke every
  APIService watcher: KubeVirt's virt-operator reconciled continuously. Every member
  still checks each APIService for its own discovery.
- Every HA control-plane member proxies to aggregated API servers under the one
  front-proxy CA that `kube-system/extension-apiserver-authentication` publishes
  (podster-g0bb). Each member made its own, so an aggregated server such as KubeVirt's
  virt-api rejected every member but one with `unknown_ca`, and its APIService stayed
  unavailable. The replicated PKI record now carries the CA; the leader of an existing
  cluster adopts its own into the record, and the other members reissue their client
  certificates under it.
- API Priority and Fairness charges list requests by size, as upstream's work
  estimator does (KEP-1040): a list takes one seat per 100 objects it may return,
  from 1 to 10 and no more than its priority level's seats, so large lists can't
  crowd out a level's other requests. Previously every request took one seat.
- The Pods sent to nodes now carry their `resourceClaimStatuses` and
  `extendedResourceClaimStatus`, which the control plane keeps apart from the stored
  Pod. Previously nodes couldn't resolve, receive or prepare ResourceClaims generated
  from a ResourceClaimTemplate.
- Containers now get the DRA devices for their extended resource requests (KEP-5004):
  the node prepares the Pod's extended-resource claim and gives each container the
  devices of the requests its `requestMappings` name.
- DaemonSet Pods are now placed by the scheduler, as upstream's are
  (`ScheduleDaemonSetPods`). The DaemonSet controller creates each Pod pinned to its
  node by a required node affinity on `metadata.name`, with the DaemonSet tolerations,
  and the scheduler binds it. A daemon Pod that doesn't fit now waits Pending, and can
  preempt, instead of failing with `OutOfcpu`. Scheduling gates, `schedulerName`,
  volume topology and inter-Pod rules now apply to it. Previously the controller set
  `nodeName` itself and the scheduler never saw these Pods.
- A MutatingAdmissionPolicy's `ApplyConfiguration` now merges into the object with
  server-side apply's structural rules, as upstream does (KEP-3962): lists with keys,
  such as containers, env and Service ports, merge item by item. Previously it was
  applied as a JSON merge patch, so a policy adding one container, env entry or port
  replaced the whole list.
- MutatingAdmissionPolicies with `reinvocationPolicy: IfNeeded` run again when a
  mutating webhook or a later policy changed the object after them, as upstream's
  admission chain reinvokes them (KEP-3962). Previously the field was stored but never
  acted on, so a webhook could silently undo a policy's mutation. IfNeeded webhooks
  are also reinvoked when a reinvoked policy changes the object.

## [v1.37.2-gr8s.27] — 2026-12-04

### Added

- A node can be added by pasting one command. Create a `NodeJoin`
  (`gr8s.io/v1`, create-only) named after the new node, or use **Add node** in the
  new Nodes tab of `gr8s dashboard`. Its `status.command` is a script to run as root
  on the new machine. It downloads the release the control plane runs, checks the
  executable against the control plane's own SHA-256 and the scripts against
  digests built into gr8s, and runs `install.sh` as an agent. The single-use join
  token goes into a mode-0600 file. The token lasts an hour unless `spec.ttlSeconds`
  says otherwise (60 seconds to a day). The Nodes tab lists the nodes and shows the
  new one join and turn Ready. Previously a worker needed `gr8s join-token` run as
  root on the server and the install command written by hand.

- `gr8s serve --tracing-config-file` turns on API server tracing (KEP-647), as
  kube-apiserver's flag does. The file is a `TracingConfiguration` with an OTLP/gRPC
  collector `endpoint` and `samplingRatePerMillion`. Each API request gets a
  `KubernetesAPI` span that joins the caller's `traceparent`, and spans are exported
  in batches. Previously the API server made no spans and ignored `traceparent`.
- The kubelet answers node log queries (KEP-2258) when `gr8s serve` or `gr8s agent` is
  given `--enable-system-log-query true`, upstream's `enableSystemLogQuery`:
  `/api/v1/nodes/<node>/proxy/logs/?query=kubelet` reads a service's journal, or its log
  file under `/var/log`, and `?query=/messages` a file, with `sinceTime`, `untilTime`,
  `tailLines`, `pattern` and `boot`, validated as upstream. Previously the query was
  ignored and the `/var/log` listing served.
- A gr8 run reaches the cluster's S3 service as `s3.gr8s.internal` (podster-0z5p), at
  the ClusterIP and ports of the Service an administrator labels `gr8s.io/s3: "true"`,
  when its policy lists that host, as `registry.gr8s.internal` reaches the registry:
  pinned by the node, with no answer when no Service or more than one is labelled.
  Plain HTTP only; the proxy refuses TLS to the name. multigr8 gives each project a
  bucket there.

### Fixed

- Device plugins that offer `GetPreferredAllocation` now choose which free devices a
  container gets, as the kubelet lets them (KEP-3573). Previously the first healthy
  devices were always taken. A Node's capacity for a device-plugin resource now counts
  every device, healthy or not, while its allocatable counts the healthy ones.
- `recursiveReadOnly: IfPossible` and `Enabled` follow what the Pod's runtime handler
  reports it supports, rather than the kernel version, and `Enabled` on a handler
  without support keeps the container waiting with a configuration error, as the
  kubelet does (KEP-3857). Container statuses now include `volumeMounts`, with each
  read-only mount's `recursiveReadOnly` as the runtime actually mounted it.
- Nodes report `status.runtimeHandlers`: each of the container runtime's handlers and
  whether it supports recursive read-only mounts and user namespaces, from the
  runtime's CRI `Status`, as the kubelet does (KEP-127, KEP-3857).
  `status.features.supplementalGroupsPolicy` now says what the runtime reports rather
  than always `true`. Previously nodes showed no runtime handlers.
- User-namespaced Pods (`hostUsers: false`) get their host IDs from the subordinate
  range `getsubids` reports for the host user `kubelet`, as the kubelet does (KEP-127).
  A range that isn't whole blocks or can't serve 110 Pods stops the node starting.
  `--user-namespaces-ids-per-pod` sets the kubelet's `userNamespaces.idsPerPod`.
  Previously every node used IDs from 65536 up, which could overlap other host users'
  subordinate ranges.
- API Priority and Fairness lends and borrows seats (KEP-1040). A priority level may
  lend `lendablePercent` of its seats while it isn't using them, and borrow up to
  `borrowingLimitPercent` more (no limit when that is unset). A level with
  `nominalConcurrencyShares: 0` has no seats of its own and runs only on borrowed ones.
  Exempt levels' shares now count when seats are shared out, and those fields are
  validated as upstream validates them. Previously seats were never lent, and a
  zero-share level got one seat.
- CSI volumes are no longer detached while still mounted (KEP-3756). Nodes report the
  volumes they have mounted as `status.volumesInUse`, and a VolumeAttachment no Pod
  needs is kept until the node has unmounted the volume, the Node is tainted
  `node.kubernetes.io/out-of-service`, or it has been not ready for six minutes.
  Previously a volume was detached as soon as its Pod ended, even when a force-deleted
  Pod still had it mounted.
- Terminating Pods on a not-ready Node tainted `node.kubernetes.io/out-of-service` are
  force-deleted and marked Failed (`DeletionByPodGC`), as upstream's Pod garbage
  collector does after a non-graceful node shutdown (KEP-2268). Previously they stayed
  `Terminating` until someone force-deleted them.
- API Priority and Fairness queues requests fairly (KEP-1040). A request's flow, its
  FlowSchema and `distinguisherMethod` user or namespace, is shuffle-sharded onto
  `handSize` of its priority level's `queues` and joins the shortest, and a freed seat
  goes to the queue with the fewest requests running. Previously a level had one
  first-come, first-served queue, so a single busy client could fill it and starve
  everyone else at that level.
- Pod sandboxes now carry the Pod's resources and its RuntimeClass overhead in the
  CRI `LinuxPodSandboxConfig` (`resources` and `overhead`), computed as the kubelet's
  `applySandboxResources` does (KEP-688), so runtimes that size a sandbox, such as
  VM-based ones, see them. Overhead is still not enforced by a Pod-level cgroup.
- A resized CSI claim's filesystem now grows on its node (KEP-284, KEP-3107). Once
  `external-resizer` grows the PV and leaves the claim `NodeResizePending`, the agent
  calls `NodeExpandVolume` with the PV's `nodeExpandSecretRef`, and the control plane
  sets the claim's `status.capacity` and clears `FileSystemResizePending`, as the
  kubelet does. A failure sets `NodeResizeFailed` (retried) or `NodeResizeInfeasible`
  and a `NodeResizeError` condition. Previously the claim stayed pending and the
  filesystem kept its old size.
- CSI volumes get a Pod's `fsGroup` as the CSIDriver's `fsGroupPolicy` says (KEP-2317):
  `File` always, `None` never, and the default `ReadWriteOnceWithFSType` for a volume with
  an fsType and a ReadWriteOnce mode. A driver with the `VOLUME_MOUNT_GROUP` capability
  gets the group in `volume_mount_group`; otherwise the published files are given the
  group, honouring `fsGroupChangePolicy`. CSI volumes never got the fsGroup, so non-root
  Pods could be unable to write to them.
- DRA device taints take effect as upstream (KEP-5055): a DeviceTaintRule taints the
  devices its `deviceSelector` names, so the scheduler avoids them unless a request
  tolerates the taint, and a NoExecute taint on an allocated device evicts the Pods using
  it that don't tolerate it, after any `tolerationSeconds`, with the `DisruptionTarget`
  reason `DeletionByDeviceTaintManager`. Rules had no effect, and nothing evicted.
- Nodes garbage collect unused images, as the kubelet's image manager does (KEP-4210):
  every five minutes, and before any Pod is evicted for disk pressure, the least recently
  used go once the image filesystem is 85% full, until 80%; in-use, pinned and newly seen
  images are kept. `gr8s serve` and `gr8s agent` take `--image-gc-high-threshold`,
  `--image-gc-low-threshold` and `--image-maximum-gc-age` (the kubelet's
  `imageMaximumGCAge`). Images were never removed, and disk pressure evicted Pods instead.
- `service.kubernetes.io/topology-mode: Auto` allocates topology-aware hints, as upstream
  (KEP-2433): ready endpoints get `forZones` hints in proportion to each zone's share of
  the ready nodes' CPU, within 20%, and no hints are given when a node or endpoint has no
  zone, there are fewer endpoints than zones, or a zone would be overloaded. The
  annotation was ignored.
- A StorageVersionMigration stores its resource's objects again, as upstream's migrator
  does (KEP-4192): custom resources are converted to their definition's storage version,
  and other objects, Secrets among them, are written anew with the current encryption
  key. Objects changed since the migration began are left. Migrations reported success
  without rewriting anything.
- A bound claim's storage request may come back down after an expansion the volume
  couldn't make, to anything more than its `status.capacity`, as upstream (KEP-1790).
  Any decrease was refused, so a failed expansion couldn't be walked back.
- Pod Security admission warns about workload templates and existing Pods, as upstream
  (KEP-2579): a Deployment, ReplicaSet, StatefulSet, DaemonSet, ReplicationController,
  Job, CronJob or PodTemplate whose Pod template violates its namespace's `warn` level
  gets a warning (and `audit` an audit line); changing a namespace's `enforce` level
  warns about its existing Pods that violate it; and an update that leaves a Pod's spec
  alone is no longer evaluated, so a Pod that predates an enforce label can be relabelled.
- Patches of built-in kinds honour `fieldValidation` as creates and updates do
  (KEP-2885): unknown fields at any depth and keys repeated in the patch body are refused
  with 400 under `Strict`, warned about under `Warn`, and dropped silently under `Ignore`.
  Workloads checked only top-level fields, warned even under `Ignore` and refused with
  422, and other kinds weren't checked. Under `Warn`, a key repeated in an apply body is
  now a warning.
- A workload's `/scale` accepts server-side apply, as upstream (KEP-555): an applied
  Scale owns the parent's `spec.replicas` under subresource `scale`, conflicting with its
  other managers until forced, and an ordinary Scale write records its manager. Apply
  to `/scale` answered 415.
- A `kubernetes.io/service-account-token` Secret created by hand is filled in, as
  upstream's tokens controller fills it (KEP-2799): a non-expiring token, `ca.crt` and
  `namespace`. The token authenticates to the API server only while its Secret exists,
  holds that token and isn't marked `kubernetes.io/legacy-token-invalid-since`, and while
  its service account is the same one; each day it is used is recorded in
  `kubernetes.io/legacy-token-last-used`. Deleting the Secret revokes the token, and a
  token Secret whose account is deleted or replaced is deleted. The Secret was stored
  but never filled in.

## [v1.37.2-gr8s.26] — 2026-12-04

### Added

- A Gr8Run token credential takes `readPaths`: paths its token reaches for `GET` and
  `HEAD` only, beside its `paths` for any method. It is a second match of the same
  SecurityProfile rule, so the one stand-in carries it. multigr8 uses it to let `gh
  auth status` read `GET /user` without letting a session change the account.

### Fixed

- The kubelet Summary API (`/stats/summary`) reports the node's pressure stall
  information, as upstream (KEP-4205): `psi` on its `cpu` and `memory`, and an `io`
  section, from `/proc/pressure`; `only_cpu_and_memory` leaves `io` out.
- `metrics.k8s.io/v1` is served beside `v1beta1`, and preferred, as KEP-5207 defines
  the API; a client asking only for `v1` got 404.
- A Gr8Run whose policy reaches more than 25 hosts gets its ClusterNetworkPolicy
  (podster-7if2). gr8s put every host in one `domainNames` peer, which holds at most
  25, so such a run could not be built: it kept its old policy, retried without end,
  and published no stand-ins for a new run. Hosts now go 25 to a peer, and a Gr8Run
  may list at most 600.
- ResourceClaim `status.devices` entries are validated as upstream (KEP-4817): each must
  name a device the claim has allocated, once, with at most 8 conditions, `data` within
  10 KiB, and `networkData` within its limits (an interface name of up to 256 bytes, up
  to 16 IPs in CIDR form). Any entries were accepted.
- A container's status reports `user.linux` (the uid, gid and supplemental groups its
  process really has, as the runtime reports them), and nodes that run Pods publish
  `status.features.supplementalGroupsPolicy: true`, as upstream (KEP-3619). Neither
  was reported, so nobody could check `supplementalGroupsPolicy` took effect.

## [v1.37.2-gr8s.25] — 2026-12-03

### Added

- A gr8 run reaches the cluster's image registry as `registry.gr8s.internal`
  (podster-zouh), at the ClusterIP and ports of the Service an administrator labels
  `gr8s.io/registry: "true"`, when its policy lists that host. The node pins the name
  itself, as it does `kubernetes.gr8s.internal`, and follows the Service as it
  changes. With no labelled Service, or more than one, the name has no answer. Other names whose answers
  are all cluster addresses are still refused. When the proxy terminates the
  registry's TLS, it verifies the certificate against the cluster CA as the Service's
  `gr8s.io/registry-server-name` annotation, or `NAME.NAMESPACE.svc`.

### Changed

These close places where gr8s behaved differently from upstream Kubernetes without
meaning to.

- Images are pulled one at a time by default, as upstream's kubelet does
  (`serializeImagePulls`, KEP-3673). `gr8s serve` and `gr8s agent` take
  `--serialize-image-pulls false` to pull in parallel and `--max-parallel-image-pulls N`
  to cap how many run at once. Every pull used to start at once, unbounded.
- Nodes carry upstream's lifecycle taints: `node.kubernetes.io/unreachable` when the
  agent's lease runs out, `not-ready` when its runtime is down (each NoSchedule and
  NoExecute), `unschedulable` when cordoned, and one for each pressure condition.
  Before this, a Pod on a node that had gone stayed there forever, phase Unknown, and
  its ReplicaSet never replaced it. Now it is evicted once its toleration (300s by
  default) runs out. As upstream does, evictions stop while no node is ready, or
  while more than two nodes and 55% of them are down, so a lone node whose agent
  restarts keeps its Pods. The taints show in the Node's `spec.taints`; a write that
  hands them back doesn't store them.
- A Pod that tolerates `node.kubernetes.io/unschedulable` may be scheduled to a
  cordoned node, and a pressured node takes only Pods that tolerate its pressure.
- DaemonSet Pods get upstream's tolerations (not-ready and unreachable NoExecute;
  the pressure, unschedulable and, with hostNetwork, network-unavailable NoSchedule
  taints). A node that gains a NoSchedule taint keeps its running daemon Pod; only an
  untolerated NoExecute taint removes it. Tainting a node NoSchedule deleted its log
  and network agents.
- The scheduler scores nodes as upstream's default profile does: each score is
  normalized to 0–100 and weighted, then they are summed. The weights are
  TaintToleration 3; NodeAffinity, InterPodAffinity and PodTopologySpread 2; and the
  resource scores 1. PreferNoSchedule taints now count against a node; they were
  ignored. Comparing the scores in a fixed order let a weight-1 preference outweigh a
  node's being nearly full.
- ReplicaSet scale-down deletes the Pods upstream would, ranked by:
  1. unassigned before assigned
  2. Pending, then Unknown, then Running
  3. not ready before ready
  4. lower `controller.kubernetes.io/pod-deletion-cost`
  5. most siblings on the same node
  6. most recently ready, then most restarts, then newest

  It deleted the Pod whose name sorted last.
- A Deployment copies its annotations (`kubernetes.io/change-cause` among them) to its
  current ReplicaSet, so `kubectl rollout history` shows CHANGE-CAUSE. A reused
  revision keeps `deployment.kubernetes.io/revision-history`. Changing a Deployment's
  annotations bumps its generation. A paused Deployment whose template no ReplicaSet
  matches reports no up-to-date replicas.
- An HPA without `spec.behavior` scales up by at most twice its replicas or 4, as
  upstream does, not by the defaulted behavior's 4 Pods or 100%.
- Node-pressure eviction considers only running Pods and never a critical one
  (priority 2000000000 or above). It "evicted" a finished Pod on every pass, freeing
  nothing.
- `activeDeadlineSeconds` counts from `status.startTime`, not creation, and no longer
  turns a Succeeded Pod into Failed.
- A stopping container gets at least 2 seconds between SIGTERM and SIGKILL, even
  after its preStop hook used up the grace period, as the kubelet's minimum grace.
- A denied request's 403 is worded as upstream's: `pods "web" is forbidden: User "u"
  cannot get resource "pods" in API group "" in the namespace "ns"`. It also carries
  details.
- A strategic merge patch merges lists by their merge keys for every built-in kind:
  Jobs, CronJobs, webhook configurations, ServiceAccounts, RBAC and the rest. Those
  kinds took a JSON merge, so `kubectl set image cronjob/...` dropped the
  container's other fields. `$retainKeys`, `$deleteFromPrimitiveList` and
  `$setElementOrder` for scalar lists are understood, so `kubectl apply` can switch
  a Deployment to Recreate.
- Creating an object in a Namespace that doesn't exist answers 404 `namespaces "x"
  not found`, as NamespaceLifecycle does. A terminating namespace's refusal carries
  the NamespaceTerminating cause.
- Deleting an object that finalizers hold bumps its generation and sets
  `deletionGracePeriodSeconds: 0`, as upstream's markAsDeleting does. Operators
  watching generation changes never saw the deletion.
- A failed JSON Patch `test` answers 422 Invalid, not 409 Conflict, so clients don't
  retry it as a conflict.
- A watch without `timeoutSeconds` lasts 30 to 60 minutes, as upstream's does, not 5.
  Any positive `timeoutSeconds` is accepted; values over 3600 were refused.
- A failing image pull backs off as the kubelet's does: 10 seconds, doubling with each
  failure in a row to 5 minutes, and back to 10 seconds after a pull succeeds. It
  retried every 10 seconds however long the registry kept refusing.
- Under pull policy Always each container start pulls the image again, as the kubelet
  re-resolves the tag on every start. Only the containers that waited for a pull start
  on it; a pull finished within the last minute satisfied any start.
- Pods carry the `PodReadyToStartContainers` condition, after `PodScheduled`: False
  until the node has made the Pod's sandbox and given it a network, then True, as the
  kubelet has reported since v1.29.
- A Pod past its `activeDeadlineSeconds` is stopped as a deleted Pod is: preStop hooks
  run and its containers get its `terminationGracePeriodSeconds`. They were killed at
  once. It stays Failed with reason DeadlineExceeded and is not started again.
- A container whose postStart hook fails is stopped as upstream's killContainer stops
  it: its preStop hook runs and it gets the Pod's grace period, at least 2 seconds.
  The hook was skipped.
- A rolling update never scales its new ReplicaSet down to make room under `maxSurge`;
  as upstream's NewRSNewReplicas does, it waits for the old ReplicaSets to shrink. When
  the old ones held more than the surge allowed, the new ReplicaSet lost ready Pods.
- A Deployment's Progressing condition takes upstream's reasons: NewReplicaSetCreated
  (`Created new replica set "x"`) when the controller makes the ReplicaSet,
  FoundNewReplicaSet when it adopts one and has no condition yet, DeploymentPaused and
  DeploymentResumed (status Unknown), ReplicaSetUpdated, NewReplicaSetAvailable and
  ProgressDeadlineExceeded. Progress means more updated, ready or available replicas, or
  fewer old ones, as upstream tests it. A changed generation, or fewer replicas of any
  kind, no longer restarts the progress deadline. A Deployment without a progress deadline
  has no Progressing condition.
- A StatefulSet with `whenScaled: Delete` deletes only the claims of Pods it scaled away.
  As upstream does, it hands a condemned Pod's claims to that Pod with an owner
  reference, dropping its own, and they go when the Pod has gone. A Pod back in range
  takes its claim back. Before this, every claim named for an ordinal out of range was
  deleted, including ones made beforehand for ordinals the set never ran.
- A CronJob that missed more than 100 start times records a Warning
  TooManyMissedTimes event, as upstream does, and still starts the latest.
- An unschedulable Pod that may preempt is told why preemption didn't help, as
  upstream's scheduler tells it: `0/3 nodes are available: 3 Insufficient cpu.
  preemption: 0/3 nodes are available: 3 No preemption victims found for incoming pod.`
  A node refused for a reason no eviction resolves is reported as `Preemption is not
  helpful for scheduling.` Each node reports only the first filter refusing it, in
  upstream's order (NodeUnschedulable, TaintToleration, NodeAffinity, NodePorts,
  NodeResourcesFit, then volumes, topology spread and inter-Pod affinity). A cordoned,
  full node was reported as full.
- Preemption honours PodDisruptionBudgets as upstream's does. On each node it tries
  hardest to keep the Pods whose eviction would take a budget below zero, and it picks
  the node with the fewest budget violations before comparing the victims' priorities.
  Budgets were ignored.
- NotFound and AlreadyExists are worded as upstream's: `configmaps "x" not found` and
  `deployments.apps "web" already exists`, with details naming the object, its group
  and its resource. They read `ConfigMap ns/x was not found`. Pods and Nodes say
  `pods "x" not found` and `nodes "x" not found` too.
- A 422 Invalid from creating, replacing or patching an object names it as upstream's
  does, `Deployment.apps "bad" is invalid: <reason>`, and carries details with a
  FieldValueInvalid cause, so clients that show causes have one to show.
- A PUT to an object that doesn't exist creates it, answering 201, for the kinds whose
  upstream strategy allows it: Roles, ClusterRoles and their bindings, ServiceAccounts,
  Services, Endpoints, EndpointSlices, LimitRanges, Leases and Events. It needs create
  permission as well as update. Other kinds still answer 404.
- A generated name keeps at most 58 characters of `generateName` and adds five from
  upstream's alphabet (`bcdfghjklmnpqrstvwxz2456789`), so it fits a DNS label. The
  generic path added five hex characters to the whole prefix.
- Probes in a Pod template, as in a Deployment, StatefulSet, DaemonSet, Job, CronJob,
  ReplicationController or PodTemplate, get upstream's defaults: `timeoutSeconds` 1,
  `periodSeconds` 10, `successThreshold` 1 and `failureThreshold` 3. Only Pods got them.
  A template stored without them is compared defaulted, so gaining them rolls nothing.
- Label selectors take upstream's grammar: `key>5` and `key<5` compare integer labels,
  and `in`/`notin` need no space before the parenthesis (`env in(a,b)`).
- Field selectors take upstream's selectable fields: for Pods `spec.schedulerName`,
  `spec.hostNetwork` and `status.nominatedNodeName`; `status.phase` for Namespaces;
  `status.successful` for Jobs; and `status.replicas` for ReplicaSets and
  ReplicationControllers.
- A Pod list honours `limit` and `continue`, with the tokens other lists use and 410
  Expired once its revision is gone. It returned every Pod. Each page shows the Pods as
  they are when it is read, resuming after the last one returned.
- A Service's ClusterIP and NodePort are allocated as upstream allocates them
  (KEP-3070, KEP-3668): from above a static band at the start of the range, and only
  then from the band. The band is size/16 addresses (16 to 256), or size/32 ports (16
  to 128, so 30000-30085). Allocation started from the bottom, so a chart asking for
  `nodePort: 30000` or a low fixed clusterIP often found it taken. gr8s takes the
  lowest free value in a band where upstream picks at random, so allocation stays
  reproducible.

### Fixed

- Aggregated discovery carries an ETag and answers a matching `If-None-Match` with 304,
  and an aggregated API version whose server is unavailable is served from its last
  document marked `freshness: Stale`, as upstream (KEP-3352). Every version was
  `Current`.
- The API server serves `/metrics/slis`, as upstream's components do (KEP-3466):
  `kubernetes_healthcheck` reports each `healthz`, `livez` and `readyz` check's current
  result, and `kubernetes_healthchecks_total` how often each has passed or failed.
- `/metrics/resources` serves kube-scheduler's `kube_pod_resource_request` and
  `kube_pod_resource_limit` for every Pod that hasn't finished (KEP-1748), with
  upstream's labels (namespace, node, pod, priority, resource, scheduler, unit).
- A replicated node enrollment publishes its Node outside any write transaction of the
  thread applying it, as the store's other replicated installs do. It meant to, but
  bound a different symbol (`gr8s.controllers::*core-write-active*`) from the store's,
  so on a leader applying inside a write the Node was staged into that write instead.
- The PodResources API's `Get` refuses a Pod that has Succeeded or Failed, as upstream
  (KEP-3695) ("pod NAME in namespace NS is terminated"); `List` already skipped them.
- The `system:kubelet-api-admin` ClusterRole exists, as upstream's bootstrap policy
  defines it (KEP-2862), granting every kubelet API subresource including `nodes/pods`,
  `nodes/configz` and `nodes/healthz`; nothing granted those by default. The kubelet
  listener also answers `/healthz/log` and `/healthz/syncloop`.
- `gr8s serve` and `gr8s agent` take `--container-log-max-size` and
  `--container-log-max-files`, the kubelet's `containerLogMaxSize` and
  `containerLogMaxFiles` (KEP-2411). Container logs were always rotated at 10Mi, five
  files kept.
- `gr8s serve` and `gr8s agent` take `--allowed-unsafe-sysctls`, as the kubelet's
  `allowedUnsafeSysctls` (KEP-34): names or prefixes ending in `*`, which must be
  namespaced. A `hostIPC` Pod is refused IPC sysctls, as a `hostNetwork` one is refused
  `net.` ones. Unsafe sysctls could never be enabled.
- A claim's `dataSource` and `dataSourceRef` are kept in step and validated, as upstream
  (KEP-1495): at creation one is copied to the other when alone, each needs a kind and a
  name, a core-group one must be a PersistentVolumeClaim, both set must agree, and a
  cross-namespace `dataSourceRef` is refused. They were stored unchecked.
- SelfSubjectReview (and TokenReview) report `extra` for every identity, as upstream
  (KEP-3325): a certificate user's `authentication.kubernetes.io/credential-id` and an
  impersonated user's `Impersonate-Extra-*` values. Only service accounts' were shown.
- An IngressClass's `parameters` are validated as upstream validates them (KEP-2365):
  `kind` and `name` are required, `apiGroup` must be a DNS subdomain, and `scope` is
  `Cluster` (no `namespace`) or `Namespace` (with one). Any parameters were accepted.
- The static CPU manager takes `--cpu-manager-policy-options strict-cpu-reservation`,
  as upstream's (KEP-4540): the reserved CPUs leave the shared pool too, so Burstable
  and BestEffort containers don't run on them. Only `full-pcpus-only` was accepted.
- Node lists honour `limit` and `continue`, as other lists do (KEP-365): a page holds
  at most `limit` Nodes and a continue token resumes after the last one, or answers
  410 Expired with a fresh token once its revision is gone. The Node list also honours
  `resourceVersion` and `resourceVersionMatch`. It returned every Node regardless.
- OpenAPI v3 documents follow upstream's caching contract (KEP-2896): a URL from
  `/openapi/v3` whose `?hash=` is current may be cached forever (`Cache-Control: public,
  immutable`), a stale hash is redirected (301) to the current URL, an unhashed request
  is `no-cache`, and every document has an ETag that answers `If-None-Match` with 304. A
  custom group's hash now changes only with its own CRDs, not with every write.
- The scheduler checks CSI storage capacity, as upstream's VolumeBinding plugin does
  (KEP-1472): when a late-bound claim's provisioner is a CSIDriver with
  `storageCapacity: true`, a node needs a CSIStorageCapacity of the claim's class that
  reaches it and holds the request, else "node(s) did not have enough free storage".
  CSIStorageCapacity was stored but never read.
- Every service account may read the token issuer's discovery document and keys:
  `system:service-account-issuer-discovery` is bound to `system:serviceaccounts` by
  default, as upstream's bootstrap policy does (KEP-1393). Workloads verifying service
  account tokens in-cluster got 403 unless an administrator bound it.
- A request for a deprecated CustomResourceDefinition version carries a warning, as
  upstream (KEP-1693): the version's `deprecationWarning`, or by default
  `<group>/<version> <Kind> is deprecated; use <group>/<newest version> <Kind>`. The
  fields were stored but never warned.
- A node labelled `node.kubernetes.io/exclude-from-external-load-balancers` is left out
  of LoadBalancer Services' published addresses, as upstream leaves it out of load
  balancers (KEP-1143). Every ready node was published.
- The scheduler honours CSI volume limits, as upstream's NodeVolumeLimits plugin does
  (KEP-4876): a node is refused ("node(s) exceed max volume count") when a Pod's new
  CSI volumes would take a driver past its CSINode `allocatable.count`, counting the
  distinct volumes the node's Pods already use. The count was published but never read.
- A Pod that has Succeeded or Failed reports `PodReadyToStartContainers` False, as
  upstream does once its kubelet stops the sandbox (KEP-3085). It kept True.
- A PersistentVolume's `lastPhaseTransitionTime` is set when it is created and when a
  `/status` write changes its phase without giving a new time, as upstream does
  (KEP-3762). Only the binder's own phase changes set it.
- With `--topology-manager-policy single-numa-node`, only Guaranteed Pods are pinned to
  a NUMA node, as upstream's CPU and memory managers pin only those (KEP-1769). Other
  Pods reserve no NUMA memory and get no `cpuset_mems`; a NUMA node is chosen for them
  only to align their plugin devices. Every Pod was pinned, so BestEffort Pods all
  landed on NUMA node 0.
- A memory-backed emptyDir with neither a `sizeLimit` nor a Pod memory limit is sized
  to the node's allocatable memory, as upstream does (KEP-1967), and that also caps
  the other two. Its tmpfs had no size, so the kernel's default of half the host's
  memory applied.
- ServiceCIDRs carry upstream's `networking.k8s.io/service-cidr-finalizer` (KEP-1880):
  deleting one waits, with `Ready=False` and reason `Terminating`, while a ClusterIP
  that only it covers is in use. Any ServiceCIDR, the default included, could be
  deleted from under live Services. Networking objects (Ingress, IngressClass,
  ServiceCIDR, IPAddress, Endpoints) now accept `metadata.finalizers`, as upstream's do.
- The PersistentVolume binder matches `volumeAttributesClassName` as upstream does
  (KEP-3751): a claim without a class binds only a volume without one, and a claim with
  one only a volume of that class. It ignored the class.
- A suspended Job that never started may change its Pod template's `schedulingGates`,
  as upstream allows (KEP-2926); gr8s refused it as an immutable template change.
- DRA `firstAvailable` subrequests are validated and defaulted as upstream does
  (KEP-4816): names are unique DNS labels, a request holds at most 8, each needs a
  `deviceClassName`, and `allocationMode` defaults to `ExactCount` with `count: 1`.
  `exactly` requests now also refuse an unknown `allocationMode`, a count that isn't
  positive, or a count with `All`.
- Pod affinity `matchLabelKeys` and `mismatchLabelKeys` are merged into each term's
  `labelSelector` when the Pod is created, as upstream does (KEP-3633). gr8s applied
  them from the Pod's current labels when scheduling, so the stored Pod lacked the
  merged requirements and relabelling a Pod changed its affinity.
- Containers get upstream's masked and read-only `/proc` and `/sys` paths
  (`/proc/kcore`, `/proc/keys`, `/sys/firmware` and others masked; `/proc/sys`,
  `/proc/sysrq-trigger`, `/proc/bus`, `/proc/fs` and `/proc/irq` read-only). The
  kubelet never sent them, and containerd's CRI plugin clears its own defaults and
  applies only what the kubelet sends, so every unprivileged container had all of
  `/proc` exposed and `/proc/sys` writable. Root in a container without its own user
  namespace could change host kernel settings through `/proc/sys`.
- `procMount: Unmasked` is allowed in a Pod with `hostUsers: false`, as upstream allows
  (KEP-4265); it was always refused.
- Up to 256 Pods can share one ResourceClaim, as upstream allows (KEP-4381): the
  scheduler adds each to `reservedFor` and places it where the claim is allocated.
  It refused any Pod once a claim was reserved. A status write with more than 256
  consumers, or one listed twice, is refused.
- Two pending Pods sharing a `ReadWriteOncePod` claim no longer block each other
  forever: only a Pod already assigned to a node holds the claim, as upstream's
  scheduler counts it (KEP-2485).
- `gr8s agent --register-with-taints KEY=VALUE:EFFECT,...` (and `serve`'s), as the
  kubelet's flag: the Node gets those taints when it first registers, and never
  again, so one removed since (as Cluster API removes
  `node.cluster.x-k8s.io/uninitialized`) stays removed.
- `serve --cluster-api-bootstrap` makes gr8s a Cluster API bootstrap provider: it
  serves the `GR8sConfig` and `GR8sConfigTemplate` CRDs
  (`bootstrap.cluster.x-k8s.io/v1alpha1`) that Cluster API's v1beta2 contract asks
  for, with a ClusterRole aggregated into Cluster API's manager role, and gives each
  `GR8sConfig` a Machine owns its bootstrap data Secret: a single-use join token for
  the Machine's name and cloud-config that installs a checksum-pinned gr8s release
  and joins the machine. `--cluster-api-endpoint HOST:PORT` says where machines
  reach the control plane. A machine's token is extended while its Node hasn't
  registered, and revoked if unused when its `GR8sConfig` is deleted.
- `install.sh` takes the join token from a file, `INSTALL_GR8S_TOKEN_FILE`, as
  cloud-init writes it: the token moves into the service's 0600 environment file
  and the file is deleted once the install has succeeded. A symlink, an empty file,
  or a token also given as `--token` is refused before anything is written.
- `gr8s agent --cloud-provider external` (and `serve`'s) registers the Node for an
  external cloud controller manager, as upstream's kubelet does: tainted
  `node.cloudprovider.kubernetes.io/uninitialized=true:NoSchedule` when it first
  registers, and never again, so the manager's removal of the taint sticks.
- A write to an agent's Node's `nodes/status` keeps its `status.addresses`, as a
  cloud controller manager writes them; they were ignored, so the Node always showed
  only its underlay address. They last through the agent's heartbeats and restarts;
  the rest of the status is still what the agent reports, apart from extended
  resources. Repeated addresses are refused, as upstream does.
- Nodes carry `spec.providerID`, which cluster-autoscaler and Cluster API match
  machines by. `gr8s agent --provider-id ID` (and `serve`'s) reports it, a Node
  created or updated through the API may set it, and once set it can't be changed
  or cleared, with upstream's messages. An agent that reports a different ID later
  is ignored. `--provider-id auto` reads it from the AWS (IMDSv2), Azure or GCE
  instance metadata service in the formats Cluster API's providers give Machines
  (`aws:///ZONE/ID`, `azure:///subscriptions/...`, `gce://PROJECT/ZONE/NAME`); the
  agent doesn't start if none answers.
- A Node an agent registered can be deleted through the API, as upstream allows;
  gr8s answered 409 before. Its certificates are revoked first, its agent's session
  is closed, its Pod CIDR is freed, and Pod garbage collection removes the Pods
  bound to it. The agent can't bring the Node back; it can enroll again with a new
  join token. Within a second the other nodes are sent topology without its routes,
  VXLAN peer and WireGuard peer, and the image tracker drops it from every swarm and
  releases its origin leases. Containers it was running keep running on that machine until it is
  stopped or deleted.
- In HA, a worker can enroll through any control-plane member, not only the one
  `gr8s join-token` ran on. Each member publishes the worker tokens made on it to
  the replicated store within about a second, and enrollment spends a token there,
  once across the cluster: when two members spend the same token at once, one is
  refused. A token made on a member that is down can't be used until it's back.
  A day after a token stops working (used, revoked or expired), its records are
  deleted.
- Join tokens expire. `gr8s join-token` makes a token that works for a day, as
  kubeadm's bootstrap tokens do, and prints its `expiresAt`; `--ttl` sets another
  lifetime (`90m`, `2h`, `3d`), and `--ttl 0` makes one that never expires, as every
  token did before. A token can also be revoked before it is used. A token made
  before this change keeps working, with no expiry.
- A node's certificates can now be revoked. Until now gr8s checked only that a node
  certificate chained to the cluster CA and named the node, so nothing issued to a
  node could be taken back. A revocation is recorded for a node name and a time,
  replicated through Raft, and refuses every certificate issued for that node at or
  before the time: for its agent session, renewal, kubelet credentials, image
  tracker requests, and `system:node:` client certificates on the Kubernetes API.
  A node that enrolls again with a new join token gets a certificate that works.
  Nothing revokes a node yet; deleting a Node through the API will (work item C3
  in [cloud node provisioning](docs/design-cloud-node-provisioning.md)).
- Pods removed by taint eviction, Pod garbage collection (a missing node) or kubelet
  eviction carry the `DisruptionTarget` condition with upstream's reasons
  (`DeletionByTaintManager`, `DeletionByPodGC`, `TerminationByKubelet`), and Pod
  garbage collection marks them Failed (KEP-3329). Only the eviction API and preemption
  set it, so a Job's `podFailurePolicy` rule ignoring disruptions didn't match those
  Pods, and they counted against `backoffLimit`.
- The scheduler places a Pod on the node it was nominated for by preemption whenever
  that node still fits, before ranking the others, as upstream does (KEP-1923). It
  ranked every node afresh, so a preemptor could land elsewhere and its victims were
  evicted for nothing.
- An autoscaler's `behavior.scaleUp.tolerance` and `behavior.scaleDown.tolerance`
  replace the default 10% in that direction, and a negative tolerance is refused
  (KEP-4951). They were stored but ignored.
- The static CPU manager takes exclusive CPUs a whole physical core at a time, as
  upstream's does, and takes `--cpu-manager-policy-options full-pcpus-only`, which
  refuses a request that would split a core (`SMTAlignmentError`) (KEP-2625). It
  took the lowest-numbered CPUs, so a dedicated container could share a core's
  hyperthreads with another tenant.
- A container's logs count against its ephemeral storage, and disk pressure evicts
  Pods as upstream's kubelet does: over their ephemeral-storage request first, then the
  lower priority, then the larger user, never a critical Pod (KEP-361). Logs weren't
  counted, so a container that only logged was never evicted for it, and DiskPressure
  set the node condition and taint but evicted nothing, so a node's disk could fill.
- An autoscaler's `ContainerResource` metric naming a container the Pods don't have
  reports the metric missing and scales nothing, as upstream's does (KEP-1610); it read
  as zero usage and scaled the target down to `minReplicas`. The metric's `name`,
  `container` and `target` are required, as upstream validates them.
- A CSIDriver's `tokenRequests` are honoured (KEP-1855): each publish gets the Pod's
  service account tokens for those audiences as `csi.storage.k8s.io/serviceAccount.tokens`,
  in the secrets under `serviceAccountTokenInSecrets` (KEP-5538). Drivers that rely on
  workload identity got no token. Pod details now go only to a driver that sets
  `podInfoOnMount`; every driver got them before.
- Service account tokens can be bound to a Node, and a Node-bound token is valid only
  while that Node exists and has the UID it recorded (KEP-4193). Tokens from the
  TokenRequest API for a Pod now name its node, as projected ones already did.
- Pod certificates rotate (KEP-4317): once a certificate passes its
  `beginRefreshAt`, the kubelet requests the next one under a fresh key and switches
  the projected files to it when it is issued, as upstream's does. A Pod used to keep
  its first certificate, so it held an expired one after about a day.
- A Service's `status.loadBalancer.ingress` is validated and defaulted as upstream
  does (KEP-1860): `ipMode` is `VIP` or `Proxy` and needs an `ip`, and an `ip` without
  one gets `VIP`. Any value was accepted, and anything not exactly `Proxy` was taken
  as `VIP`, so a typo made every node capture traffic to the address.
- A SubjectAccessReview's `fieldSelector` and `labelSelector` are validated as
  upstream does (KEP-4601): `rawSelector` and `requirements` are exclusive, and each
  requirement needs a key, a known operator, and values exactly when the operator
  takes them. They were echoed back unchecked.
- A client's Pod update may change only what upstream allows (KEP-3838): container
  images, a lowered `activeDeadlineSeconds`, added tolerations, a negative grace
  period raised to 1, removed scheduling gates, and, while the Pod is gated, its
  scheduling directives. Anything else in the spec (commands, volumes,
  `securityContext`, placement pinned by a webhook) could be changed after creation.
  gr8s's own controllers and agents aren't held to it.
- Nodes take `--seccomp-default true`, the kubelet's `seccompDefault`: a container
  that names no seccomp profile gets the runtime's default rather than `Unconfined`
  (privileged containers excepted). It is off by default, as upstream's is; before,
  operators had no way to confine such containers (KEP-2413).
- `jobs/status` writes are validated as upstream validates them (KEP-4368):
  non-negative counts, `completionTime` only with `Complete`, `Failed` only after
  `FailureTarget`, no active or terminating Pods once finished, well-formed and
  non-overlapping index sets, and no taking back a terminal condition or lowering a
  counter. Each rule applies when the fields it reads change, as upstream's does.
  Only the status's shape was checked, so an external controller (`managedBy`) could
  write contradictory terminal state that CronJobs and TTL cleanup then acted on.
- Evicting an unready Pod past its budget (`unhealthyPodEvictionPolicy`) conflicts
  if the Pod turns ready before it is deleted, as upstream's resourceVersion
  precondition makes it (KEP-3017); the eviction could otherwise slip a ready Pod
  past its PodDisruptionBudget.
- A provisioned volume with `reclaimPolicy: Delete` keeps upstream's
  `kubernetes.io/pv-controller` finalizer until its storage has been deleted
  (KEP-2644). If the PV was deleted before its claim, or while Released, it was
  removed before reclaim and its directory and data stayed behind.
- A ResourceClaim is released when its Pods go: Pods that have gone or ended leave
  `reservedFor`, and a claim no Pod holds is deallocated, as upstream's resource claim
  controller does (KEP-3063). Only the scheduler wrote these, so a claim not made from
  a template stayed allocated for good and its devices leaked. An allocated claim
  carries upstream's `resource.kubernetes.io/delete-protection` finalizer, so it can't
  be deleted, and its devices handed to another Pod, while a Pod still holds it, and
  a claim being deleted takes no new Pods.
- Publishing a ClusterTrustBundle for a signer takes `attest` on that signer
  (`signers/<signerName>` or `<domain>/*`), as upstream's ClusterTrustBundleAttest
  admission requires (KEP-3257). Anyone who could write bundles could publish trust
  anchors for any signer.
- Pod Security checks Pod-level settings on their own, as upstream does, so a
  container's override no longer hides them: Pod-level seccomp `Unconfined`,
  `windowsOptions.hostProcess` and AppArmor `Unconfined` violate baseline, and
  `runAsNonRoot: false`, `runAsUser: 0` and a seccomp type other than
  `RuntimeDefault` or `Localhost` violate restricted. The deprecated
  `container.apparmor.security.beta.kubernetes.io/*` annotations must name
  `runtime/default` or a `localhost/` profile. Baseline no longer refuses
  `shareProcessNamespace`, which upstream allows (KEP-2579).
- A StatefulSet's claim owner references follow its retention policy on every
  sync, as upstream's controller sets them (KEP-1847). They were reconciled only
  under `whenScaled: Delete`, so turning `whenDeleted` from Delete to Retain left the
  set owning its claims, and deleting the set still deleted their data.
- Claims for generic ephemeral volumes are admitted against ResourceQuota, as
  upstream's controller creates them through the API (KEP-1698). They were written
  straight to the store, so creating Pods got claims and storage past a namespace's
  `persistentvolumeclaims` and `requests.storage` limits. A claim over quota waits
  and is tried again.
- Ephemeral containers may not set `resources` or mount with `subPath` or
  `subPathExpr`, as upstream refuses (KEP-277). gr8s accepted resources and applied
  them to the debug container.
- Environment variable names and `envFrom` prefixes are validated as upstream does:
  printable ASCII other than `=` (KEP-4369). Any non-empty name was accepted, so a
  `=` in a name corrupted the runtime's `NAME=value` entry, and control and
  non-ASCII characters got through.
- A lifecycle `sleep` may not be longer than the Pod's
  `terminationGracePeriodSeconds`, as upstream refuses (KEP-3960). Any int64 was
  accepted, so an abandoned hook could keep a node thread sleeping for as long as it
  asked.
- A ValidatingAdmissionPolicy whose `paramKind` is a custom resource finds its
  parameters, read at the version the policy names (KEP-3488). Only built-in types
  were looked up before, so such a binding denied every request, or, under
  `parameterNotFoundAction: Allow` or `failurePolicy: Ignore`, silently enforced
  nothing.
- On a node with swap, containers get none (`memory.swap.max` 0), upstream's default
  `swapBehavior: NoSwap` (KEP-2400). gr8s set no swap limit, so a container without
  a memory limit could swap without bound, weakening memory isolation.
- Nodes take `--pod-pids-limit N`, upstream's `podPidsLimit`, which caps the
  processes a container may run (cgroup `pids.max`, set through CRI). Nothing could
  limit them before, so one workload could exhaust a node's process IDs (KEP-757).
  It is off by default, as upstream's is; gr8s applies it to each container rather
  than each Pod, as it leaves the cgroup layout to the runtime.
- A control plane growing from two voters to three no longer stalls if its leader
  stops just after promoting the third (cl-raft 20261203-3b8592d, atgreen/cl-raft#6).
  A member adopted a membership change only when it applied it, and learned the
  change was committed only from the leader's next heartbeat; if the leader stopped
  first, the surviving voter needed its vote and the promoted member still thought
  it was a learner, so no leader was elected until the old one came back. Quorums
  now count the newest membership in each member's log. A member the leader has
  just admitted counts as heard for the CheckQuorum period under way, so a lone
  voter admitting a witness doesn't step down before the witness can first answer
  (atgreen/cl-raft#8), and a member learns a peer's address from the membership entry
  that names it as soon as it stores it, so it can reach every peer its quorum counts
  (atgreen/cl-raft#9).

## [v1.37.2-gr8s.24] — 2026-12-02

### Fixed

- Gr8Runs are built again once one has a namespace token kept (podster-42oa). A
  token still good for a day was applied as the stored Secret, resourceVersion and
  all, which a create refuses; from then on every pass of the Gr8Run controller
  failed there, and no Gr8Run after it in the store got a status, so gr8 runs and
  multigr8 sessions made after it never got their stand-ins. The kept Secret is now
  applied as wanted, and each Gr8Run is built on its own: one that fails is logged
  and the rest are built.

### Fixed

- A node renewing a credential token while its desired state is published can no
  longer hang the node sessions (podster-vmt6). The token reply took the server
  lock and then the session's, the reverse of publication, so the two could wait on
  each other forever, stopping registration, operations and heartbeats with them.
- A Pod asking for `memory: 1e2147483647` can no longer exhaust the API server
  (podster-cccw). A quantity keeps its exponent, and summing a Pod's resources at
  admission multiplied it out into a number of gigabytes. Sums now stop at 2^63-1,
  the most any quantity means in Kubernetes.
- A host under egress inspection is inspected however the client reached it
  (podster-og5b). A client that looked its name up itself and dialled the address
  went through the proxy's other path, which spliced the connection through unseen.

## [v1.37.2-gr8s.23] — 2026-12-02

### Changed

- CI runs the gr8s-kms Go tests (`make test-kms`) on every push and pull request
  (podster-x0uy). They ran only by hand.

### Fixed

- A login a node refreshed through its egress proxy is no longer lost when its
  Secret isn't written (podster-g67m). The provider retires a refresh token once
  used, so the node's copy was the login's only one; it was sent to the server once,
  dropped between node sessions, and given up as soon as the Secret changed for any
  reason. The node now sends it again until the Secret holds it or a later refresh's
  tokens, keeps using it meanwhile, and logs both each refresh's answer (never the
  tokens) and whether it was saved.
- A control-plane member that stops just after publishing a Pod's status starts
  again (podster-a6yw). A member resumes from its committed revision clock and
  forgets the revisions it gave out above it, but the publication it saved at one
  of those stayed, and every later start, of any release, refused it with "Pod
  publication exceeds durable revision clock; recover Raft state". The member now
  drops that publication, which is only a cache, and says so in its log.
- A node can no longer have a Pod certificate made for a workload it doesn't run
  (podster-gcb6). The control plane took a node's certificate claim at its word, so
  a compromised node could have a request made, and with the built-in signer
  signed, for any namespace and service account, or delete another Pod's request.
  A claim now stands only for a Pod bound to that node, with the claimed UID and
  service account and a `podCertificate` source of that name and signer.
- A witness catching up no longer reads the log entries it was offered first
  (podster-ms06). Before sending a witness a snapshot, the leader may offer the
  entries it still has; that offer wasn't sealed as every other one to a witness
  is, so the witness could read application writes, Secrets among them.
- A sandbox can no longer end the node agent with a bad DNS query over TCP
  (podster-4crv). The egress DNS gate's TCP query thread handled no error, so a
  truncated frame, or any TCP query while the upstream resolver was down, ended the
  process. That query now just fails; so does a failing L4 gateway connection.
- A LoadBalancer Service with `allocateLoadBalancerNodePorts: false` can no longer
  claim any port on every node (podster-yy0f). A node port it asked for was kept
  unchecked, so `6443` took the nodes' `127.0.0.1:6443` and another Service's port
  could be taken too. It is now checked against the node port range and the ports
  in use, as any other requested node port is.
- An app in the dashboard can no longer send the reader's token elsewhere with a
  redirect (podster-62a6). The dashboard followed a 307 or 308 from behind the
  proxy, meant for an HA follower's redirect to its leader, wherever it pointed,
  with the reader's bearer token: in cleartext to an `http://` URL, or to another
  API path on a member, as a write the reader never asked for. It now follows only
  a redirect to the same path, and never from https to http.
- One JSON Patch can no longer exhaust the API server's memory (podster-wdky).
  Each `copy` could double the object, with no limit on operations, so a small
  request built gigabytes before validation. As in Kubernetes, a patch now has at
  most 10000 operations (413), and its copies may add no more than the request body
  limit (422).
- A witness can no longer join HA as a learner to read or write the store
  (podster-cwf5). A witness certificate was allowed to join as a learner, which is
  sent snapshots in full and whose entries a voter accepted unsealed. A witness
  certificate now joins only as a witness; entries any learner sends are checked as
  a witness's are; and a member not given the seal key is sent a witness's
  snapshot, with no application state, whatever role it joined as.
- A gr8 sandbox no longer gets real OAuth tokens from a refresh answered chunked
  (podster-r0gv). The egress proxy read a chunked token response with its chunk
  framing, couldn't parse it, and passed it to the sandbox whole. It now reads the
  body without the framing, and a successful refresh it can't read is refused with
  502 rather than passed on.
- A witness or learner can no longer replace the store with a snapshot of its own
  (podster-ffya). Snapshot chunks skipped the checks AppendEntries gets: a
  configured witness could send a consistent snapshot with a fresh term, and its
  receiver installed it and followed it as leader. A snapshot from a member not
  given the seal key is now refused at its first chunk.
- A gr8 user's Pod can no longer mount another user's files from the host
  (podster-khxq). The node mounts a hostPath as root, past directories the user
  couldn't search, so a Pod could mount a 0644 file in another user's 0700 home and
  read it. The node now refuses a gr8 user's hostPath unless that user can search
  every directory above it.
- A captured Pod can no longer reach the node's own services, or other private
  addresses, through the egress proxy (podster-tep3). A connection the proxy
  didn't name itself was dialled to whatever its SNI or Host resolved to on the
  node, so `Host: 127.0.0.1:10250` reached the node's loopback, and a sandbox could
  dial the proxy's address directly to do it. Private, link-local and loopback
  destinations reach a Pod without the proxy, under address policy; the proxy now
  never dials one, as for the names it hands out.
- The dashboard's suggested fix for a host a gr8 sandbox was refused is `gr8 --allow
  HOST COMMAND`, or the host in a gr8 Policy's `spec.hosts`, not a NetworkPolicy
  `ipBlock` for the address it resolved to (podster-udqy). A sandbox reaches hosts by
  name through its node's egress proxy, and the address changes with DNS.

## [v1.37.2-gr8s.22] — 2026-12-01

### Changed

- The scheduler ranks the nodes a Pod fits by what their Pods request, as the
  upstream default scores do: least allocated plus balanced allocation over CPU and
  memory, counting a Pod that requests nothing as 100m and 200Mi (podster-ooc4). It
  ranked them by their count of Pods, so a node of three idle Pods ranked below one of
  two saturating it. The count still breaks ties.
- A node's allocatable leaves out what gr8s itself uses there: its CPU averaged over
  five minutes with a quarter's headroom, and its resident memory (podster-7wx4). A
  control-plane node whose gr8s used 1.5 cores advertised all of its CPUs. The report
  changes only when the reservation moves by 200m or 256Mi.

### Added

- A gr8 sandbox's OTLP flow log records say which program made the connection
  (`process.executable.path`), the rule that decided it (`gr8s.flow.rule`), and
  whose run it was (`gr8.user`, `gr8.command`, `gr8.run`, from the Pod's labels)
  (podster-6f37, podster-344t). gr8's flow events had them, but the records left
  them out, so a logs backend couldn't answer "which program reached that host, in
  whose run".
- A flows watch can say when each node's recent events are out
  (podster-83u4). With `?watch=true&replayMarkers=true`, a reader gets
  `{"node": NAME, "replayDone": true}` after each node's replay, so it can tell the
  replay from new events. gr8 needs this to know it has seen a run's refusals before
  it stops watching. Readers that don't ask see no change, and a node from before
  this release sends no marker.
- `deploy/grafana`: a dashboard of gr8s's control-plane members (process CPU and
  memory, Lisp heap and GC, Raft, the API, controllers and the datastore), and the
  scrape job it reads (podster-qu47). gr8s runs on the host, so the stock Kubernetes
  dashboards see its load only as whole-node CPU.

### Fixed

- A new node's first image pull no longer fails in the seconds after gr8s starts
  (podster-rl49). The node's image mirror, containerd's only registry host, asked the
  control plane's tracker about every blob, and while the tracker didn't answer it
  answered 503, so the Pod sat in ImagePullBackOff. The tracker and peers are an
  optimization: without them the mirror fetches the blob from its registry, and serves
  a cached blob as it is.
- A gr8 sandbox's request to an HTTPS server that speaks only TLS 1.2 says why it
  fails (podster-2rmp). The node's egress proxy, which inspects a sandbox's HTTPS,
  speaks TLS 1.3 only, and the client got an empty reply with no reason. It now gets
  a 502 naming the host and saying to add it to the SandboxProfile's
  `spec.egress.passthroughHosts` to reach it uninspected, and the flow record carries
  the same reason.
- A gr8 run's kubectl works from its first command (podster-u7g7). gr8s makes the
  run's credential, a SecurityProfile and the Secret it injects, once the run's
  namespace exists, and on a cluster the node could get them after the sandbox
  started: a kubectl at once was refused, "no rule injects" the run's token. The node
  now holds the Pod's `gr8s.io/NetworkReady` gate, which gr8 waits on, until it has
  both (reason `ClusterCredentialPending`), for at most 30 seconds.

## [v1.37.2-gr8s.21] — 2026-12-01

### Fixed

- A Gr8Run's `claude` login puts its token on requests to `mcp-proxy.anthropic.com` as
  well as `api.anthropic.com` (podster-eaiw). Claude Code sends its login there for
  claude.ai's MCP connectors, and gr8s answered 403: a stand-in credential no rule
  injects for that host.

## [v1.37.2-gr8s.20] — 2026-12-01

### Fixed

- A fenced pod's search-domain guesses for a name its policy doesn't allow (such as
  `auth.openai.com.labdroid.net`) are answered NXDOMAIN rather than REFUSED
  (podster-aeqp). glibc went on to the next name after REFUSED, but hickory-resolver,
  which Codex uses, stopped there, so Codex's device login failed. Other names the
  policy doesn't allow are still refused.

## [v1.37.2-gr8s.19] — 2026-12-01

### Added

- A Gr8Run may act in a namespace (multigr8-kdw.2): `spec.cluster: {namespace,
  serviceAccount}` names a ServiceAccount whose token gr8s puts on the run's requests to
  `kubernetes.gr8s.internal`, as a gr8 run's requests to its own namespace carry one,
  and lets the run reach that namespace's Pods. The Pod never holds the token: gr8s
  mints it into `POD-cluster` beside the Pod, renews it a day before it ends, and takes
  it with the Gr8Run. The namespace must grant it, by the annotation
  `gr8.gr8s.io/gr8runs-from` naming the run's namespace, which only those who may change
  the namespace can set, so a Gr8Run can't borrow an account it merely names; a refusal
  is listed under `status.refused`.

## [v1.37.2-gr8s.18] — 2026-12-01

### Added

- A Gr8Run's credential may be a stored login (multigr8-1uy.15):
  `{login: claude|codex, secretRef: {name}}` names a Secret in the run's namespace
  holding the tool's OAuth tokens as `gr8 --login` keeps them (`accessToken`,
  `refreshToken`, `expiresAt`). gr8s gives the run's Pod what `gr8 --login` gives a
  gr8 run: its access token on the login's hosts, its refresh handled at the token
  endpoint with the new tokens written back to that Secret, and the login's hosts
  reachable without listing them. The Secret is never copied, so every run naming
  it shares one login whose refresh token rotates in one place; it is the
  namespace's, and stays when the Gr8Run goes.

### Fixed

- A run whose user is asked about refused hosts (`gr8s.io/gr8-ask`) no longer hangs
  for a minute on hosts its policy allows (podster-vrfu). Its resolver tries the
  node's search domains first (`github.com.lab.example`, with `ndots:5`), and the DNS
  gate answered such a guess with an address reserved for the user's answer, which
  ended the search there: the connection was held for a name no one asked for until
  the ask timed out, and the allowed name was never tried. A name in one of the node's
  search domains is now refused, as without asking, so the resolver goes on to the
  name itself. A host in one of those domains can't be allowed by asking; list it.

## [v1.37.2-gr8s.17] — 2026-12-01

### Added

- A Gr8Run declares a gr8 run to gr8s (multigr8-1uy.1): `gr8.gr8s.io/v1alpha1`,
  namespaced, naming the run's Pod and command and carrying its policy in gr8's
  policy format. It is validated as gr8 validates a policy file, less what is the
  host's (`run.before`/`after`, `desktop`, `resources`), and holds no secret: a
  credential names a Secret in the namespace with `secretRef` instead of `from:`. Each
  credential kind takes only its own fields, as gr8's do (multigr8-1uy.9): a
  token no key, user, ports or namespaces; a client certificate or SSH key no
  stand-in, header, paths or methods; a signing key no hosts.
- gr8s builds what fences a Gr8Run's run (multigr8-1uy.2), as gr8's client does:
  a ClusterNetworkPolicy letting its Pod reach the policy's hosts, and a
  SandboxProfile carrying its egress block, both for that Pod of that namespace
  alone, named `gr8run.NAMESPACE.NAME`. The Gr8Run's status lists them, and they go
  when it does.
- A Gr8Run's credentials (multigr8-1uy.3): gr8s copies each value from the Secret
  the Gr8Run names into a Secret of its own, shaped per kind as gr8's are (token,
  client certificate, SSH key, signing key), mints a token's stand-in once and keeps
  it there (with its expiry, for a `ttl`), and builds the SecurityProfile injecting
  them for the run's Pod alone. The Gr8Run's status gives each stand-in and its
  variable, for whoever makes the Pod, and never a value; a credential whose Secret
  is missing is listed under `status.refused`, not built.
- `gr8 --setup` grants a gr8 user Gr8Runs in their own namespace (multigr8-1uy.4); a
  run's agent account gets none, since a Gr8Run widens what its Pod may reach.

### Fixed

- A dry run of pods/binding (`?dryRun=All`) binds nothing, as upstream's doesn't
  (podster-g4nm.45). It ran the webhooks and the Binding's checks, told the webhooks
  it was no dry run, then bound the Pod anyway.
- Under heavy Pod churn, checkpoints no longer hold the store closed long enough
  for nodes to drop out (podster-r8u8). A Pod list waited for the reconciler with
  its store lease held, often 30s or more while the reconciler started and
  stopped containers, so every checkpoint drain ran to its 30s limit with the
  store closed. A list now reconciles without its lease. And a thread dump cut
  HA compaction's backoff short: after a failed drain it closed the store again
  at once, three times in a row, and node leases ran out.

### Security

- A removed Raft member can no longer make the leader confirm its leadership
  through ReadIndex (podster-g4nm.44). The RPC checked only that the caller's
  certificate came from the cluster CA; it now refuses one the configuration no
  longer names, as Deliver does.
- A Raft member removed from the cluster can no longer disrupt its elections
  (podster-g4nm.38). Its certificate stays valid until it expires, and the other
  members still took its votes and heartbeats, so a higher term from it could unseat
  the leader. Members now refuse Raft messages from a member that has left the
  configuration, as the Go witness already does. A joiner, and a member that missed
  the entries adding a new one, still hear members they don't know yet.

## [v1.37.2-gr8s.16] — 2026-11-30

### Fixed

- An exec no longer fails with "Interactive operation was not found" as it ends
  (podster-0zdd, podster-zdau). The node forgot a finished exec before it sent the
  result, so the client's stdin EOF, arriving in between, was answered as input for
  an unknown operation, and that failure could reach the control plane before the
  exit code. The node now forgets an exec only once its result has gone, and drops
  input for one that has finished. Quick commands such as `gr8 sh -c 'echo ok'` hit
  this about one run in twenty.
- An exec whose exit status never arrived is no longer reported as exit 0
  (podster-devy). When the container runtime's streams ended without a status, the
  node reported success, so a failed command such as `gr8 curl` to a host that
  doesn't resolve could pass. remotecommand reports success with a status too, so
  the exec now fails, saying the runtime ended the stream without the command's
  exit status.
- SSH through the egress proxy no longer hangs (podster-wv1w.38). A client that
  speaks first but not HTTP, as ssh does with its banner, was read as an HTTP request
  head until a blank line that never came, while it waited for the server's banner.
  The proxy now stops reading once the bytes can't begin a request, and splices them
  upstream; a host with an injected credential, such as github.com in `gr8 claude`,
  relays only TLS or HTTP and splices the rest.
- A gr8 run is no longer held for a minute, then refused, over a host it was never
  asked about (podster-wv1w.40). The proxy asks through a PENDING flow event; when
  that couldn't be published, or named no Pod, the failure was swallowed and the
  connection waited out the whole ask. It is now refused at once, and the agent's log
  says why.
- `gr8s upgrade apply` keeps its ClusterUpgrade record in step after a voter
  restarts (podster-wsfq). A write the restarting member took could lose its answer,
  and every later step's record was then refused as "The resource was modified", so
  `gr8s upgrade status` showed a host Pending that already ran the release. A refused
  write now reads the stored copy's version and writes again, and a write no member
  can answer yet is tried again for a minute.
- Measuring a Pod's volumes no longer touches an NFS share, whose server could
  freeze the whole gr8s process by not answering (podster-jelr). The kubelet's
  `/metrics` ran statvfs on every mounted claim, NFS ones included, and a
  hard-mounted share whose server hangs keeps that call asleep in the kernel,
  where SBCL's stop-for-GC signal can't reach it. A GC waits for every thread, so
  every thread waited with it: on gvision a 50ms sleep took 90s. Volume statistics
  now leave out claims on network filesystems, and the emptyDir usage walk, like
  `du -x`, no longer steps into a mount beneath the volume. Both find mounts in
  `/proc/self/mountinfo`, which never asks a server.
- A reconcile step that meets a checkpoint waits it out and runs again (podster-flml).
  A step failed its whole pass with "Application restore is blocking store access"
  when it reached the store while a checkpoint had it closed. Under KubeVirt's churn
  a leader closed the store about twice a minute, and the step that publishes
  service discovery and renewed projected tokens failed almost every pass. A step
  waits up to 20 seconds for a checkpoint; a restore still fails it at once.
- An agent says when its snapshot applications keep being superseded before they
  reach every Pod (podster-1n03). Each application starts again from the first Pod,
  so while that lasts the Pods late in the order get no renewed projected token and
  nothing reported it. After a minute the agent logs where the applications stop,
  once a minute, and logs again when one reaches every Pod.

### Security

- A gr8-only gr8s offers nothing to the network (podster-o7bo). The packaged
  `/etc/gr8s/server.env`, which gr8 starts, now passes `--listen 127.0.0.1`. A server
  no other machine can join (`--listen` and `--node-listen` on loopback, no
  `--node-address`, HA or browser nodes) keeps its API, kubelet (10250) and image
  peers (7444) on loopback, where before they listened on every address; its Pods
  reach the API at `10.96.0.1:6443`, on the host's own `gr8s-services` interface.
  Servers other machines join listen as before. The packages keep an existing
  `server.env`; add `--listen 127.0.0.1` to one by hand. docs/installing.md says how
  to open a server up for other machines.
- A Pod's binding to a Node goes through admission webhooks, as upstream's does
  (podster-g4nm.40). A webhook whose rules name `pods/binding` gets a CREATE with the
  Binding as its object; a mutating one can change the Binding, a validating one can
  refuse it, and `failurePolicy` applies. Before, no webhook saw a binding.
- The node's log line for a refused egress connection escapes the host name
  (podster-g4nm.41). The workload chose that name, so a newline or terminal escape in
  it could forge log lines; such characters now print percent-encoded, as in flow
  records.

## [v1.37.2-gr8s.15] — 2026-11-30

### Fixed

- The dashboard's Network view draws the cluster again (podster-85rn). Since gr8s.10
  its script declared `held` twice, a syntax error that stopped all of it, so the view
  stayed on "Reading the cluster's flows..." and never asked for the graph. A test now
  parses every page's script with node.

## [v1.37.2-gr8s.14] — 2026-11-30

### Fixed

- A ServiceAccount's list of a cluster-scoped resource, such as CustomResourceDefinitions
  or KubeVirts, works again (podster-ipsn). Since gr8s.11 the check that hides another
  gr8 user's ClusterNetworkPolicies read a username from the ServiceAccount's
  identity, which has none, and the list failed with a 500: virt-controller
  crash-looped, so VirtualMachineInstances could be neither made nor deleted.

## [v1.37.2-gr8s.13] — 2026-11-30

### Added

- SecurityProfile `tokenTransformation.type: SigningKey` lets the Pods a rule
  selects sign with a Secret's `ssh-privatekey` they never hold: the node listens at
  `/run/gr8s/ssh-agent.sock`, knows each caller's Pod by SO_PEERCRED, and hands the
  connection to `gr8s-ssh agent`, which signs SSHSIG blobs (git's `gpg.format=ssh`
  commit signatures) in `signingKey.namespaces`, git by default, and nothing else.
  The rule takes no `match`. Each signature is a flow event of type `signature`
  naming the rule, namespace, key fingerprint and message hash (podster-0ii.4).

## [v1.37.2-gr8s.12] — 2026-11-30

### Added

- SecurityProfile `tokenTransformation.type: ClientCertificate` names a
  `kubernetes.io/tls` Secret whose certificate and key the egress proxy presents on
  the upstream TLS handshake with the rule's hosts, so a Pod reaches an mTLS service
  without holding the key. It matches by host alone; a missing or unreadable Secret
  refuses the connection (podster-wv1w.32).
- SecurityProfile `tokenTransformation.type: SSHKey` names a
  `kubernetes.io/ssh-auth` Secret with `ssh-privatekey` and the host's `known_hosts`.
  The egress proxy hands a Pod's SSH connection to the rule's host to `gr8s-ssh`, a
  new bastion helper packaged with gr8s, which answers with a host certificate from
  the egress CA, logs in to the host with the key only once the host's key matches a
  known one, and relays the command, as git runs it; an interactive shell is refused
  saying why. `sshKey.user` sets who to log in as, and `sshKey.ports` the ports, 22
  by default (podster-wv1w.31, .36).
- A Secret's `gr8s.io/stand-in-expires` annotation (RFC 3339, UTC) ends its stand-in
  before the Secret goes: past it, or when it can't be read, the proxy refuses a
  request carrying the stand-in (podster-wv1w.30).

### Changed

- Stand-ins take KeyFence's shape, `gr8_` and 32 hex digits after an optional
  prefix such as `gho_`, so the proxy finds them anywhere in a request, and
  each is unique to its Secret. The old `gr8s-injected-` form is still recognised
  (podster-wv1w.30).

### Security

- A proxied upstream TLS connection keeps its session tickets to itself. pure-tls
  kept one per host for the whole process, and a resumed session skips client
  authentication, so with client certificates one Pod could have ridden on
  another's.
- The egress proxy closes an upstream socket whose TLS handshake fails; it was left
  open.

## [v1.37.2-gr8s.11] — 2026-11-29

### Added

- `gr8s doctor host` checks what else on the host would conflict with gr8s: the
  API, node and kubelet ports in use by another process (`--port`, `--node-port`
  and `--kubelet-port` name the ones `gr8s serve` will use), another Kubernetes
  running, other processes on 80, 443 or the NodePort range, and other eBPF
  programs on the root cgroup (podster-7atl).

### Changed

- gr8s carries the `registry.k8s.io/pause:3.10` image, pinned by digest, and imports
  it into containerd before any Pod starts, so no node fetches it: the first Pod on a
  new node, a new gr8 user's first run among them, started a quarter-minute late
  pulling it, sometimes through a loopback mirror that wasn't serving yet
  (podster-dp04).
- A new cluster whose default Pod pool, 10.80.0.0/12, overlaps a host route, as on
  a VM on another gr8s cluster's Pod network, takes the first free one of
  10.112.0.0/12, 10.128.0.0/12, 10.144.0.0/12 and 10.160.0.0/12, says which, and
  keeps it. gr8s-server crash-looped there before (podster-b75u). A cluster that
  already has a pool, or names one with `--cluster-pod-cidr`, is unchanged.

### Security

Fixes from a security review of gr8s (podster-g4nm).

- A cert-manager `ca` Issuer signs with the CA in the Secret its `spec.ca.secretName`
  names, as cert-manager does, and never with the cluster CA; it refuses a Secret
  holding the cluster CA or a key that isn't EC P-256. Every cert-manager leaf carries
  the API issuance profile, so gr8s's own protocols refuse it, and a leaf the cluster
  CA signed before is reissued. **Rotate the cluster CA** (`gr8s certificate
  rotate-ca`) if tenants could make `ca` Issuers: leaves they had stay valid until
  they expire.
- A Raft member's certificate records the role it was enrolled as, and a member can't
  join in a more trusted one: a witness's token no longer buys a vote, the seal key
  and store writes. Members enrolled before keep the role the configuration gives
  them. The miniwit witness requires client and server EKUs, refuses API-issued
  certificates, and ignores messages from non-members.
- `gr8s debug slynk`, `gr8s debug icl` and the dashboard's REPL accept only a local
  connection made by their own user, not the first one to reach the port.
- gr8 users' Pods get `supplementalGroupsPolicy: Strict`, and any other policy is
  refused, so an image's `/etc/group` can't add host groups such as `docker`. Their
  hostPaths must already exist (Directory, File, Socket, CharDevice or BlockDevice)
  and may not take a subPath, at admission and on the node.
- A login whose name holds `.` or `_` gets a namespace of its own (`j_doe` gets
  `gr8-1-j-doe`), so `j_doe`, `j.doe` and `j-doe` no longer share one; a user keeps
  a namespace already recorded as theirs, and gr8s refuses one recorded as another's.
- One gr8 user's ClusterNetworkPolicy can't widen another's run, gr8 users can't read
  or watch other users' ClusterNetworkPolicies and SandboxProfiles, and a run's agent
  can't get a real ServiceAccount token by labelling a Pod of its own as a run.
- `pods/ephemeralcontainers` writes go through Pod Security and gr8 tenancy
  admission, so an ephemeral container can't be privileged where its Pod couldn't.
- A ClusterRole with an `aggregationRule` needs `escalate` or full authority, as
  upstream; a binding to a role that doesn't exist needs `bind`; a TokenRequest
  bound to a Pod must be for the Pod's own ServiceAccount.
- The egress proxy refuses a request with `..`, `//`, `;`, an encoded `.`, `/` or `\`,
  or an absolute URI for a host whose credential rule names paths, and a path prefix
  matches only at a `/`. Host-port and NodePort relays no longer reach Pods from the
  node gateway address, which skipped their ingress policy. A TLS server name, Host
  header or DNS name that isn't a host name is refused, and flow records escape
  control characters. A captured Pod's IPv6 is held to what its IPv4 is.
- The node reads a `fileKeyRef` env file beneath its volume, without following links,
  regular files only and at most 64 KiB; an inline CSI volume's Secret is the Pod's
  namespace's; fsGroup ownership and NFS reclaim walk volumes by descriptor; open
  flags are right on arm64; containerd's shim sockets are in a root-owned directory;
  and the loopback image mirror serves only containerd.
- Setting a Service's `externalIPs` needs `create` on `services/externalips`, and an
  externalIP can't be another Service's ClusterIP or the API's address. OTLP export
  verifies TLS and honours `OTEL_EXPORTER_OTLP_CERTIFICATE`. An ACME issuer's
  requests stay on its directory's origin.
- The agent reads its join token from `--token-file` or `GR8S_JOIN_TOKEN`;
  `install.sh` and the packages' upgrade put it there rather than on the command line,
  and a `--token` given anyway is hidden from `/proc/PID/cmdline`.
- Host upgrades install the release the plan pinned by digest, and `upgrade self`
  refuses an older release without `--allow-downgrade`. `gr8s-killall.sh` stops only
  root-owned shims under gr8s's state directory.
- The gr8s-net chart writes leases only in `kube-system`, and a
  ValidatingAdmissionPolicy holds the agent's Service and EndpointSlice writes to its
  own node's Gateway objects; it refuses to install the Gateway without that API
  unless `gateway.allowUnconstrainedServiceWrites` is set. firewalld opens VXLAN's
  port to peer nodes alone.
- A ClusterNetworkPolicy rule naming both a named and a numeric port enforces both,
  the Gateway routes on the path as sent, normalized, and DNS answers name an address
  only along the question's CNAME chain.

## [v1.37.2-gr8s.10] — 2026-11-29

### Changed

- gr8 moved to its own repository, [atgreen/gr8](https://github.com/atgreen/gr8),
  and its own RPM and DEB, which depend on gr8s. The gr8s packages no longer
  install `/usr/bin/gr8` (podster-5c2b.3).
- The copy of gr8's source and documentation left in this repository is gone
  (podster-8sz3); gr8's documentation is
  [docs/gr8.md in atgreen/gr8](https://github.com/atgreen/gr8/blob/main/docs/gr8.md).
  `gr8s-kms` is now a Go module of its own in `kms/`, and `make test-kms` runs its
  tests in place of `make test-gr8`.

- `gr8` with no kubeconfig makes this machine a gr8s node without asking, since
  installing gr8 asked for it, unless it is a node already: it waits for a starting
  `gr8s-server`, and refuses a machine whose `gr8s-agent` belongs to another cluster
  or that already serves a Kubernetes API on 6443 (podster-7otl).

### Security

- A `gr8` command can no longer plant code that runs later on the host: in its
  writable directories, git's hooks and config, `.husky`, `.vscode`, `.idea`,
  `.envrc`, `.mcp.json` and `.claude/settings.json` are read-only, and `.git` and
  `.claude` can't be moved aside. One the command creates is named at the end of
  the run (podster-si8g).
- Containerd's state directory, which holds each container's OCI bundle and so any
  Secret given as an env var, is now a tmpfs (podster-j9gd), as stock containerd's
  `/run/containerd` is, rather than on the node's disk. A node upgraded with Pods
  running moves it when they're gone or it restarts, and logs that until then.
  Containerd's metadata database still records each container's spec on disk, as
  upstream's does; the docs now say to mount Secrets as files, which never reach
  the node's disk.
- gr8 users on one machine are kept apart (podster-tcr8). A Pod in a namespace gr8
  --setup made must run as its owner's UID and groups, may not escalate privilege,
  drops all capabilities, and uses no host namespaces, host ports or other sysctls;
  gr8's namespaces admit privileged Pods (the host's `/` is mounted), so before this
  anyone who could create a Pod in one could become root on the node. A `gr8:` user
  may make a ClusterNetworkPolicy or SandboxProfile only for their own namespace's
  Pods. gr8's sandbox container now sets `allowPrivilegeEscalation: false` and drops
  all capabilities, and its run SandboxProfiles name their namespace.
- Streaming into a Pod over a WebSocket (exec, attach and port-forward as a GET) needs
  `get` as well as `create` on the subresource, as upstream requires
  (AuthorizePodWebsocketUpgradeCreatePermission, GA in 1.38; podster-i18c.3). gr8s
  checked `create` alone.
- Every authenticated identity could GET any single named object without an RBAC
  grant, Secrets included (podster-8kxy). The discovery URLs every authenticated user
  may read (`/api/*`, `/apis/*`) were matched against resource paths too, so any
  credential the cluster accepts, a Pod's ServiceAccount token among them, could read
  objects by name. Lists and watches were not affected. Those URLs now grant only
  non-resource requests, as RBAC's `nonResourceURLs` do.
- Checked content no longer lets plain requests evict honest browser nodes
  (podster-k8oi). A tab was tainted `gr8s.io/tampered:NoExecute` for any answer but
  the expected file, so a directory without its slash (a redirect), a path with `//`,
  or an honest error cost it its Pods. Now only files the image holds are asked for,
  by their plain path, and only a 200 with other bytes taints.
- A browser node's frames pass to the server only as IPv4 from its Pods' own
  addresses, or as ARP for them (podster-vlnv). Every other kind, IPv6 included,
  passed with no NetworkPolicy or source-address check; and without a policy in
  place, IPv4 wasn't checked for its source either.
- Another site can't make its visitors browser nodes (podster-zar9): the join page
  can't be framed, and its WebSocket accepts only the join page's own origin.

### Fixed

- A new user's first `gr8 claude` works (podster-7otl): on a fresh machine
  `gr8s-kms` now makes `/run/gr8s` (it waited on the server for it, and the server
  waited on it, so neither started); a command installed in home, such as
  Claude Code at `~/.local/bin/claude`, is found; its login's hosts
  (`api.anthropic.com`, `platform.claude.com`) are allowed before it has a login, so
  it can sign in; `~/.claude` is made before the run, so a first run's state is
  kept; and the end-of-run summary no longer reports, from an earlier run's flows,
  hosts the policy allows.
- `gr8 claude` reads `~/.agents`, where coding agents share skills.
- A user or ServiceAccount without `escalate` creating a Role or ClusterRole got a
  500 ("Recursive lock attempt"): the escalation check read the store inside the
  create's transaction. A transaction opened while the store's lock is held now joins
  it. Found installing KubeVirt's operator on the lab HA cluster (podster-01e8).
- A `gr8` command no longer dies when its machine sleeps or the network drops
  (podster-dgi9). It ran on the exec stream, so a broken stream killed it, and gr8's
  clean-up, run before the network was back, left its Pod behind. At a terminal it now
  runs in a session the Pod keeps; gr8 reattaches when the stream breaks, and a
  full-screen program redraws. Ctrl-C while reconnecting leaves it running for `gr8
  --attach POD` (`gr8 --sessions` lists runs). gr8 Pods tolerate a not-ready or
  unreachable node indefinitely; deletes are retried, and runs that ended with no
  one there are removed by the next.
- An HA member that applies a replicated change gives the Events it records that
  change's time, as intended, not its own clock (podster-8o0k). `*event-clock*` was
  bound in a file compiled before its `defvar`, so the binding was lexical and had no
  effect. Fourteen other variables were read before their definitions were compiled;
  all are now declared special first, and CI fails on any undefined function or
  variable (`make check-undefined`).
- `gr8` run in a git worktree lets the command write the repository's shared git
  directory and its `.beads` database (podster-0ii.10). Neither is under the
  worktree: git couldn't commit, and `bd` silently started an empty database in the
  worktree, which the host's `bd` then preferred, so beads seemed to disappear.
- An egress-only NetworkPolicy no longer cuts a Pod off from its own node
  (podster-zx0m). The node reaches its Pods from the node gateway (169.254.1.1, or
  fe80::1), which the ingress guard left unrecorded, so since egress policy started
  governing the node (podster-5hv.10) the Pod's replies were refused as new
  connections: probes, the Gateway and a curl on the node got no answer. Those
  connections are now recorded, without being reported or checked against ingress
  policy, so the replies pass; the Pod's own new connections to the gateway are
  still its egress policy's to decide.
- A Gateway or Pod-proxy reply whose body fails partway, after its head is sent, no
  longer ends as if it were whole (podster-ox5r). The proxy re-sends a chunked body
  chunked, and closing the stream wrote the terminating chunk, so a browser got a
  short file with no error and kept it: an 11 MB WebAssembly module arrived as 9.7 MB.
  The connection now closes without that chunk.
- A browser tab that rejoins after a server restart keeps its running Pods'
  addresses (podster-r34s). The server's address table was in memory only, so it
  handed them out afresh: the tab's Pods reported no podIP, Services lost them, and
  a new Pod could get an address a running one held. Each Pod now gets back the
  address it last reported.
- Editing only the browser-node page or runtime, or a dashboard page, rebuilds the
  file that embeds it (podster-qihf). ASDF doesn't count a `:static-file` dependency
  as making a fasl stale, so `make native` kept serving the old copy.
- `gr8s dashboard` no longer quits when the API server is slow to answer
  (podster-iumy). A read that ran out of time ended the dashboard with "Unhandled
  TIMEOUT in thread gr8s network favicons": SBCL's timeout isn't an error, so the
  thread's error handling missed it. It is now an ordinary error, and the dashboard
  also ignores a timer that fires late, as `serve` does.
- An idle HA member no longer spends most of a core checking Raft peer
  certificates (podster-480g). Every Raft message, and every node operation relayed
  between members, verified the peer's certificate again with two ECDSA checks,
  though the TLS handshake had already done so. A certificate verified under the
  cluster's CA now stands for a minute, never past its notAfter. Relayed node
  operations (logs, exec, the API's proxy to Pods) queued behind those checks and
  could time out.
- `/metrics` no longer fails once a node that reported its dataplane is deleted
  (podster-iha8). Every scrape answered 404 "Node … was not found" after a browser
  node's tab closed. A deleted node's last report is now let go.
- The lab scale run is measured again with podster-7op6 and podster-mtqe fixed
  (podster-i7yl). A browser node costs its server about 0.007 of a core and 6 to
  8 MiB, not the 2% of the machine the first run showed: that was the reconnect
  loop past the per-address cap and the port binding loop. The scale harness now
  measures the server idle first and in steady state, and skips a sample a
  checkpoint turns away instead of stopping.
- A server hosts more than 31 browser nodes (podster-7op6). Each node's agent dials
  the node listener from the server's own address, and the listener took at most
  32 connections from one address and 128 in all, so tabs past 31 joined but never
  went Ready. Loopback and the other control-plane members are now outside the
  per-address cap, and the listener takes 512 connections (`--node-max-connections`).
- A browser node's agent no longer opens its hosting server's node ports, health
  check ports and Gateway listeners (podster-mtqe). It runs in that server's process
  and network, where the server's own agent already holds them, so each browser node
  retried them, failing with EADDRINUSE about 1000 times a minute.
- A browser node whose tab closes is deleted at once, with its Pods, so their
  controllers start replacements elsewhere within seconds (podster-yucg). The Node
  used to stay until its lease lapsed and the Pod garbage collector caught up. A tab
  that stops answering pings for 10 s, because its machine slept or lost its
  network, counts as closed.
- Removing a browser node waits out a checkpoint instead of leaving its Node behind.
  On an HA member under load, a routine checkpoint turns writes away for about a
  second, and a removal or sweep that met one failed and left the Node NotReady.
- Pods bound to a Node that no longer exists are deleted, as Kubernetes' Pod garbage
  collector does, once the Node has been gone 40 s, so their controllers replace them
  (podster-k988). A browser node whose tab closed left its Pods bound for good, not
  ready, still counted by their Deployments and DaemonSets, and still listed as ready
  endpoints. Deleting such a Pod also works now: it failed with "Node … was not found",
  even with `--force --grace-period=0`, because the deletion tried to tell the absent
  Node to stop the Pod.
- A node's agent no longer rejects every desired-state snapshot while a browser node is
  hosted on one of its peers (podster-epec). The leader routes a browser node's Pod CIDR
  through the node hosting it, so that node's route carries two CIDRs, and the agent
  allowed one per address family: it refused the whole snapshot, its session ended and
  started again about once a second, and node operations (stats, logs, exec) failed, so
  `metrics.k8s.io` and Headlamp showed nothing. Peers also had no route to the browser
  node's Pods. A route may now carry further CIDRs after the peer's own, each inside the
  cluster's Pod range and overlapping nothing else the node routes.

### Added

- A `gr8` command's caches start from yours: `~/.npm`, `~/.cargo/registry`,
  `~/go/pkg/mod`, pip's, uv's and the like are overlays with your cache below,
  read-only, so a build reuses what was downloaded, offline too, without writing
  your cache (podster-xikv).
- `gr8 --history` lists what each run did: its command, directory, times and exit
  status, the hosts it reached and was refused, and the files it changed, from a
  hash-chained record out of the sandbox's reach that `gr8 --history-verify` checks
  (podster-vtvm).
- `gr8 --hide PATH` (and a policy's `hide` list) shows the command files such as a
  project's `.env` or `*.pem` empty and read-only, so their secrets can't reach what
  it sends; a pattern without a slash matches at any depth (podster-biu5).
- `gr8`'s question about a refused host takes **d**, deny always: the host goes into
  the policy file's new `refuse` list, and gr8 doesn't ask about it again
  (podster-wjki).
- A `gr8` run says what the command saved in its private home and lost when it
  exited, such as a tool's settings, and how to keep it with `--rw`; caches aren't
  reported (podster-gvz8).
- `gr8 --publish PORT` (or `HOST:SANDBOX`) serves a dev server the command runs on
  this machine's `127.0.0.1` for the run; gr8 users' grant now includes
  `pods/portforward` (podster-rm2z).
- `gr8 --undo` puts a directory back as it was before the last gr8 run in it, and
  `gr8 --redo` puts the run's changes back. gr8 snapshots the directory into a git
  repository of its own before each run, and says at the end what the run changed
  (podster-juq8).
- `gr8 claude` tells Claude Code it's in a gr8 sandbox (`--append-system-prompt`):
  what to tell you when a host is refused, which files are read-only and why, that
  its tokens may be stand-ins, `--publish` and `gr8 --undo` (podster-dz4q).
- Every gr8 command reads, read-only, the language runtimes people install in home
  (`~/.local/bin`, `~/.cargo/bin`, `~/.rustup`, `~/.nvm`, `~/.pyenv`, uv's Pythons,
  `~/go/bin` and others), leaving out the credentials kept beside them and caches,
  so a sandboxed agent can build and run its project; `claude` also keeps its
  caches and state (`~/.cache/claude`, `~/.cache/claude-cli-nodejs`,
  `~/.local/state/claude`) and reads its installation (podster-k0hy).
- `--node-gateway IPV4` on `serve`, `agent` and `net-agent` sets the link-local node
  gateway (default 169.254.1.1) and egress proxy (the next address), which were
  hard-wired, eBPF programs included. A node whose host already routes through them,
  such as a gr8s inside a gr8s Pod or KubeVirt VM, takes 169.254.2.1 by itself, so
  `scripts/test-cluster` guests no longer need a gateway workaround (podster-5oix).
- `scripts/test-cluster` makes disposable gr8s test clusters as KubeVirt VMs on a
  gr8s cluster (gr8s-on-gr8s): `up NAME --nodes N`, `ssh`, `copy`, `ip`, `list`,
  `down`. Guests are Fedora 44 with their Pod IPs as their addresses, so they can
  be each other's nodes. docs/kubevirt.md also covers KubeVirt on a multi-node
  cluster (podster-3lqs).
- `gr8s doctor` notes a container that takes a Secret as an environment variable
  (`container-secret-env`, an advisory): its value is in the container's spec, which
  the container runtime keeps in its metadata on the node's disk; a Secret volume
  never reaches the disk (podster-4yfs, podster-j9gd).
- Secrets can be encrypted at rest with a KMS v2 plugin (podster-qyp9), the upstream
  `k8s.io/kms` protocol: `serve --kms-plugin NAME=ENDPOINT`, `secrets-encrypt enable
  or prepare --kms NAME`. The store keeps only data keys the plugin wrapped; a
  `kms-providers` health check reports the plugin; a rotated KMS key is followed
  online by a fresh data key. Any KMS v2 plugin works, Vault or OpenBao Transit and
  cloud KMSes among them, and HA members reach the same KMS rather than share a key.
- `gr8s-kms`, a bundled KMS v2 plugin, and `gr8s-kms.service` (podster-af7o). Its keys
  are sealed with systemd-creds, to the TPM when there is one; `rotate`,
  `export-recovery` and `import-recovery` (a passphrase-sealed copy for when the
  machine is gone) manage them.
- New standalone clusters from the packages encrypt their Secrets with `gr8s-kms`
  from their first one (podster-wsmz): `server.env` now passes `--kms-plugin` and
  `--encrypt-secrets-with`. Existing and HA clusters are left as they are.

- gr8 asks, at the terminal, when a sandbox reaches a host its policy refuses: allow
  it once, always, or no (podster-3zu0). The node answers the name with an address that
  stands for it without looking it up, so the name leaves the node only once allowed,
  and holds the connection while gr8 asks; the command's output waits, and a
  full-screen program redraws after. Allowing adds the host to the run's
  ClusterNetworkPolicy, and always to the policy file too; no labels the run's Pod so
  the node refuses at once.
- When a run ends, gr8 lists the hosts its policy refused and offers to add them to
  the run's policy file, keeping its comments, or to a new one (podster-l3zx). gr8
  users may read their own namespace's flow events for this.
- `gr8` offers to move a login it knows into the cluster the first time a command
  that uses it runs without it (podster-pojp), so `gr8 claude` on a fresh desktop
  needs no `gr8 --login claude` first. It asks only on a terminal, defaults to
  yes, and remembers a no in `~/.config/gr8/declined-logins`.
- A local user gets gr8 without sudo (podster-7uof). `gr8s-server` listens on
  `/run/gr8s/gr8.sock`, knows who connects from the kernel (`SO_PEERCRED`), and
  answers with their own kubeconfig, after making their namespace and grant. gr8
  asks it on first run; sudo is needed only to start `gr8s-server` on a machine
  where it isn't running. Root and system accounts are refused; `--gr8-users
  GROUP` limits it to a group, and `--gr8-socket ""` turns it off.
- `gr8 --setup` makes a fresh machine a gr8s node for the desktop user, and gr8
  offers it on a terminal when it finds no kubeconfig (podster-q35k). One sudo
  starts `gr8s-server`, waits for the node, makes the user a namespace of their
  own (`gr8-USER`), and grants them only what gr8 needs there; their kubeconfig,
  at `~/.config/gr8/kubeconfig`, carries a client certificate of its own, never
  the administrator's. `gr8s kubeconfig --user NAME` issues such a certificate.
  Setup itself runs sudo.
- StatefulSet `updateStrategy: Recreate`, for Kubernetes 1.38 (podster-i18c.5): every
  old-revision Pod is deleted, and no new-revision Pod is made until none is left, so
  the two never run at once; the `Progressing` condition reports `RecreateInProgress`
  and then `RecreateCompleted`. It turns on with the move to 1.38, as upstream's
  StatefulSetRecreateStrategy does.
- Container `lifecycle.stopSignal`, for Kubernetes 1.38 (podster-i18c.4): kept and
  checked against the Pod's `spec.os.name`, passed to containerd as the container's stop
  signal, and reported in `status.containerStatuses[].stopSignal`. It turns on with the
  move to 1.38, as upstream's ContainerStopSignals does; until then the field is dropped,
  as in 1.37.
- The join page keeps its device's screen awake while the tab is a node
  (podster-2yfv), so a phone or laptop that would lock and sleep stays in the
  cluster. The browser lets go of the lock while the page is hidden, and the page
  takes it again when shown. Its "screen" fact shows whether it holds one.
- Browser joins wait for the server's headroom (podster-vyec). While its spare
  memory is under a reserve (`--browser-memory-reserve-mib`, 1 GiB) a tab is
  refused. While its CPUs have been over 90% busy (`--browser-busy-above`, not
  counting niced work), the tab is asked to wait, and its page shows "Server busy,
  retrying…" and tries again. At most 8 browser Pods start at once
  (`--browser-starts-at-once`).
- Checked content tells the browser Pod about the visitor, as a reverse proxy would:
  their `User-Agent`, `Referer` and `Accept-Language`, `X-Forwarded-Proto` and
  `X-Forwarded-Host`, and their address as `X-Forwarded-For` and `X-Real-IP`. The Pod's
  logs showed the gr8s server and drakma for every visitor (podster-6bss). A tab's
  owner reads its Pod's logs, so `serve --browser-forward-client-address false` keeps
  visitors' addresses from strangers' tabs.

## [v1.37.2-gr8s.9] — 2026-11-27

### Highlights

This release brings five major features. Each has its own section below, with the
fixes that went with it.

- **Browser nodes: a web browser tab is a worker node.** `gr8s serve
  --browser-listen` publishes a join page, and a tab that opens it becomes a node
  whose Pods each run in their own Linux VM compiled to WebAssembly. Nothing is
  installed on the visitor's machine. Browser Pods have real cluster networking
  (DNS, Services, NetworkPolicy), reach each other over WebRTC across NATs, share
  image layers between tabs over BitTorrent, can lend the visitor's GPU to a Pod
  through WebGPU, and can serve web content the server checks against the image.
  See [docs/browser-nodes.md](docs/browser-nodes.md); demo.gr8s.io runs it.
- **gr8: commands and AI agents in a sandbox.** `gr8 COMMAND` runs a command in a
  sandboxed Pod on your node, reaching only the hostnames a policy allows. Real
  credentials stay in the cluster: the command holds stand-ins, which the node's
  egress proxy swaps for the real values on the way out. ClusterNetworkPolicy
  with `domainNames`, credential injection, OAuth logins for any tool, and desktop
  sandboxes with display, audio and GPU. See [docs/gr8.md](docs/gr8.md).
- **The dashboard's Network tab.** A live map of the cluster's traffic, drawn
  from flow events: workloads, Services, Gateways, the LAN and the world, with
  rates, drops and latency. It explains which NetworkPolicy allowed or dropped a
  connection, shows `gr8s doctor`'s findings on the map, and links Gateway
  traffic to its traces.
- **Let's Encrypt certificates through the Gateway.** A cert-manager `acme`
  Issuer or ClusterIssuer gets publicly trusted certificates over HTTP-01, which
  every node's Gateway listeners answer, scoped so a tenant can't validate
  another's hostnames.
- **OpenTelemetry.** Gateway listeners record a span for each request, joining
  the client's trace and passing it to the backend, and agents can send their
  flow events as OTLP log records.

### Browser nodes

- Browser nodes, first steps (podster-57fv, docs/design-browser-nodes.md): `serve`
  can run node agents for nodes whose containers live elsewhere ("virtual nodes",
  `--virtual-node NAME` on the fake runtime), each enrolled, labelled and tainted
  before its agent starts. `serve --browser-listen HOST:PORT` serves a join page: a
  browser that connects becomes a node (`browser-XXXXXX`, `kubernetes.io/arch: arm64`,
  taint `gr8s.io/browser=true:NoSchedule`) whose agent runs in the server and whose
  containers run in the tab, one unkernel instance per Pod
  (`--browser-distro FILE` is the root image they boot). Pods run their own
  linux/arm64 images, which the server resolves and caches and the tab unpacks; they
  get addresses in the node's Pod CIDR, routed through the hosting node to the tab,
  so Services and Gateways reach them; `kubectl logs` and `kubectl exec` work. A
  browser proves a non-extractable key, so a reload is the same node, and browser
  nodes refuse Pods that bring Secrets, host paths or privileges. A Node's
  `kubernetes.io/arch` is now the architecture its agent reports, so an arm64 node
  joined to an amd64 server is labelled arm64, and virtual nodes are no longer
  offered to the overlay as peers.
- Limits on browser joins: `serve --browser-max-nodes N` (default 64) and
  `--browser-max-per-client N` (default 4, by the client address the Gateway forwards
  in `X-Forwarded-For`). A browser past either is told why and doesn't join.
- Browser nodes connect across NATs (podster-zra1): `serve --browser-stun-listen
  HOST:PORT` answers STUN binding requests on UDP, so each tab learns the public
  address its NAT gives it and tabs on different networks connect directly, with no
  third party seeing visitors' addresses. `--browser-ice-server URL` (repeatable) adds
  other STUN or TURN servers. `--browser-peering all|same-network|none` says which
  tabs connect directly, since direct peers learn each other's public address; the
  default is `same-network`, and the join page says so when it is `all`. Tabs that
  don't connect directly still reach each other through the server.
- Browser nodes share image layers over the agents' BitTorrent protocol (podster-9mio):
  each layer is a BEP 52 torrent, the very torrent agents build for it (a zstd layer,
  served decompressed, gets one bound to the bytes served), described to tabs at
  `/torrents/DIGEST` on the join listener. Tabs speak the standard peer wire, byte for
  byte as cl-torrent does, over WebRTC data channels: they fetch pieces rarest first from
  up to 8 tabs that hold a layer or are still downloading it, check each piece against
  its Merkle root, share pieces while downloading, and drop a peer at its first bad
  piece. The server seeds every piece over HTTP ranges, so a layer always arrives. The
  whole-layer tab-to-tab transfer it replaces is gone.
- Checked content from browser Pods (podster-23v9.8): a Service annotated
  `gr8s.io/verified-content-root: DIR` is served at `/verified/NAMESPACE/SERVICE/` on
  the browser join listener. The server asks one of the Service's browser Pods over the
  Pod network and passes the answer on only when it is, byte for byte, the file the
  image (which the server pulled and checked) holds under DIR. Any other answer fails
  the request and taints the node `gr8s.io/tampered:NoExecute`. An HTML page that passes
  gets `<!--gr8s:node-->`, `pod`, `browser`, `image`, `digest`, `file`, `up` and
  `served-at` filled in by the server. `examples/browser-demo` is such a page.
- The browser node join page shows each Pod's container logs and its VM's boot console
  in a drop-down under the Pod, read from the tab itself with no traffic to the server
  (podster-y81l).
- Browser tabs rejoin on their own when their server restarts or is upgraded, and
  always on the server's current page and runtime: the page is never cached and loads
  the runtime at a URL naming its hash (podster-w22b).
- Pods on browser nodes can use the visitor's GPU (podster-tr2r): a tab with a
  hardware WebGPU adapter offers `gr8s.io/gpu: 1` and labels naming it, and a Pod that
  asks for it gets Vulkan 1.2 on the tab's WebGPU device, with the driver given to its
  containers.
- [docs/browser-nodes.md](docs/browser-nodes.md): how to offer browser nodes from a
  cluster (podster-931v).

#### Fixed

- Pods on browser nodes reach Services by ClusterIP (podster-kw5u). Connections to
  one timed out: nothing translated the address for a Pod in a tab, and the server
  judged egress policy against the ClusterIP. The tab now translates, asking the
  server for a Service port's backends when a Pod first uses it.
- A browser tab no longer retries a direct link to a peer it can't reach on every
  packet (podster-99q4): after a failure it waits 10 s, doubling up to 10 minutes,
  and meanwhile sends that peer's traffic and layer requests through the server
  without waiting on a link.
- Browser tabs no longer drop when the leader checkpoints (podster-0hp0). A report that
  couldn't be made while the store was blocked ended the tab's reporter for good, and
  the Gateway, which cut an upgraded connection whose backend was quiet for 10 s (its
  connect timeout, which SBCL also applies to reads), then closed the tab's session. A
  tab now misses one report; upgraded connections may stay quiet for an hour at either
  end; and a browser's statistics are waited for 5 s, not 120.

### gr8 and egress control

- gr8: `gr8.gr8s.io/v1alpha1` SandboxProfile says what a command gets in the
  caller's home and environment; the sandbox trusts the egress CA when the cluster
  has one; `gr8 login claude` moves Claude Code's subscription token into the
  cluster, so the sandboxed claude sees only stand-in tokens. The RPM and DEB
  packages install `/usr/bin/gr8` beside `gr8s`; `make gr8` builds it from source.
- Egress control and credential injection for AI agents, declared as Kubernetes
  resources and enforced by the node (podster-wv1w, docs/design-agent-egress.md):
  - `policy.networking.k8s.io/v1alpha2` ClusterNetworkPolicy is served natively:
    Admin and Baseline tiers around NetworkPolicy, Accept, Deny and Pass, Pod,
    namespace, node and CIDR peers, named ports, and `domainNames`.
  - A Pod whose egress policy names domains is captured: its outbound TCP to public
    addresses goes to a node egress proxy, which admits a connection by the TLS SNI
    or HTTP Host it names, never by address; its DNS is answered only for allowed
    names; UDP 443 is refused, so QUIC falls back to TCP.
  - A subset of OpenKruise Agents' `agents.kruise.io/v1alpha1` SecurityProfile
    injects credentials: the proxy overwrites the named headers of matching
    requests with a value from a Secret, terminating TLS with a leaf from a new
    egress CA that Pods trust through the `gr8s-egress` ClusterTrustBundle. The
    Pod holds only a placeholder; a Host that differs from the TLS name gets 421,
    and a missing credential 403. A profile's Secret reaches only the nodes
    running the Pods it selects, with their assignments.
  - Proxied connections and requests appear in the flows and the Network view
    under the name they went to, with the rule that injected a credential.
  - A Pod with a hostname allowlist resolves its allowed names to synthetic
    addresses in `198.18.0.0/15` and reaches only those, so the proxy admits a
    connection by the name the Pod looked up, whatever protocol it speaks, and dials
    only the addresses resolved with the answer (podster-wv1w.8). The range is
    reserved: Pod pools and ServiceCIDRs may not overlap it.
- gr8 policy files (podster-wv1w.14): one `gr8.gr8s.io/v1alpha1` Policy says a
  command's hosts, credentials (read from `env:` or `file:` sources on the host when
  the run starts), home grants, environment, egress inspection, desktop and
  resources. gr8 makes them resources scoped to the run's Pod, owned by it where
  namespaced, and removes them when the run ends. `~/.config/gr8/policies/CMD.yaml`
  is trusted; a working directory's `.gr8/CMD.yaml`, which the sandbox could edit, is
  pinned by content, and shown and asked about again whenever it changes.
  SandboxProfile gains `spec.run`, a profile for one run, which the node prefers.
- A gr8 sandbox is a desktop one (podster-wv1w.15, .16, .17): it gets the caller's
  Wayland display and audio (PipeWire, PulseAudio) at the same paths in its own
  runtime directory, and the GPU through a device plugin built into the agent,
  `gr8s.io/dri`, which shares the render nodes and NVIDIA's device nodes.
  `--no-display`, `--no-audio` and `--no-gpu` withhold them. Never X11 or D-Bus.
  NSS clients (Firefox, Chrome) trust the egress CA through p11-kit's anchors, so
  `gr8 firefox` works with TLS termination.
- A gr8 sandbox requests 1 CPU and 1Gi and is limited to half the node's CPU and
  memory by default, `--cpu` and `--memory` setting both; it was BestEffort, with
  no ceiling and the first to be killed.
- Logins for any tool (podster-wv1w.20): `gr8 --login NAME` moves a tool's OAuth
  login into the cluster, described by its file, token key paths, expiry, inject
  hosts and token endpoint; claude is built in and `~/.config/gr8/logins.yaml`
  adds others. A sandboxed run of its commands sees the tool's file with stand-ins
  at the token keys and may reach the login's hosts. `--logout NAME` and `--logins`;
  policy files take `from: login:NAME`. This replaces `gr8 login claude`, whose
  Secret and profiles it removes. gr8's own modes inside the Pod (hold, launch,
  enter, confine) now follow `--internal`, so no command of those names is mistaken
  for one.
- Per-credential stand-ins (podster-wv1w.27): each gr8 policy credential gets its own
  stand-in, recorded on its Secret as `gr8s.io/stand-in`, and the node egress proxy
  swaps the real value in only where a request carries it, in any header or inside
  `Authorization: Basic`, keeping the client's own form. A Pod can hold several
  credentials for one host, a request without the stand-in gets none, and git over
  HTTPS works. `prefix` shapes a stand-in for clients that check (`gho_`). Secrets
  without a stand-in keep the rule's header overwrite.
- gr8 policy credentials take `paths` (prefixes, or `=PATH` exact) and `methods`,
  binding a credential to those requests on its hosts alone (podster-wv1w.29).
- A stand-in credential is bound to the hosts its rules inject for (podster-wv1w.12):
  a relayed request that would carry one anywhere else, or on a path no rule covers,
  gets 403 with a body saying which header, for what request, and where the Pod's
  credentials are bound; Audit enforcement reports it and forwards.
- The node egress proxy terminates a gr8 sandbox's TLS for every allowed host and
  reports each request it makes (podster-wv1w.11). SandboxProfile `spec.egress` sets
  `tls: Terminate|Passthrough`, `passthroughHosts` for clients that pin certificates,
  and `enforcement: Enforce|Audit` (Audit reports a broken rule, such as domain
  fronting, and forwards). `spec.namespaceSelector` scopes a profile to namespaces;
  the node chooses the profile from the Pod's command label and namespace, never from
  anything the Pod sets.
- The node egress proxy handles an OAuth refresh for a sandbox (podster-kn03): a
  SecurityProfile rule of the gr8s type `OAuthRefresh` swaps the real refresh token
  into a refresh request, keeps the new tokens the response carries and hands the
  client stand-ins. The node writes the tokens back to the Secret through a new
  `CredentialRotation` node-protocol message, which the server accepts only for that
  node's Pod and rule. `gr8 login claude` stores the refresh token and adds the rule,
  the sandbox refreshes on the login's real expiry, and gr8 keeps the Secret and the
  host's credentials file in step, the later expiry winning.
- Binary-scoped egress (podster-wv1w.13): SandboxProfile `spec.egress.binaries` lets a
  host be reached only by listed programs (`hosts`, `paths` with `*` and `**`), or
  their children. The node finds the program behind each proxied connection from the
  Pod's `/proc` (the socket by the client's address, the process holding it, its
  executable and parents), and every connection event names it (`l7.process`).
- `gr8 --allow NAME` lets one run reach a hostname (repeatable; `*.example.com` for
  subdomains) through a ClusterNetworkPolicy that selects only that run's Pod and is
  deleted with it (podster-xazj). It needs permission to create ClusterNetworkPolicies.
- A gr8 sandbox, any Pod labelled `gr8s.io/gr8-command`, is always on synthetic
  DNS, and anything its policies don't allow is denied (podster-1mzb). Its DNS
  answers only the names a ClusterNetworkPolicy accepts for it (none: `REFUSED`).
  It reaches those names through the node egress proxy. Every other connection is
  denied by a built-in last rule, `gr8-sandbox`: by address, over IPv6, over UDP,
  and to the API server and its own node, which other Pods reach past policy.

#### Fixed

- Egress capture works on a real node (podster-uevw). It validated the service
  load balancer's pinned maps against the CNI policy maps' layouts, so every write
  failed ("incompatible schema"), and native agents never recorded a Pod's network
  namespace cookie, by which capture names it. The proxy's decision read three of
  the agent's four egress-view parts, so every captured connection signalled and
  was reset. The proxy now logs its refusals and its connection errors, which it
  used to swallow.
  Hostname allowlists, credential injection and synthetic DNS did nothing outside
  the unit tests.
- The node egress proxy's verdicts reach the flow stream, the Network view, OTLP flow
  logs and `observe_flows` (podster-5hv.11): a second `:report` argument had silently
  replaced the one that sent them. The egress DNS gate reports each name it answers
  or refuses for a captured Pod, and the Network view draws a refused lookup in red to
  the site it names.
- The egress DNS gate reports a Pod's lookup of a name once per decision: a
  resolver's A and AAAA queries and retries made one refused lookup four events.
- Egress NetworkPolicy now governs node DNS, the API server and the Pod's own
  node (podster-5hv.10, closing security deviation F5). The egress guard used
  to deliver those to the host before checking policy, so a Pod under
  default-deny egress could still resolve names, reach the API server and the
  node's services, and its connections to them never appeared in the flows or
  on the Network map. **Behaviour change:** a Pod isolated for egress now needs
  a rule for each. The usual rules work: a peer selecting `k8s-app: kube-dns`
  Pods in `kube-system` selects the node DNS gateway, and a rule admitting the
  API server's endpoints (the members' addresses on 6443) admits its Service
  address too.
- A host running avahi-daemon (or any mDNS responder) no longer shows its Pods
  dropping spoofed packets on mDNS's schedule, doubling from a Pod's start up to
  hourly (podster-4yh). The host's mDNS query out each Pod veth came back to it
  as a loopback copy received on that veth, which the egress guard took for the
  Pod's traffic from the wrong address. The guard now passes the host's own
  loopback copies; a Pod can't make one.

### Dashboard and observability

- `gr8s dashboard` has a Network tab: a live map of the cluster's traffic,
  drawn from its flow events (podster-5hv). A node is a workload (a Pod
  resolved through its owners to its Deployment, StatefulSet, DaemonSet or
  Job), a Service, a Gateway, a cluster node, the LAN or the world; traffic a
  Gateway relays reads client → Gateway → backend. Edges carry their ports,
  rate, drops, HTTP errors and median latency over the last 1, 5 or 15
  minutes; picking one shows its counts and latest flows, with the policy that
  dropped a connection. Cards show the app's own favicon when it has a web UI,
  else a logo for recognised software, else an icon for its kind. A live
  layout keeps nodes where they are as traffic changes, and a flow layout lays
  traffic out left to right; a flow table follows the same filters. Its
  scripts, icons and font (Cytoscape.js, Simple Icons, Lucide, Inter) are
  embedded, pinned by version and checksum.
- The Network tab explains NetworkPolicy (podster-5hv.3): selecting an edge
  shows, for each connection behind it, which rule of which policy allows it
  each way, or which policies refused it and the smallest rule that would
  allow it, ready to copy. Cards of workloads a policy isolates carry a
  shield. The view (namespace, window, verdict, selection, flow table) is kept
  in the URL so it can be linked. A policy's name, and a selected workload,
  open that resource in the Headlamp tab.
- The Network tab shows `gr8s doctor` on the map (podster-5hv.4): it surveys
  the cluster every minute and marks the workloads a problem is about and the
  ones it holds up, with each problem's evidence and next step in their panels
  and every problem under Health.
- The Network tab links a Gateway edge to its traces (podster-krg.3): the edge
  lists its slowest recent requests, and a `DashboardTab` that shows traces
  (`spec.traces`, a path with `{traceId}` in it, such as Grafana Explore's for
  Tempo) opens each one. The dashboard page now also escapes every tab field it
  draws, a cluster's `DashboardTab` title among them.
- The Network view draws more than 8 World sites in a view as one Internet node, with
  one edge per workload and direction carrying their sum, and a scrollable list of
  the sites on its card (most dropped first, then busiest) that opens each one's
  connection. A browser in a gr8 sandbox reaches dozens of sites, which buried the
  view.
- Flow events name a peer outside the cluster by the DNS name a Pod looked up
  to reach it (`peerName`), as the node's DNS server saw it answered
  (podster-5hv.8), and the Network tab draws each such site as a node of its
  own: `grafana → secure.gravatar.com` instead of `grafana → world`.
- Gateway tracing with OpenTelemetry (podster-krg.1): an agent configured with
  OTel's standard environment variables (`OTEL_EXPORTER_OTLP_ENDPOINT` and the
  rest) records a SERVER span for each request its Gateway listeners answer,
  joining the client's W3C trace or starting one, hands the backend its span as
  the `traceparent`, and exports spans over OTLP/HTTP. Off unless configured.
- Flow events as OpenTelemetry log records (podster-krg.2): with
  `OTEL_LOGS_EXPORTER=otlp`, each agent sends its flow events -- connections,
  drops and why, Gateway requests with their trace ids -- over OTLP/HTTP to the
  logs endpoint, one record per event with OTel's network attributes.
- `gr8s dashboard` on a port a dashboard already serves says so -- "gr8s
  dashboard is already running at URL" -- and opens that one, instead of
  failing with `USOCKET:ADDRESS-IN-USE-ERROR`; a port another program holds is
  named as such, with `--port` to choose another. A running dashboard records
  its URL in a private file under `$XDG_RUNTIME_DIR/gr8s/`, removed when it exits.

#### Fixed

- A followed flow stream (the dashboard's Network tab, `gr8s doctor observe -f`) no
  longer loses a node for good when that node's stream ends, as when its agent
  restarts in a rolling upgrade: the node is asked again every 2 seconds, resuming
  after the last event delivered (podster-v7sj).
- The Network tab's side panel no longer redraws itself every two seconds. It
  flashed and lost its scroll position on each poll; it now changes only when
  what it shows has, keeps where you had scrolled, and wraps long names instead
  of scrolling sideways.
- `make native` in a fresh checkout embeds the Network tab's graph assets. The
  binary's build didn't depend on them, so it built without them and the tab
  had no graph; release builds, which fetch every asset first, were unaffected.
- The dashboard's Hubble tab draws a workload's replicas as one card. Each Pod
  had its own identity, so a Deployment of four showed as four identical cards;
  identities now follow a Pod's namespace and labels, leaving out the labels that
  tell replicas apart (`pod-template-hash` and the like), as Cilium's do
  (podster-u0e).
- `gr8s dashboard` no longer burns a CPU core after a watch ends. When the
  cluster ended a watch (a member restarting, say), the relay closed the
  browser's socket while its reader thread was still waiting on it, and that
  thread then polled the dead descriptor without pause, for as long as the
  dashboard ran. The dashboard's other relays (the multiplexer's watches and
  the REPL tab's tunnel) had the same race. A relay now only shuts a socket
  down to wake a reader, and closes it once the reader has finished
  (podster-gek).
- `gr8s doctor` no longer reports a finished Pod as not ready (podster-191). A
  Job's Pod that completed is not ready by design, but the readiness checks
  flagged it, so a cluster with CronJobs always had a problem to read past. The
  readiness checks now skip Succeeded and Failed Pods; a failed Pod keeps the
  findings about its exit.
- `gr8s doctor diagnose` and `impact`, and the MCP doctor tools, read the cluster
  with gr8s's own API client instead of running `kubectl`, so they work on a host
  without it, such as a control-plane member, where they defaulted to the
  member's own kubeconfig. Before, every kind came back "unknown" with no reason.
  A failed read now says why (the HTTP status and the server's message, or that
  it didn't answer), and the standalone `scripts/gr8s-doctor`, which still uses
  `kubectl`, says when it can't run it (podster-71m).
- `gr8s doctor` refuses a word that is neither a command nor a directory, and
  suggests the command meant: `gr8s doctor diagnosis` checked an empty
  `./diagnosis/` state directory, found the node's live routes stale, and
  advised a `--fix` that would have torn them down (podster-m6w).

### Gateway, certificates and networking

- A cert-manager `acme` issuer (podster-23v9.4): an Issuer or ClusterIssuer with
  `spec.acme` gets publicly trusted certificates from Let's Encrypt, or any RFC 8555
  server, validated over HTTP-01 through `http01.gatewayHTTPRoute` solvers. The
  controller keeps the account key in the `privateKeySecretRef` Secret (a
  ClusterIssuer's in `kube-system`), writes an `acme.cert-manager.io/v1` Challenge
  per pending authorization, and every node's Gateway listeners answer
  `/.well-known/acme-challenge/<token>` for it before route matching. The issued
  chain and RSA key land in the Certificate's `kubernetes.io/tls` Secret for an
  HTTPS listener, and renew like other issuers' certificates. Failed orders back
  off from 5 minutes, doubling to a day, and a server's `Retry-After` defers the
  next step. A listener answers a Challenge only where an HTTPRoute from the
  Certificate's namespace could attach for its host (hostname, `allowedRoutes`,
  the solver's `parentRefs`), and the issuer refuses authorizations for names the
  Certificate does not list, so a tenant cannot validate another's hostnames.
  Steps run off the reconcile pass with bounded requests over verified TLS. DNS-01,
  Ingress solvers and external account binding are rejected at admission.
  A Certificate's `renewBefore` must now be shorter than its `duration`, and one
  not shorter than the validity the issuer chose falls back to a third of it.
  On a port, only the listener that wins a Challenge's host may answer it, and
  only with the solver's `parentRefs`, which admission now requires. An ACME step
  stops writing once its control plane stops leading. Durations parse as Go
  writes them (`2160h0m0s`), and the `renewBefore` rule applies only when a
  Certificate's spec changes.
- A Pod can wait for its node to enforce its network policy with the readiness gate
  `gr8s.io/NetworkReady`, which the node reports. gr8 Pods use it, so a command no
  longer starts before its allowlist is in place (podster-ae08).

#### Fixed

- Pods can reach the LAN and the internet (podster-swq). gr8s masqueraded Pod
  traffic only to other nodes and the API, so a Pod's packets left with its
  private address and replies never came back. Each agent now masquerades its
  Pods' traffic leaving the cluster's Pod network, as other CNIs do;
  `--pod-masquerade off` keeps Pod addresses on networks that route them.
- A NetworkPolicy no longer cuts an idle connection after two hours. The policy
  guards admitted a TCP connection's replies for 2 hours after its last packet,
  exactly Linux's default `tcp_keepalive_time`, so an idle pooled connection's
  first keepalive arrived just too late, was dropped, and the connection died
  (seen with Postgres). Replies now stay admitted for 5 days, as conntrack keeps
  an established connection; the flow maps are LRU, so this costs no memory
  (podster-af3).
- NetworkPolicy no longer drops IPv6 neighbor discovery and MLD (podster-6cy).
  An isolated Pod's ICMPv6 (and MLD behind a hop-by-hop header) to or from a
  link-scope peer -- fe80::/10, ff02::/16 or the unspecified address -- passes
  as interface housekeeping, as Cilium always admits NDP; without it a
  dual-stack Pod's IPv6 could not resolve its neighbors. Other link-local
  traffic, such as mDNS, is still the policy's to allow.
- A new Pod is in a ClusterNetworkPolicy's subject from the snapshot that assigns it,
  not one after its address reaches the control plane, so its first connections are
  not decided without the policy (podster-ae08).
- A node no longer resolves a new Pod's policy with the labels of a deleted Pod whose
  address it reused (podster-ae08).
- A new Pod's first connections to Pods behind an ingress policy on other nodes
  are refused for much less time: about half a second, under TCP's first
  retransmission, rather than up to 7-11 seconds under load. The agent reports a
  Pod's new address at once instead of at its next 7-second status report, and
  the control plane sends it to the other nodes at once instead of on its next
  one-second pass (podster-auf).
- A proxied connection whose client closed first could leave the Gateway's L4 proxy or
  the node egress proxy waiting on the upstream forever: closing a socket another
  thread is receiving on neither wakes it nor tells the peer. Both sockets are now
  shut down first.
- A Gateway passes on each of a backend's `Set-Cookie` headers on its own line,
  as the Pod proxy already did. It joined them into one with commas, so a browser
  kept only the first cookie: an OIDC login that sets a verifier and a state
  cookie together lost the state and looped back to the login page (podster-qnr).
- A worker joined with `gr8s agent` now serves the kubelet's endpoints
  (`/stats/summary`, `/metrics/resource`, `/metrics/cadvisor`) on 10250, as a
  control-plane member's own node does; `--kubelet-port` moves them, and 0 turns
  them off. It gets its kubelet's certificates from the control plane over its
  node identity, through a new `IssueKubeletCredentials` node RPC, and admits the
  port through firewalld. Before, it ran without them, so the Node proxy answered
  "does not serve /stats/summary" for it, and Prometheus could not scrape it. An
  agent whose kubelet endpoint is off for want of certificates now says so
  (podster-b55).

### Control plane, nodes and Kubernetes compatibility

#### Fixed

- A control-plane member no longer exits when a checkpoint briefly blocks its store
  (podster-0hp0). The flow observer and the resource-metrics collector let the
  momentary "Application restore is blocking store access" error escape their
  threads, which ends the server: a lab follower exited five times in three days.
  Each now keeps its previous result and tries again.
- A control-plane member no longer goes down when the member it relays a node
  operation to is restarting (podster-2aum). Connecting to that peer, a refusal or
  a TLS handshake that timed out, escaped the relay's error handling and ended the
  whole process, so a rolling upgrade could take out the leader while the other
  member restarted. The route now fails over or reports the peer unreachable. An
  error in a routing thread fails its operation, not the server. A process that
  does end on an unhandled error now exits within 10 seconds, not after SBCL's
  60-second wait for its threads, so systemd restarts it promptly.
- `gr8s status` compares each control-plane member's own `/version` too, so a
  member without a Node (`serve --disable-agent`) on another release shows as
  skew (podster-gta).
- A Node's `Ready` condition carries its `lastTransitionTime`: when the node's
  ready lease began, or for a node that isn't ready, when it was last heard from.
  Headlamp works out a node's uptime from it, and showed "NaNy" (podster-zac).
- `/stats/summary` reports the node's filesystem (`node.fs`): the one under
  `/var/lib/kubelet`, which DiskPressure watches. Headlamp shows it as the node's
  ephemeral storage, and left that empty on every node (podster-b55).
- Every Burstable container got `oom_score_adj` 999, as if it requested no memory:
  the node's memory capacity was read as NIL (`/proc/meminfo`'s value was parsed
  twice), so the kubelet's scaling by memory request never applied.
- `kubectl exec` of a command that can't start says why, as Kubernetes does
  (podster-dcz): `executable file not found in $PATH`, not a bare "command
  terminated with exit code 1". The agent dropped the runtime's reason when a
  status had no exit code. This is what distroless images (no shell, no
  coreutils) hit: exec works in them, but only for programs they contain.
- `kubectl apply` of a Service whose ports changed works. A strategic merge patch
  to a Service was applied as a plain JSON merge patch, so the directives kubectl
  sends (`$setElementOrder/ports`, `{"$patch": "delete"}`) were rejected as
  unknown fields (422), and a patch naming one port replaced the whole list.
  Services now merge as upstream does, ports keyed by their port number
  (podster-0i0).
- The `kubernetes` Service carries the labels kube-apiserver gives it,
  `component: apiserver` and `provider: kubernetes` (podster-c6e), and a cluster
  whose Service lacks them gains them. Monitoring finds the API server by them:
  kube-prometheus-stack's apiserver ServiceMonitor found nothing, which led to
  scraping every node on 6443, agents that don't serve the API included.

### Removed

- `gr8s dashboard`'s Hubble tab, and the Hubble UI bundle it embedded: the
  Network tab replaces it. The Hubble API stays: `gr8s doctor observe --serve`
  still serves Hubble's Observer API for the `hubble` CLI.

## [v1.37.2-gr8s.8] — 2026-11-24

Ninth trial pre-release. `gr8s upgrade` rolls a cluster onto a signed release,
host by host: the voters one at a time, the leader last after handing its
leadership on, then the agents, with a quorum check before each step, a record
to resume from, and rollback. Releases are now published as signed OCI
artifacts for it to install from. A Gateway sends PROXY protocol v2 to TCP and
TLS route backends that ask for it, so they can see their clients' addresses.
Nodes report the release their own agent runs. Hosts on v1.37.2-gr8s.7 or older
move to this release once with `sudo gr8s upgrade self --to v1.37.2-gr8s.8`.

### Added

- `gr8s upgrade` rolls a cluster onto a signed gr8s release, host by host,
  through the cluster API (podster-igs). `plan` shows each host's step and
  refuses what isn't safe: a voter whose restart would leave too few votes for
  a quorum, a downgrade, a release with no package for a host's architecture.
  `apply` upgrades the voters one at a time, hands the leadership on before
  upgrading the leader, then the agents, and waits for each host to come back
  on the release; a node that is away is upgraded when it returns. Progress is
  kept in a `ClusterUpgrade`, so `apply` resumes, and `status` and `rollback`
  read it. `finalize` lets the cluster use a release's new formats once every
  voter runs it; a member too old for them refuses to start. A witness needn't
  run the release, and is left be. `self` upgrades one host as root, as one
  running a gr8s from before `gr8s upgrade`, `mirror` copies a release to another
  registry, and `publish` is what the release workflow pushes with.
- Releases are published as a signed OCI artifact,
  `ghcr.io/atgreen/gr8s-packages:<tag>`, holding the RPMs, DEBs and executables
  for each architecture and a `release.json` signed with the gr8s release key
  (Ed25519). A host installs only a package that release.json, under a key the
  gr8s it runs carries, vouches for.
- A TCPRoute, TLSRoute or GRPCRoute backend can learn the client's address. The
  gateway connects to the backend itself, so the backend saw the node as every
  client. A backend Service annotated `gr8s.io/proxy-protocol: v2` is now sent a
  PROXY protocol v2 header naming the client and the address it dialed, ahead of
  the client's first byte, so it can, for example, keep passthrough TLS and still
  record who connected. Other backends are unchanged (podster-0gz).

### Changed

- A Node reports the gr8s release and architecture its own agent runs, in
  `nodeInfo.kubeletVersion` and `nodeInfo.architecture`; they were the control
  plane's. A node whose agent is too old to report them shows
  `v0.0.0-unknown`, and `gr8s status` warns of it.
- `/version` names the platform's real architecture, and adds
  `gr8sFormatLevel`, the newest store format the member reads.

### Fixed

- A request relayed to a control-plane member that had restarted since the last
  one no longer fails once with "Broken pipe": a connection that fails under the
  frame is replaced and the frame sent again (podster-3ao).
- `gr8s dashboard` no longer exits on a flow of a protocol gr8s can't name,
  such as IGMP: its Hubble UI feed put the protocol's number where text goes,
  and nothing caught the error (podster-atf).

## [v1.37.2-gr8s.7] — 2026-11-23

Eighth trial pre-release. Container logs no longer stop the server: a log is
read a piece at a time, from where the request begins, and rotated as kubelet
rotates it. In v1.37.2-gr8s.6, `kubectl logs` on a 471 MB log exhausted a
member's heap. The dashboard's Agent tab starts its terminals at once instead
of after minutes, and its REPL tab reaches a member whose earlier debug session
was lost.

### Added

- Container logs are rotated, as kubelet rotates them: past 10 MiB a log is
  renamed with the time, the container starts a new file, and five files are
  kept, the one being written among them. The agent looks every 10 seconds.
  Before, a log grew without bound; one reached 471 MB in a day and a half
  (podster-xps).
- `gr8s skill` explains how to add a dashboard tab for one of the cluster's
  own apps with a `DashboardTab`, including where to get its CRD, which
  release packages don't carry (podster-032).

### Changed

- Reading a container's log no longer reads the whole file. The node sends it
  a piece at a time, as the client takes it, and begins where the request
  does: `tailLines` is found from the end of the file and `sinceSeconds` or
  `sinceTime` by bisecting it, and `limitBytes` stops the read. A followed log
  reads only what was written since. An older node, which sends the whole file,
  still works. Before, a log was read whole and copied several times, and a
  follow read it again every second (podster-0gf).

### Fixed

- `kubectl logs` on a large container log no longer stops the server. A
  request for a 471 MB log exhausted a member's 2 GiB heap, and the server
  exited (podster-0gf).
- The dashboard's REPL tab, and `gr8s debug icl --member`, can again reach a
  control-plane member whose earlier debug session was lost: a member now ends
  a session whose origin no longer holds it, after half a minute, instead of
  keeping its one debug session taken until it restarts. A member that refuses
  a session says why, as a 503 with the reason, instead of an HTTP 500
  (podster-bkm).
- Terminals in the dashboard's Agent tab start at once. Headlamp watches some
  resources over WebSockets of their own, which the dashboard passed to the
  cluster as plain watch requests that never answered; Chrome opens one
  WebSocket to a host at a time, so a terminal waited behind them for minutes.
  The dashboard now relays those watches itself, and answers its other
  WebSockets (Headlamp's exec, attach and log views, which never worked
  through it) with 501 at once (podster-c7r, podster-db5).
- The Agent tab's terminals echo what is typed: a shell's input showed nothing.
- A dashboard app tab keeps every cookie the app sets: the API proxy joined
  several `Set-Cookie` headers into one, and a browser keeps only the first,
  so Grafana's login didn't stick.
- A dashboard app tab no longer passes the browser's `Origin` on to the app,
  which sees another host behind the API proxy and refused it as cross-site
  (Grafana). The tab refuses a request whose `Origin` is another page's.
- The REPL tab says that it needs ICL 1.26.0 or later.
- The README and `gr8s skill` name the package the Slynk debug helpers are in,
  `GR8S.APISERVER`.

## [v1.37.2-gr8s.6] — 2026-11-23

Seventh trial pre-release. `gr8s dashboard` gains an Agent tab, running AI
coding agents in terminal tabs with the cluster's kubeconfig, and a REPL tab,
ICL's REPL inside a running gr8s process; and `gr8s mcp` gives AI agents
read-only tools for the cluster. It fixes `gr8s doctor diagnose`, which in
v1.37.2-gr8s.5 failed on every unhealthy Pod, app tabs that failed on a
request header gr8s didn't know, and the latency of operations relayed between
control-plane members.

### Added

- `gr8s dashboard` has an Agent tab: terminals running AI coding agents you
  have installed (Claude Code, Codex, Gemini CLI) or your shell, on your own
  machine with your own login, and with `KUBECONFIG` naming the dashboard's
  cluster. Nothing is deployed to the cluster. **+** starts an agent in a tab
  of its own; an agent keeps running when you switch tabs or reload the page,
  and ends when you close its tab or stop the dashboard. The gear defines
  agents of your own, a name and a command line that can name the gr8s guide,
  a `gr8s mcp` server config, the kubeconfig and gr8s; they are kept in
  `$XDG_CONFIG_HOME/gr8s/dashboard-agents.json`. A terminal opens, and agents
  are defined, only from the dashboard's own page. The terminal is xterm.js,
  embedded like the other frontends (podster-2ry, podster-9et).
- `gr8s mcp` serves an AI agent read-only Model Context Protocol tools on
  stdio: `gr8s_guide` (the guide `gr8s skill` prints, which its instructions
  say to read first), `doctor_diagnose`, `doctor_impact`, `observe_flows` and
  `cluster_status`, with the kubeconfig's credentials. The dashboard's Agent
  tab registers it for Claude Code and Codex, and starts them with the guide
  in their context (podster-j53).
- `gr8s dashboard` has a REPL tab: ICL's browser REPL inside a running
  control-plane member or node agent, through the same authenticated Slynk
  tunnel as `gr8s debug icl`, with ICL started on your machine on SBCL. It
  needs ICL 1.26.0 or later, whose `--embed-origin` lets the dashboard frame it.
  A session outlives the page; Disconnect ends it.

### Fixed

- `gr8s doctor diagnose` works again on the Pods it reads closely. In
  v1.37.2-gr8s.5 the image lacked the new image-pull rules' code, so every
  unhealthy Pod was reported as a diagnosis error and the report as
  incomplete.
- Operations relayed between control-plane members are no longer slowed by
  about 45ms a message. Their gRPC connections sent small writes under Nagle's
  algorithm, and a delayed ACK held each: an exec, a log stream, a proxied
  request or a REPL through a member other than the one holding the node's
  session answered in about 90ms instead of a few. Node and member channels
  now set TCP_NODELAY at both ends (podster-1wk).
- A dashboard app tab, such as Grafana's, no longer fails requests that carry
  a header gr8s doesn't know by name, such as `X-Grafana-Device-Id`.

## [v1.37.2-gr8s.5] — 2026-11-22

Sixth trial pre-release. Flow observability: every node reports dropped
traffic and new connections, which `gr8s doctor observe`, the stock `hubble`
CLI and a Hubble UI tab in `gr8s dashboard` read, and the dashboard gains a
tab for any app the cluster declares with a `DashboardTab`. `gr8s doctor
diagnose` names why an image would not pull. It also fixes nodes
flapping NotReady under a busy stream through a member that doesn't hold their
sessions, slow proxied requests through such a member, and pulls from quay.io.

### Added

- Flow events (podster-e9a). The endpoint guards report drops, with their
  reason, and every Pod's new connections, once each (`--flow-events drops`
  limits that to Pods a NetworkPolicy isolates), to one ring per node; the agent
  names each event's Pod and keeps the last 4,096. Nothing leaves the node
  until someone asks. `GET /apis/gr8s.io/v1/flows` (and per namespace, with
  `?watch=true`) merges every node's events and names the peer and, for a
  policy drop, the NetworkPolicies isolating the Pod. **Upgrading:** a Pod
  already running reports no flow events until it is recreated, unless its
  node runs the Service packet pipeline (docs/networking.md, "Flow events").
- `gr8s doctor observe` prints flow events, filtered by namespace, Pod, node
  or verdict, once or following. `gr8s doctor diagnose` reports a Pod's recent
  NetworkPolicy drops as a finding naming the isolating policies.
- `gr8s doctor observe --serve` serves Hubble's Observer gRPC API (`GetFlows`,
  `GetNodes`, `ServerStatus`, health) on `127.0.0.1:4245` from the flows API,
  so the stock `hubble` CLI works against gr8s, with Hubble's filters applied
  as Hubble applies them.
- `gr8s dashboard` opens one page with two tabs, Headlamp and Hubble UI, both
  embedded in the image and served on one loopback port under one unguessable
  session path. Hubble UI's backend is implemented in gr8s: the namespace
  list, service map and flow table. The page has a gr8s icon. It prints only
  its URL; `--verbose` logs every request and server error to stderr.
- `DashboardTab` (`dashboard.gr8s.io/v1`, cluster-scoped) adds a tab for one
  of the cluster's apps to every `gr8s dashboard`, proxied through the cluster
  API's `services/proxy` and served from a loopback origin of its own, behind a
  per-tab secret, away from the Headlamp proxy's credentials.
- L7 flows for Gateway traffic: each HTTP request the Gateway proxy answers is
  a flow with its method, host, path (never the query string), status,
  latency and route, shown by `doctor observe`, Hubble and Hubble UI.
- On foreign clusters, `gr8s net-agent` collects its node's flow events and
  serves them on loopback (`--flow-port`, default 4246). `doctor observe` and
  the dashboard's Hubble tab reach every agent through the cluster API's `pods/portforward`
  when the cluster doesn't serve the gr8s.io API, so a reader needs only
  Kubernetes RBAC and no node opens a port.

- `gr8s doctor diagnose` reports a failed image pull as one finding named by
  the error the kubelet reported: the node's gr8s image mirror, an untrusted
  registry certificate, a rate limit, refused credentials, a missing image, an
  unresolvable or unreachable registry. The back-off and the `Failed` Event
  are listed beneath it instead of standing as two findings with generic
  advice (podster-6id).

### Fixed

- An IPv4-only Pod's interface has IPv6 turned off, so the kernel's IPv6
  link-local traffic (router solicitations, MLD reports) is no longer dropped
  and counted as spoofed by its guard.
- Nodes no longer flap NotReady while a busy operation runs through a member
  that doesn't hold their sessions. The leader relayed each frame of an
  agent's output to the member that started the operation with an RPC, inside
  the loop that also reads that agent's heartbeats, and every node's frames
  waited on one link. Following flows through such a member delayed every
  node's heartbeats past their lease. Output for another member now waits in
  a queue of its own, sent by its own thread, and a node sends its flow events
  in batches (podster-8kl).
- Requests through the `pods/proxy` and `services/proxy` subresources, and
  webhook calls, are fast again on a member that doesn't hold the node's
  session. Since v1.37.2-gr8s.3 each write the API server made on a connection
  through an agent went to the node as its own message, and through another
  member each was a round trip: about 2.3 seconds per request, so a dashboard
  tab for an app like Grafana appeared blank for minutes. A connection now sends
  what it has gathered when it is flushed (podster-tjp).
- Pulls of images not yet on a node work again from registries that redirect
  blobs to a signed CDN URL, such as quay.io. Since v1.37.2-gr8s.3 the image
  mirror escaped such a URL's query a second time, the CDN refused it with
  403, and containerd saw the mirror answer 503 and retried without end
  (podster-dq2).

## [v1.37.2-gr8s.4] — 2026-11-22

Fifth trial pre-release, to fix image pulls on Fedora 44: since
v1.37.2-gr8s.3 they failed, because registry TLS verification found no
system CA bundle there.

### Fixed

- Pulls from public registries work on Fedora 44 again. Since
  v1.37.2-gr8s.3, the image mirror verifies registry TLS against the system
  roots, but its TLS library looked only in older bundle locations, found
  none there (the bundle is /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem),
  and refused every registry with "No trusted root
  certificates available". gr8s now names the distribution's bundle in
  `SSL_CERT_FILE` at startup when neither it nor `SSL_CERT_DIR` is set
  (podster-8ak).

## [v1.37.2-gr8s.3] — 2026-11-22

Fourth trial pre-release. Agents connect to the control plane, and the control
plane never connects to an agent: the API server now reaches webhooks,
aggregated APIs and the proxy subresources through each node's own session, so
no node needs a route from the control plane. The image mirror verifies
registry TLS, with per-registry and cluster-wide private CA trust.

### Added

- `--registry-ca HOST[=FILE]` on `gr8s serve` and `gr8s agent` (repeatable)
  verifies registry HOST against FILE's CAs instead of the system roots. A
  bare HOST trusts the cluster CA, for an in-cluster registry serving a
  cert-manager certificate from the cluster's `ca` issuer.
- Cluster-wide registry trust: a ClusterTrustBundle annotated
  `gr8s.io/registries: "HOST[:PORT], ..."` makes its CAs trusted for exactly
  those registries on every node, with no restart. Adding, rotating or
  deleting the bundle takes effect from the next node snapshot; nodes keep the
  last trust they received across restarts. A host also named by a node's
  `--registry-ca` trusts both (podster-b0c).
- A control plane with no route to Pod IPs reaches webhooks, aggregated API
  servers and the `pods/proxy`, `services/proxy` and `nodes/proxy`
  subresources through the agent on the endpoint's node, as Kubernetes's
  konnectivity agent does. The agent opens the connection, and its bytes travel
  over the agent's existing session, so no node needs to be reachable from the
  control plane. An agent connects only to its own Pods and its own address.
  `serve --pod-network-egress direct` restores direct dialing (podster-he2).

### Fixed

- The Gateway proxies WebSocket upgrades. A handshake used to reach the
  backend with its `Connection` and `Upgrade` headers stripped, so the
  backend answered 400. It now replays the handshake to the backend and,
  once the backend answers 101, relays the connection both ways, past the
  listener's 20-second read timeout. The rule's rewrite and header filters
  apply as on any request (podster-1fk).
- A Certificate's `ipAddresses`, `uris` and `emailAddresses` reach the issued
  leaf's subjectAltName. They used to be dropped while the Certificate still
  reported Ready. Admission checks each IP address as cert-manager does, and
  accepts any of these lists as the subject. The controller records the
  identity a Secret was issued for, so a changed spec reissues at once
  instead of at renewal, and a Secret issued before this fix reissues once
  (podster-upj).
- An NFS volume's directory is deleted only from a node its StorageClass's
  `allowedTopologies` admits. Cleanup used to pick any Ready node, so a node
  with no route to the NFS server could take the first attempt, fail, and log
  an error before another node succeeded (podster-hlc).
- `make generate-protocol` works again. The `ocicl.csv` refresh in
  v1.37.2-gr8s.2 dropped `clingon`, which the protocol generator needs
  (podster-1gx).

### Security

- The image mirror verifies every registry's TLS certificate. It used to
  accept any certificate, so anyone on the path could answer a pull with
  their own manifest for a tag. A registry must now present a certificate
  for its name from a CA in the system roots, or one trusted for it by a
  ClusterTrustBundle or `--registry-ca`.
  A blob redirect is verified against its own host's trust, and must stay
  on https (podster-sqb). **Upgrading:** pulls from a registry with a
  private or self-signed certificate fail with a TLS verification error
  until its CA is trusted: by a ClusterTrustBundle annotated
  `gr8s.io/registries`, which nodes honor once the leader runs this release,
  or by `--registry-ca` on each node, which also covers the rollout itself
  (docs/runtime.md, "Private registries and TLS trust").

## [v1.37.2-gr8s.2] — 2026-11-21

Third trial pre-release. A cluster doctor, miniwit as the witness of a
two-member control plane, and HA hardening from live operation: every member
shows the same `resourceVersion`s and Events, a leadership handover refuses no
write, and a witness stores the log sealed from its own host.

### Added

- `gr8s doctor diagnose [KIND/NAME]` reads a cluster through `kubectl` and
  says what is wrong and why. It links workloads to the Pods they own,
  Services to the Pods they select, and Pods to their Nodes, Secrets,
  ConfigMaps and claims, and reports each cause once, with the symptoms it
  explains beneath it, in the order to fix them. Each problem quotes its
  evidence (conditions, recent Events, the last lines a crashed container
  wrote) and suggests a next step. The report is styled for a terminal and
  plain text in a pipe; `--markdown` and `--json` write it for an issue or
  for tools. It only reads, and exits 0, 1 or 2 for no problems, problems
  or incomplete coverage. The rules are Prolog, compiled into the binary
  when it is built. See [Doctor](docs/doctor.md).
- `gr8s doctor impact KIND/NAME` says what would stop working if a node,
  workload, Secret, ConfigMap or claim went away, and where a drain would
  be stopped by a PodDisruptionBudget.
- `gr8s doctor host` times flushed writes in the state directory and names
  the filesystem when they are slow: every Raft commit waits for one, and a
  slow disk looks like a network fault. It also checks that the host's
  in-kernel NFS client is available, and describes how the host firewall
  admits the cluster ports.
- `gr8s member transfer-leadership NAME` hands the leadership to a named
  voter before the leader is restarted, so no election and no write waits
  on it. It waits until NAME leads (podster-f9u).
- `--dns-serve-zone ZONE` on `serve` and `agent` serves an external zone's
  Gateway hostnames authoritatively from each node's address, so one static
  forward replaces ExternalDNS. That listener refuses every name outside
  its zones (podster-iga).
- miniwit, a small Go Raft witness for a two-member control plane. It is
  pure Go, so it cross-compiles to a static binary for any platform Go
  targets, small enough for a home router such as pfSense, and renews its member certificate from a voter thirty days before it
  expires. See `miniwit/README.md`.
- `gr8s status` warns when an HA member is ready but stuck in an
  interrupted application restore, where store-backed work fails silently.

### Changed

- Release builds move `ghcr.io/atgreen/gr8s-net:latest` to the release's
  image as well as publishing its version tag.
- Dependencies are re-pinned: ironclad 20261114 (from 20240503) and a newer
  cl-cancel; unused pins are dropped.
- `gr8s doctor` on its own prints help. The host checks are
  `gr8s doctor host`; `gr8s doctor --state-directory DIR [--fix]` still runs
  them.
- A read that names no `resourceVersion` is confirmed with the leader, as
  Kubernetes does with a quorum read of etcd. A member cut off from the
  leader used to answer with state the cluster had moved past; it now
  answers 503 with `Retry-After`, and its `/readyz` fails (podster-gxi).
- A follower carries a write to the leader itself, as the client, instead
  of redirecting the client with a 307. A client no longer loses a request
  to its own timeout when the leader it was sent to has just stopped
  (podster-l8i).
- A request that arrives while a checkpoint has the store closed waits for
  it, up to twenty seconds, and is then answered 429 with `Retry-After`. It
  used to be answered 503, which Helm does not retry (podster-j76).
- A drain that waits more than one second names the requests it waits on;
  it used to wait five. The Raft clock thread reports each pass that runs
  half a second late, with which thread held the member lock, and every
  change of role, term or leader (podster-0tg).
- cl-raft prints a WAL record once instead of twice: appending a 518 kB
  entry falls from 155 ms to 23 ms, all of it under the member lock
  (podster-9wb). cl-safe-yaml reads a single-line JSON apply in linear time;
  large CRDs applied with server-side apply took 13 to 22 seconds each.
- `gr8s network explain` authenticates through `--kubeconfig` like the other
  operator commands, and `make kubeconfig` writes an `https://` URL.

### Fixed

- HA node sessions survive checkpoints. A checkpoint quiesces the store for a
  moment, and the leader took that for lost leadership: it closed every node's
  session and refused new ones until the checkpoint finished. Agent endpoint
  lists no longer include witnesses, which have no node listener, and a session
  dial gives up after ten seconds instead of the kernel's two minutes
  (podster-htq).
- Only the member that hears a node's heartbeats expires its lease, and only
  after listening for a whole lease period. Heartbeat renewals are not
  replicated, so a follower saw every ready node with a long-expired lease,
  marked it not ready, and that write overrode the leader's fresh record until
  the next heartbeat: nodes flapped NotReady every few seconds (podster-htq).
- A member that refuses a node session because it is not the leader now names
  the members that can admit it, and the agent goes there. An agent started
  with one `--server`, or a member's own agent started before the others
  joined, could not otherwise follow a leadership change. Every session hello
  also lists those members and the agent keeps the list on disk, so it finds
  another member when the one it was configured with is gone and can say
  nothing (podster-1t0).
- `metrics.k8s.io` requests and the HPA pass no longer wait on silent nodes.
  Node metrics are collected on their own thread and a reader waits two
  seconds at most before it is served the previous collection; a request used
  to hold its store lease for the per-node timeout times the number of silent
  nodes, stalling every checkpoint drain behind it (podster-9o6).
- `gr8s doctor --fix` removes a `gr8s-services` interface that another
  cluster left behind, which made `gr8s serve` exit with `service interface
  belongs to another cluster` after a rebuild in a wiped state directory.
  `gr8s-killall.sh` now ends the containers its shims started; they used to
  survive under init and hold their host ports (podster-mg4).
- A Pod spec field set to `null` is read as omitted, as Kubernetes reads it.
  A Deployment whose chart rendered `volumes: null` was accepted and then
  never got a Pod: `spec.volumes must be an array` (podster-crv).
- Workload reconciliation preserves typed Kubernetes and runtime failures until
  rendering status. Unexpected programming errors are logged at the controller
  boundary without being reported as ordinary replica failures, and other
  workloads continue reconciling (podster-kag).
- Keep HA node streams on the active publishing leader and reconnect them after
  demotion, preventing follower-owned agents from missing later Gateway routes.
  Fail queued operations if leadership changes during their handshake (podster-c28).
- CRD CEL admission shares one request-size bound across nested unbounded
  collections, matching Kubernetes cardinality accounting. This admits the
  upstream AlertmanagerConfig CRD without raising validation cost limits
  (podster-b85).
- HTTP probes accept `httpHeaders: null` as an absent optional list, including
  server-side applied DaemonSets such as node-exporter (podster-2zo).
- API and kubelet authentication accept case-insensitive Bearer scheme names.
  This supports the Python Kubernetes client's lowercase `bearer` header while
  retaining token validation and RBAC checks (podster-xnq).
- Restarting an HA control-plane member no longer risks a restart-loop: the
  committed-application recovery wait now extends the systemd start deadline
  while it runs (`sd_notify EXTEND_TIMEOUT_USEC`), and the packaged and
  installer-generated units set an explicit `TimeoutStartSec=120s` instead
  of inheriting the host's `DefaultTimeoutStartSec` (45s on some hosts).
  Previously a member restarted into recovery — which must wait for the
  leader's dead-peer detection to drop its prior session (~15s) before it
  can catch up — could overrun a 45s start timeout and, with `Restart=always`,
  re-enter the same too-short window repeatedly without ever finishing. The
  recovery wait is deliberately unbounded (an operator ends a permanently
  lost quorum with `--cluster-reset`), so it now tells systemd it is still
  making progress rather than being killed as a hung start (podster-lmm).
- Every HA member gives an object the same `resourceVersion`. Each member
  used to count revisions for itself, so a client that read through a
  follower and then updated was refused as a conflict. Revisions are now
  taken only when a committed write is applied, and a version a member has
  not reached is answered 504. Members that already differ compare what
  they hold at one place in the log and renumber until they agree, and a
  restart or a stopped member coming back no longer sets them apart again
  (podster-gts, podster-b5d, podster-69p, podster-eb0, podster-lgi).
- Every HA member shows the same Events. An Event was stored only on the
  member it was written to, so `kubectl get events` through a follower
  showed none of a node's. A kubelet publishes a repeating Event at once
  for its first ten occurrences and once a minute after that (podster-xm5).
- A leadership handover refuses no write. Under write load each handover
  used to fail one or two (podster-f9u).
- The `kubernetes` Service leads to every member that serves the API and is
  heard from, not only to the founding member. Pods lost the API whenever
  the founder stopped (podster-bn8).
- A wiped member rejoining a busy cluster becomes a voter, and a joiner
  that waits for recovery says why every thirty seconds; that report had
  never printed. A snapshot transfer that keeps failing is logged instead
  of retried in silence (podster-kiw).
- A member whose store stays closed for a restore with no leader for three
  minutes restarts itself, the manual fix for that wedge (podster-7l9).
- A voter paused with SIGSTOP during a TLS handshake no longer exits with
  `DEADLINE-TIMEOUT` when it resumes (podster-fao).
- A checkpoint no longer ends a watch with 410 Expired, and no watch, log
  follow, exec, attach, port-forward or proxy holds its store lease while it
  writes to its client. One slow client or one `kubectl logs -f` used to
  stall every checkpoint, failing writes for up to 30 seconds. A log follow
  now ends when its client goes (podster-bbv, podster-0o5).
- A valid token is not answered 401 while a checkpoint has the store
  closed; kube-state-metrics crash-looped on that (podster-j76).
- A webhook that exceeds its timeout is reported with one message, and a
  finished HTTPS request no longer waits out its deadline (cl-cancel).
- HTTPRoutes on a gr8s Gateway get `status`, with `Accepted` and
  `ResolvedRefs`; tools reported every route as having no controller.
- The Gateway forwards the client's `Authorization` header to the backend.
  Backends that authenticate the caller, such as S3 SigV4, refused every
  request through it (podster-8lq).
- Secrets accept the `type` field selector. The Prometheus operator's
  Secret informer never synced without it (podster-rml).
- The kubelet serving certificate covers every local IPv4 address, the
  node's InternalIP included, and the kubelet reviews its callers through
  the local API server, following an HA leader redirect. Prometheus scrapes
  and `kubectl` proxies to non-founding nodes failed TLS or timed out
  (podster-6ls, podster-pxb).
- A Pod can reach a service bound to another node's host address, such as
  node-exporter or the kubelet. gr8s now SNATs that traffic in its own nft
  table on every node, with or without firewalld (podster-v7c).
- A reboot that reports a few kB less memory no longer stops the node agent
  with `Resource policies or topology changed with live reservations`.

### Security

- An HA witness stores the log sealed with AES-256-GCM under a key only
  voters hold, so Secret contents and signing keys no longer sit in
  plaintext on the less-trusted witness host. A witness certificate can no
  longer propose writes or relay operations such as exec through a voter
  (podster-00c, podster-106).

## [v1.37.2-gr8s.1] — 2026-11-17

Second trial pre-release. Hardening from live multi-node HA operation on a
roaming WireGuard cluster, plus Kubernetes-native Pod failure reporting.

### Fixed

- Follower writes no longer break on a roaming cluster: the control-plane
  API is advertised on the node's own cluster interface. The advertise
  address now considers `--node-listen` (the WireGuard address chosen for
  roaming) before scanning the host's first non-loopback IPv4, which
  returned whatever LAN address came first and stranded every follower's
  redirect — and the dashboard's auth probe — on an address unreachable
  once the node roamed off that network (podster-1ig). The advertised API
  URL is also no longer pinned as consensus identity: only the member id
  and Raft endpoint are, so a member that moves can restart with its new
  address instead of being refused and forced to re-found, and the leader
  re-advertises its current URL to the cluster so followers redirect there.
- `gr8s dashboard` (and any client probing permissions against a
  follower) no longer fails with "Error Authenticating": the Headlamp
  login check POSTs a `SelfSubjectRulesReview`, which — being a POST —
  was redirected to the Raft leader like a write. Authorization and token
  reviews are read-only evaluations every member can answer from its
  replicated RBAC, so they are now served locally instead of redirected.

- Dead peers are detected in seconds, not minutes: every node and member
  channel now sets `TCP_USER_TIMEOUT` (15s) and keep-alive probes, so a
  suspended or vanished peer surfaces as a connection error within
  ~15 seconds instead of waiting out the kernel's retransmission
  patience — after a laptop resume, the agent previously wrote
  heartbeats into a dead session for 2m22s while its node sat NotReady.
  Session-stall reports also stopped dumping unbounded structure
  graphs into the journal.

- Workloads survive control-plane restarts and upgrades: the packaged
  and installer-generated systemd units use `KillMode=process` with
  `Delegate=yes` (k3s parity), so stopping `gr8s-server` kills only the
  gr8s process — managed containerd and the container shims survive, and
  the restarted gr8s reconnects and re-adopts the running containers.
  Previously every service restart SIGKILLed the shims (they live in the
  unit's cgroup), restarting every pod on the node. Verified live: the
  same container process survived a full `systemctl restart`.
  `gr8s-killall.sh` remains the way to stop workloads too.
- Replica readiness beliefs can no longer poison node-delta replication
  (follow-up to the lease-clock fix): the replicated-node conflict check
  also ignores `ready` and `runtimeDownMessage`, which every member's
  expiry monitor flips locally at its own pace. A replica that once
  marked a node NotReady used to skip every later heartbeat delta
  forever — even one freshly rebuilt from the leader's snapshot
  re-forked within seconds. A committed heartbeat now heals the
  skipping replica's belief instead.

- `gr8s status` and `gr8s member` now work against kubeconfigs with inline
  certificate data (`certificate-authority-data` and friends) — which
  `gr8s kubeconfig` itself emits. The CLI previously failed TLS
  verification with UNKNOWN-CA unless credentials were file paths; the
  inline data is now materialized into private temporary files for the
  duration of the call, as the slynk tunnel already did.
- A stuck API request can no longer turn HA checkpointing into a standing
  outage: when the pre-checkpoint drain times out, the journal now names
  each request still holding an access lease (method, path, age), the
  compaction worker backs off exponentially (60s doubling to a 600s cap)
  instead of immediately re-entering another 30-second drain window, and
  the Slynk debug tunnel no longer takes a store lease — so it stays
  usable precisely when the store is wedged.
- Refusals that cross the wire now carry and log their reasons
  (podster-ddc): a node-session handshake answered with a protocol-error
  reports the peer's own explanation instead of a bare
  ":PROTOCOL-ERROR"; a refused Raft admission names its reason in the
  leader's journal and in the JoinResponse (new `reason` field), and the
  joiner's failure message repeats it.
- HA replicas can no longer fork over the node lease clock (podster-uvs):
  the replicated-node conflict check now ignores `lastHeartbeat`,
  `leaseDeadline` and `readySince`, which renew every few seconds on the
  session-owning member — including them gave a write racing a heartbeat
  member-dependent verdicts, so some replicas silently skipped a
  committed delta, diverged, and then conflicted on every later delta
  from the forked side (observed live as a leader marking the author
  NotReady while its handshakes were refused once a second). A member
  that does skip a genuinely conflicting committed delta now says so in
  its journal instead of staying silent.
- `gr8s doctor` now preflights the host firewall against the member's
  recorded HA endpoint: it maps the member address to its interface and
  firewalld zone and FAILs with the exact `firewall-cmd` repair when the
  raft/node/API ports are dropped — the silent join-stall we hit when a
  WireGuard interface sat in no zone. `serve` also admits the raft port
  through firewalld alongside the node and API ports.
- A joining member's catch-up is now observable (podster-84o): the
  recovery-wait journal line reports snapshot-transfer progress (bytes
  received, time since the last chunk), and an admitted learner that has
  received nothing says so explicitly with a pointer at `gr8s doctor`'s
  firewall check — previously a healthy transfer and a firewalled stall
  logged identically. `gr8s member list` no longer presents healthy
  peers as ghosts when queried on a follower: contact is reported as
  `unknown` off-leader (followers rarely message each other), with a
  note naming the leader to query.

- HA control-plane shutdown now always completes: stopping a Raft member
  bounds every worker-thread join under one deadline (10s), abandoning a
  thread that will not exit with a warning instead of hanging until
  systemd kills the process — previously an unreachable peer during a
  membership change could wedge `systemctl stop` forever.

- Pod failures now say why, in the status fields and Events `kubectl`
  already shows and worded as a kubelet words them. A missing ConfigMap
  or Secret volume — whose 404 used to escape every handler and surface
  only in the node log — now waits in `ContainerCreating` with a
  `FailedMount` Event (`configmap "x" not found`), as do other volume
  set-up failures; `CrashLoopBackOff` reports its back-off time with a
  `BackOff` Event; a failing pull is `ErrImagePull` then
  `ImagePullBackOff` (and `ErrImageNeverPull` under `imagePullPolicy:
  Never`); a container the runtime refuses to create is
  `CreateContainerError` instead of failing the whole Pod sync as
  `RuntimeError`; and an eviction raises an `Evicted` Event. The
  control-plane node-Event allowlist no longer drops `BackOff`,
  `FailedToRetrieveImagePullSecret` or `RestartingAllContainers`.

### Changed

- `gr8s skill` gains an HA troubleshooting playbook distilled from live
  incident experience: membership-first orientation, the journal lines
  that explain refusals and what each means, the member-failure decision
  tree (remove vs `--cluster-reset`), the wipe-and-rejoin checklist, and
  per-member replica forensics.

- The dashboard is no longer optional: `make native` requires the
  embedded Headlamp frontend, which is now extracted automatically from
  the digest-pinned upstream container image (podman/docker, no Node.js)
  — previously a source build without a manual asset step silently
  shipped no dashboard. Release builds use the same pinned image instead
  of an npm build from a Headlamp checkout;
  `make dashboard-assets-from-source` remains for hacking on Headlamp.

- `gr8s doctor` gains `--fix`: pod-pool route overlaps caused by a killed
  instance's leftovers (stale `gr8s-vxlan`/`gr8s-gateway`/`gr8s-services`
  links, orphan pod veths) are deleted when the link is provably
  gr8s-owned, instead of crash-looping the next startup. The startup
  refusal now names the offending interface and points at the fix.
- The packaged and installer-generated systemd services report readiness
  (`Type=notify`): `active` now means the API or node is serving, not
  merely that the process started, and repeated startup failures stop in
  `failed` after five attempts instead of restarting forever. The RPM/DEB
  config files pin `--state-directory` to `/var/lib/gr8s/server` and
  `/var/lib/gr8s/agent` rather than inheriting root's XDG default.
- Gateway reconciliation reuses unchanged routing and discovery data and wakes
  promptly for committed updates, reducing repeated work as route counts grow.
- Foreign-cluster Gateways isolate listeners, routes, and TLS material even when
  they share ports and hostnames. Gateway HTTP handling now covers hostname
  intersection, listener admission, backend and certificate ReferenceGrants,
  and invalid-reference status; the recorded candidate passed all 36 Gateway
  API v1.6.3 HTTP core conformance tests.
- `gr8s serve` joins a control-plane cluster with the same flags as
  `gr8s agent` and `gr8s witness`: `--join HOST:PORT`, `--token`, and
  `--ca-pin`. The token is bound to `--node-name`, which also names the Raft
  member unless `--raft-id` is given. `--raft-join`, `--raft-token`,
  `--raft-ca-pin`, and `--raft-node-name` are removed.

### Added

- `gr8s serve --mtu N`: the Pod interface MTU handed to every node
  (default unchanged: 1450, or 1420 for the wireguard backend). Needed
  when the node underlay is itself a tunnel — over a WireGuard underlay
  (MTU 1420), the default overlay frames overflow and fragment; `--mtu
  1370` leaves room for the vxlan overhead.
- `gr8s member`: operator-facing HA membership. `list` shows every durable
  control-plane member with role, address, leadership and contact state —
  a voter never heard from is flagged as a ghost — and `remove NAME`
  proposes dropping a member through the leader (it commits once the
  remaining voters agree). Backed by
  `GET/DELETE /apis/gr8s.io/v1/controlplanemembers`.
- `gr8s serve --cluster-reset`: the escape hatch for an HA cluster whose
  voting majority is permanently gone. It rewrites the durable membership
  to the surviving member alone — committed application entries and the
  snapshot baseline are preserved, membership changes are neutralized so
  replay cannot resurrect the lost configuration — and continues serving
  as the sole voter. While recovery waits for a quorum, the journal now
  says why: the quorum arithmetic, each member, and which peers have not
  been heard from. See
  [disaster recovery](docs/backup-restore.md#disaster-recovery-a-quorum-lost-forever).
- `gr8s status`: one screen of cluster health from anywhere a kubeconfig
  reaches — API readiness, nodes, workload exceptions, Services without
  endpoints, storage, version skew, and deduplicated recent Warning
  events, each warn/fail line naming the next command to run. `--output
  json` for agents; exit 0/1/2 for healthy/warnings/failures.
- `gr8s backup` (`keygen`, `save`, `verify`) and `gr8s restore`: offline
  operator backup of a control-plane state directory — cluster identity,
  keys, and the Raft store — into one encrypted, authenticated bundle,
  and verify-then-publish restore into a fresh state directory
  ([guide](docs/backup-restore.md)).
- RPM and DEB packages for amd64 and arm64, attached to each release. They
  install `/usr/bin/gr8s`, `gr8s-killall.sh`, and disabled `gr8s-server` /
  `gr8s-agent` systemd units configured through `/etc/gr8s/*.env`. A tag
  `v<k8s>-gr8s.<n>` maps to package version `<k8s>+gr8s.<n>` with packaging
  revision 1 in both formats.

- Failure and pressure metrics: `/metrics` exports
  `gr8s_endpoint_policy_drops_total` (the NetworkPolicy drop counter the
  guards kept but never published; inbound policy drops now also count in
  `dropped_packets`, as outbound ones always did), and
  `/metrics/cadvisor` adds `container_oom_events_total` and the PSI
  pressure-stall series. Node pressure conditions now carry the kubelet's
  own messages.

- ListenerSet support for foreign-cluster Gateways, with stable and experimental
  API discovery, explicit namespace admission, shared-port HTTPS certificates
  selected by SNI, isolated HTTP routing, incremental updates, and installed-state
  status. See the [setup and design notes](docs/design-listenersets.md).
  Small VM acceptance covers both APIs; full-scale benchmarking is deferred.

## [v1.37.2-gr8s.0] — 2026-11-15

Initial release, marked pre-release as a trial.

gr8s arrives as a single-binary, Kubernetes-compatible cluster — control
plane (`gr8s serve`), worker agent, HA quorum witness, Raft datastore, and
embedded containerd/runc — that passed 100% of the upstream Kubernetes
v1.37 `certified-conformance` suite (462/462) in a recorded two-node run
([evidence](docs/CONFORMANCE.md)). The same binary provides network
services to clusters gr8s did not create: `gr8s net-agent` with
independently selectable features — `cni` (Pod networking, IPAM, VXLAN or
encrypted WireGuard overlay, eBPF NetworkPolicy, hostPort), `service-lb`
(an eBPF kube-proxy replacement), and `gateway` (Gateway API and Ingress)
— packaged as the `gr8s-net` Helm chart (0.2.0) and the
`ghcr.io/atgreen/gr8s-net` container image.

Running clusters are debuggable live through `gr8s debug slynk`
(authenticated Slynk tunnel), `gr8s debug icl` (ICL's browser IDE on a
node's live image), and `gr8s debug trace` (selector-scoped kernel tracing
in a bpftrace-compatible language, JIT-compiled to eBPF by Whistler), and
explorable through the integrated Headlamp dashboard (`gr8s dashboard`).
Internal TLS 1.3 is pure Lisp with hybrid X25519MLKEM768 key exchange; no
OpenSSL. Release artifacts cover Linux amd64 and arm64: binaries with
checksums, tarballs carrying the installer and lifecycle scripts, and
CycloneDX and SPDX SBOMs for the Lisp dependencies.

[Unreleased]: https://github.com/atgreen/gr8s/compare/v1.38.0-gr8s.3...HEAD
[v1.38.0-gr8s.3]: https://github.com/atgreen/gr8s/compare/v1.38.0-gr8s.2...v1.38.0-gr8s.3
[v1.38.0-gr8s.2]: https://github.com/atgreen/gr8s/compare/v1.38.0-gr8s.1...v1.38.0-gr8s.2
[v1.38.0-gr8s.1]: https://github.com/atgreen/gr8s/compare/v1.38.0-gr8s.0...v1.38.0-gr8s.1
[v1.38.0-gr8s.0]: https://github.com/atgreen/gr8s/compare/v1.37.2-gr8s.34...v1.38.0-gr8s.0
[v1.37.2-gr8s.34]: https://github.com/atgreen/gr8s/compare/v1.37.2-gr8s.33...v1.37.2-gr8s.34
[v1.37.2-gr8s.33]: https://github.com/atgreen/gr8s/compare/v1.37.2-gr8s.32...v1.37.2-gr8s.33
[v1.37.2-gr8s.32]: https://github.com/atgreen/gr8s/compare/v1.37.2-gr8s.31...v1.37.2-gr8s.32
[v1.37.2-gr8s.31]: https://github.com/atgreen/gr8s/compare/v1.37.2-gr8s.30...v1.37.2-gr8s.31
[v1.37.2-gr8s.30]: https://github.com/atgreen/gr8s/compare/v1.37.2-gr8s.29...v1.37.2-gr8s.30
[v1.37.2-gr8s.29]: https://github.com/atgreen/gr8s/compare/v1.37.2-gr8s.28...v1.37.2-gr8s.29
[v1.37.2-gr8s.28]: https://github.com/atgreen/gr8s/compare/v1.37.2-gr8s.27...v1.37.2-gr8s.28
[v1.37.2-gr8s.27]: https://github.com/atgreen/gr8s/compare/v1.37.2-gr8s.26...v1.37.2-gr8s.27
[v1.37.2-gr8s.26]: https://github.com/atgreen/gr8s/compare/v1.37.2-gr8s.25...v1.37.2-gr8s.26
[v1.37.2-gr8s.25]: https://github.com/atgreen/gr8s/compare/v1.37.2-gr8s.24...v1.37.2-gr8s.25
[v1.37.2-gr8s.24]: https://github.com/atgreen/gr8s/compare/v1.37.2-gr8s.23...v1.37.2-gr8s.24
[v1.37.2-gr8s.23]: https://github.com/atgreen/gr8s/compare/v1.37.2-gr8s.22...v1.37.2-gr8s.23
[v1.37.2-gr8s.22]: https://github.com/atgreen/gr8s/compare/v1.37.2-gr8s.21...v1.37.2-gr8s.22
[v1.37.2-gr8s.21]: https://github.com/atgreen/gr8s/compare/v1.37.2-gr8s.20...v1.37.2-gr8s.21
[v1.37.2-gr8s.20]: https://github.com/atgreen/gr8s/compare/v1.37.2-gr8s.19...v1.37.2-gr8s.20
[v1.37.2-gr8s.19]: https://github.com/atgreen/gr8s/compare/v1.37.2-gr8s.18...v1.37.2-gr8s.19
[v1.37.2-gr8s.18]: https://github.com/atgreen/gr8s/compare/v1.37.2-gr8s.17...v1.37.2-gr8s.18
[v1.37.2-gr8s.17]: https://github.com/atgreen/gr8s/compare/v1.37.2-gr8s.16...v1.37.2-gr8s.17
[v1.37.2-gr8s.16]: https://github.com/atgreen/gr8s/compare/v1.37.2-gr8s.15...v1.37.2-gr8s.16
[v1.37.2-gr8s.15]: https://github.com/atgreen/gr8s/compare/v1.37.2-gr8s.14...v1.37.2-gr8s.15
[v1.37.2-gr8s.14]: https://github.com/atgreen/gr8s/compare/v1.37.2-gr8s.13...v1.37.2-gr8s.14
[v1.37.2-gr8s.13]: https://github.com/atgreen/gr8s/compare/v1.37.2-gr8s.12...v1.37.2-gr8s.13
[v1.37.2-gr8s.12]: https://github.com/atgreen/gr8s/compare/v1.37.2-gr8s.11...v1.37.2-gr8s.12
[v1.37.2-gr8s.11]: https://github.com/atgreen/gr8s/compare/v1.37.2-gr8s.10...v1.37.2-gr8s.11
[v1.37.2-gr8s.10]: https://github.com/atgreen/gr8s/compare/v1.37.2-gr8s.9...v1.37.2-gr8s.10
[v1.37.2-gr8s.9]: https://github.com/atgreen/gr8s/compare/v1.37.2-gr8s.8...v1.37.2-gr8s.9
[v1.37.2-gr8s.8]: https://github.com/atgreen/gr8s/compare/v1.37.2-gr8s.7...v1.37.2-gr8s.8
[v1.37.2-gr8s.7]: https://github.com/atgreen/gr8s/compare/v1.37.2-gr8s.6...v1.37.2-gr8s.7
[v1.37.2-gr8s.6]: https://github.com/atgreen/gr8s/compare/v1.37.2-gr8s.5...v1.37.2-gr8s.6
[v1.37.2-gr8s.5]: https://github.com/atgreen/gr8s/compare/v1.37.2-gr8s.4...v1.37.2-gr8s.5
[v1.37.2-gr8s.4]: https://github.com/atgreen/gr8s/compare/v1.37.2-gr8s.3...v1.37.2-gr8s.4
[v1.37.2-gr8s.3]: https://github.com/atgreen/gr8s/compare/v1.37.2-gr8s.2...v1.37.2-gr8s.3
[v1.37.2-gr8s.2]: https://github.com/atgreen/gr8s/compare/v1.37.2-gr8s.1...v1.37.2-gr8s.2
[v1.37.2-gr8s.1]: https://github.com/atgreen/gr8s/compare/v1.37.2-gr8s.0...v1.37.2-gr8s.1
[v1.37.2-gr8s.0]: https://github.com/atgreen/gr8s/releases/tag/v1.37.2-gr8s.0
