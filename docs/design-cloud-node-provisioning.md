# Dynamic node provisioning in public clouds

> **Status:** prerequisites and the bootstrap provider implemented (C1 to C11b,
> 2026-12-03); not yet run against real Cluster API or a cloud. How to use it:
> [cloud workers with Cluster API](cluster-api.md).

## Goal

A gr8s cluster in AWS, Azure or GCP adds worker machines when it needs them and
removes them when it doesn't, with no one running `install.sh` by hand. Users
describe pools of workers with Cluster API's `MachineDeployment`, and
cluster-autoscaler scales those pools.

## Decision: Cluster API for infrastructure, our own bootstrap

gr8s uses [Cluster API](https://cluster-api.sigs.k8s.io/) (CAPI), but not all of it:

- **Infrastructure providers come from upstream:** CAPA (AWS), CAPZ (Azure) and
  CAPG (GCP) create and delete the instances. They already handle each cloud's
  request signing, instance lifecycle, quotas and spot capacity, which we don't
  want to rebuild in Lisp.
- **The bootstrap provider is gr8s's own.** CAPI's kubeadm bootstrap provider
  writes a `kubeadm join`. gr8s nodes join differently: a `gr8s agent`
  enrolls over gRPC with a single-use join token bound to its node name
  (see [multi-node design](multi-node-design.md#enrollment-and-identity)).
- **Control-plane machines stay outside CAPI.** gr8s's control plane is Raft
  voters and witnesses, not kubeadm. Adding and removing voters is riskier than
  adding workers, and needs its own design (phase 4).
- **Autoscaling uses cluster-autoscaler** with its `clusterapi` provider.
  Karpenter is out of scope: it's tied to specific clouds, and it assumes
  kubelet and cloud-controller behaviour that gr8s replaces.

Alternative considered: a native `NodePool` controller with one cloud driver per
provider. It keeps gr8s to a single binary with no management cluster, but we'd
have to maintain a cloud API client for every provider. We may still add one
native driver later for a simple REST cloud, for small installations.

## Where things run

The management cluster is normally **the gr8s cluster itself**. Install the
first server by hand, run `clusterctl init` against it with the infrastructure
provider you want, and from then on the cluster manages its own workers. CAPI
core and the infrastructure provider run as ordinary Deployments on it.

The gr8s bootstrap provider is **built into `gr8s serve`**, not shipped as a
separate controller:

- The server registers the `GR8sConfig` and `GR8sConfigTemplate` CRDs
  (`bootstrap.cluster.x-k8s.io`) and runs their controller on the Raft leader.
- It issues join tokens in-process with `create-join-token`
  (`src/security/pki.lisp`), so the token API doesn't need to exist yet and no
  extra image is needed.
- The cost is that it only works when the cluster manages itself. A separate
  management cluster would need the provider moved out into a Go controller
  that requests tokens through an API ([later](#later)).

## What the bootstrap provider does

It turns each `GR8sConfig` into a Secret holding cloud-init user data for one
machine. Nothing else.

1. **Watch.** A Machine's `spec.bootstrap.configRef` names a `GR8sConfig`, which
   a `MachineDeployment` stamps out from a `GR8sConfigTemplate`.
2. **Name the node.** The node name is the **Machine name**. The cloud
   hostname isn't known until the instance exists, but the token must be bound
   to a node name before that. Using the Machine name is safe because CAPI
   matches Machines to Nodes by `providerID`, not by name.
3. **Issue a token** for that node name: single-use and short-lived.
4. **Write the cloud-init.** It writes the server addresses and the CA
   fingerprint pin, writes the token to a mode-0600 file, downloads the gr8s
   binary at a pinned version and checks its checksum, then installs the
   systemd agent with `--node-name`. The agent reads its `providerID` from the
   instance metadata service at boot, in each provider's format
   (`aws:///<zone>/<instance-id>` for AWS, for example), because it isn't known
   when the cloud-init is written.
5. **Publish.** It stores the user data in a Secret and sets
   `status.dataSecretName` and `ready`. The infrastructure provider waits for
   that, then launches the instance with the Secret as user data.
6. **Maintain.** While the machine hasn't joined (slow boot, no capacity), it
   extends the token's expiry, as CAPI's kubeadm provider extends its bootstrap
   token: the machine may already have booted with it, so it is never replaced
   (C11b). When a Machine's `GR8sConfig` is deleted, it revokes the token if unused.

*As built (C9):* the resources follow Cluster API's v1beta2 bootstrap contract
(`docs/book/src/developer/providers/contracts/bootstrap-config.md` in cluster-api):
namespaced `gr8sconfigs` and `gr8sconfigtemplates` in `bootstrap.cluster.x-k8s.io`,
served at `v1alpha1` with a status subresource and labelled
`cluster.x-k8s.io/v1beta2: v1alpha1`, and a ClusterRole labelled
`cluster.x-k8s.io/aggregate-to-manager`. `serve --cluster-api-bootstrap` creates
them when a leader starts. The contract also asks for a sentinel file
(`/run/cluster-api/bootstrap-success.complete`, C10) and for worker Nodes tainted
`node.cluster.x-k8s.io/uninitialized:NoSchedule` at creation (C9b).

*As built (C10):* a `GR8sConfig`'s spec:

| Field | Meaning |
|---|---|
| `version` | The gr8s release to install, such as `v1.37.2-gr8s.1` (required) |
| `sha256` | Per architecture (`amd64`, `arm64`), the SHA-256 of that release's tarball (required) |
| `releaseBase` | Where releases are downloaded from, `https` only (default GitHub releases) |
| `cloudProvider` | `external` for a cloud controller manager (C7b) |
| `registerWithTaints` | Taints for the Node's first registration (default `node.cluster.x-k8s.io/uninitialized:NoSchedule`; `[]` for none) |
| `agentArgs` | More `gr8s agent` arguments; `--token` and `--token-file` are refused |

The data is cloud-config written as JSON. It writes the token to a 0600 file and
runs a script that downloads the one tarball for the machine's architecture,
checks its SHA-256, runs the `install.sh` in it on the binary beside it
(`INSTALL_GR8S_TOKEN_FILE`, `--provider-id auto`), and, once install.sh has seen
the agent stay up, creates the sentinel file. Every value reaching the shell is
checked against a narrow character set and single-quoted.

It doesn't create or delete instances (the infrastructure provider does), and
it doesn't drain or delete Nodes, match Nodes to Machines, or run health checks
(CAPI core does those).

**Token exposure.** Anyone allowed to read instance attributes in the cloud
(`ec2:DescribeInstanceAttribute` and its equivalents) can read user data. The
token in it is single-use, bound to one node name, and short-lived, so a reader
can enroll at most that one node, and only before the real machine does.

## Prerequisites in gr8s

These would block CAPI, cluster-autoscaler and any native controller alike.

1. **Deleting a Node through the API.** `delete-node-response`
   (`src/resources/node-taints.lisp`) refuses, with 409, to delete any node an
   agent registered. CAPI and cluster-autoscaler both delete the Node when a
   machine goes away. Deleting a Node must revoke its certificate serial,
   release its Pod CIDR and node id, remove its dataplane topology (VXLAN
   peers, WireGuard keys), and stop an agent session that is still connected.
2. **`spec.providerID`.** The agent takes `--provider-id`, or reads it from the
   instance metadata service, and reports it when it registers. The Node object
   serves it. This is part of the KEP-2395 gap recorded in
   [kep-coverage.md](kep-coverage.md).
3. **External cloud-provider mode.** `--cloud-provider=external` and the
   `node.cloudprovider.kubernetes.io/uninitialized` taint, so a cloud controller
   manager can fill in addresses, zone and region labels, and run LoadBalancer
   Services.
4. **Unattended install.** `install.sh` runs from cloud-init with no prompts,
   taking a pinned version and checksum, the CA fingerprint, a token file and a
   provider ID. Most of this exists: it is driven by `INSTALL_GR8S_*`
   variables, checks `INSTALL_GR8S_SHA256`, and moves a `--token` out of the
   unit's command line into a mode-0600 environment file. It lacks a token
   file input and a provider ID.
5. **Node certificate revocation.** The
   [multi-node design](multi-node-design.md#enrollment-and-identity) says
   certificate serials are recorded so a node can be revoked, but
   `verify-node-certificate` (`src/security/pki.lisp`) checks only the chain
   and the common name. Without revocation, deleting a Node leaves its agent
   able to reconnect and register it again.
   *As built (C1):* a node is revoked by name and time, not by serial, in a
   private core resource (`nodecertificaterevocations/cluster`). Node agents
   don't learn of revocations, so a revoked node can still connect to other
   nodes' BitTorrent peers (`src/security/image-peer-tls.lisp`), but once its
   Node is deleted the tracker no longer lists it or answers it (C4), so it
   finds no new peers.
6. **Join token expiry and revocation.** `create-join-token` writes a
   single-use, node-bound token record with no expiry, as a file in the issuing
   server's PKI directory. The bootstrap provider needs tokens that expire,
   that it can revoke, and that every HA member accepts.

   *As built (C2, C2b):* tokens carry `expiresAt` (a day by default) and can
   be revoked. In HA each member publishes the worker tokens made on it as
   private core resources (`nodejointokens`, one per token) and enrollment
   spends them through consensus, so a token works through any member, once.
   A day after a token stops working its records are deleted, every ten
   minutes, by every member: two members pruning at once is a conflict that
   changes nothing, so no leader election is needed (C2c).

Draining for scale-down already works: Pod eviction and PodDisruptionBudgets are
implemented (`src/apiserver/pod-eviction.lisp`,
`src/controllers/disruption-controller.lisp`).

## Phases

| Phase | Deliverable | Validation |
|---|---|---|
| 0 | Prerequisites 1–6, one pull request each | Unit tests, then one cloud VM joined by hand |
| 1 | The built-in bootstrap provider: CRDs, controller, cloud-init rendering | CAPD (Docker infrastructure) first, then CAPA |
| 2 | CAPI core and CAPA running on gr8s as its own management cluster. Fix the API gaps they find | A `MachineDeployment` scales 0→3→0 |
| 3 | cluster-autoscaler with the `clusterapi` provider, `MachineHealthCheck` remediation, spot instances, scale-from-zero annotations | A Pending Pod adds a node, an idle node is removed |
| 4 | Control-plane provider for Raft voters and witnesses | Its own design first |

AWS (CAPA) comes first: it's the most mature infrastructure provider.

## Work list

Worked by [the cloud provisioning loop](../.multigr8/cloud-provisioning-loop.md),
in order: take the first open item whose dependencies have merged. Sizes are S,
M and L; split an L before starting it.

| Id | Goal | Files | Size | Depends on | Test | Status |
|---|---|---|---|---|---|---|
| C1 | Node certificate revocation: a durable, Raft-replicated record, per node name, of the earliest certificate `notBefore` still accepted. `verify-node-certificate` and session admission refuse older certificates; re-enrolling with a new token issues a newer one | `src/security/pki.lisp`, `src/apiserver/node-session.lisp`, store and Raft apply | M | — | Revoke, then the old certificate is refused for a session and for renewal; a newly enrolled certificate is accepted; with and without HA | done |
| C2 | Join token expiry and revocation: tokens carry an expiry (default a day for `gr8s join-token`, as kubeadm's, `--ttl` to change, `0` for none), an expired token is refused at enrollment, an unused token can be revoked by its identifier | `src/security/pki.lisp`, `src/security/raft-tls.lisp`, `src/server/main.lisp` | S | — | Expired and revoked tokens refused; token records with no expiry keep working; spending a token keeps its expiry | done |
| C2b | Worker join tokens every HA member accepts: today they are files in the issuing member's `pki/tokens`, so a follower refuses a token the leader issued. Keep them in a replicated private core resource (as C1 did for revocations), with spending one a consensus write so a token can't be used twice on two members | `src/security/pki.lisp`, `src/apiserver/node-session.lisp`, `src/resources/` | M | C2 | An HA follower accepts a leader-issued token once; a second use on another member is refused; non-HA unchanged | done |
| C2c | Prune join token records: replicated `nodejointokens` and local token files that are used, revoked or expired, a while (a day) after they stopped working, by any member (a concurrent prune conflicts harmlessly) | `src/resources/replicated-join-tokens.lisp`, `src/security/pki.lisp` | S | C2b | Old records go, recent and unused ones stay; HA and single server | done |
| C3 | Delete an agent-registered Node through the API: revoke (C1) first, close its session, then remove the record, release its Pod CIDR and node id through Raft, and journal the deletion | `src/resources/node-taints.lisp` (`delete-node-response`), `src/apiserver/node-watch.lisp`, `src/apiserver/node-session.lisp` | M | C1 | Delete succeeds with 200; the agent's next connection and enrollment with its old key are refused; the CIDR is reusable; HA | done |
| C4 | A deleted Node leaves no dataplane trace: other nodes drop its VXLAN peer, FDB entries, routes and WireGuard peer from the next topology revision, and the image tracker drops it from its peers | `src/apiserver/node-session.lisp` topology, `src/network/` | S | C3 | Topology snapshot after deletion omits the node; agent-side reconciliation removes the entries | done |
| C5 | `spec.providerID`: `gr8s agent --provider-id`, an optional `NodeHello` field (older agents send none), stored on the node record and served on the Node, immutable once set as upstream requires | `proto/gr8s/node/v1/node.proto`, `src/generated/`, `src/agent/`, `src/apiserver/node-session.lisp`, node API view | M | — | Field round-trips; an update that changes it is refused; an agent without it still registers | done |
| C6 | Provider ID from instance metadata: `--provider-id=auto` reads AWS IMDSv2, GCE and Azure metadata and builds each provider's ID format | `src/agent/` | S | C5 | Unit tests against recorded metadata responses | done |
| C7a | A `nodes/status` write keeps an agent's Node's `status.addresses` (a cloud controller manager's); it took only extended resources and ignored them. They last through heartbeats and restarts; a write that hands back the shown addresses changes nothing. Duplicate addresses are refused as upstream does | `src/apiserver/policy-http.lisp`, `src/resources/bootstrap-resources.lisp`, node record | S | C5 | HTTP: addresses kept, spec untouched, duplicates refused, extended-resource patches don't freeze derived addresses; topology labels and providerID written as a CCM does | done |
| C7b | `--cloud-provider=external` on `gr8s agent` and `serve`: the Node gets the `node.cloudprovider.kubernetes.io/uninitialized` NoSchedule taint when it first registers, and only then, so the cloud controller manager's removal of it sticks | `src/server/main.lisp`, `proto/gr8s/node/v1/node.proto`, `src/apiserver/node-session.lisp` | S | C7a | The taint on first registration only; removed taint not re-added on reconnect | done |
| C8 | `install.sh` for cloud-init: `INSTALL_GR8S_TOKEN_FILE` (read, then delete the file), pass `--provider-id`, safe to run twice | `install.sh`, its shell tests | S | C5 | Shell tests: token never in the unit file or cmdline, the token file is removed, second run is a no-op | done |
| C9 | Bootstrap provider CRDs: `GR8sConfig` and `GR8sConfigTemplate` in `bootstrap.cluster.x-k8s.io`, registered by `gr8s serve` only when enabled, with the CAPI contract labels | `src/controllers/` (new), CRD registration | S | — | CRDs served when enabled, absent otherwise | done |
| C9b | Register with taints: `gr8s agent --register-with-taints KEY=VALUE:EFFECT,...`, applied only when the Node first registers (as C7b does for the cloud-provider taint). The bootstrap data passes `node.cluster.x-k8s.io/uninitialized:NoSchedule`, which the v1beta2 contract asks of a bootstrap provider and Cluster API removes once it has synced the Machine's labels and taints | `src/server/main.lisp`, `proto/gr8s/node/v1/node.proto`, `src/controllers/scheduler.lisp` | S | C7b | Taints on first registration only; a removed one isn't re-added | done |
| C10 | Cloud-init rendering: from a `GR8sConfig` and a token, produce user data that runs `install.sh` (C8) with the pinned version, checksum, CA fingerprint, server addresses and `--provider-id=auto` (C6) | `src/controllers/` | S | C6, C8, C9b | Parse the produced YAML; the token sits only in a 0600 file; a virtual node enrolls with the extracted parameters; the data ends by creating `/run/cluster-api/bootstrap-success.complete`, the contract's sentinel file | done |
| C11a | Bootstrap controller, the happy path: on the leader, for each `GR8sConfig` a Machine owns, unpaused and without its data Secret, check the spec and endpoints, issue a token for the Machine's name, write the data Secret (type `cluster.x-k8s.io/secret`, cluster label, owned by the `GR8sConfig`, `value` and `format`), and set `dataSecretName`, `initialization.dataSecretCreated` and v1beta1's `ready`. Never overwrite a Secret it doesn't own. `serve --cluster-api-endpoint` | `src/controllers/cluster-api-bootstrap.lisp`, `src/server/main.lisp` | M | C2b, C9, C10 | The Secret and status; one token across passes; none for paused, unowned, invalid or unreachable configs; another's Secret untouched and the token revoked | done |
| C11b | Token lifecycle: a machine reads its data once, so its token is never replaced; as CAPI's kubeadm provider does, extend it while the Machine's Node hasn't registered, and revoke the unused token when its `GR8sConfig` goes (a finalizer) | `src/controllers/cluster-api-bootstrap.lisp`, `src/security/pki.lisp`, `src/resources/replicated-join-tokens.lisp` | M | C11a | Extension near expiry only, same token, none once the Node registered, HA included; revocation on deletion | done |
| C12 | Find out whether a control-plane-only gr8s runs as non-root in the project namespace, and whether CAPI core and its in-memory infrastructure provider run against it. Record the answer in lessons.md and add an item per gap found | lessons.md, this list | S | C9 | — | blocked: needs maintainer. A gr8s binary can't reach a pod here: pods in the project namespace have no outbound access, and the sandbox is refused `release-assets.githubusercontent.com` (where GitHub release downloads redirect), so neither can fetch a release; building one needs podman or docker. Allow that host, or publish gr8s as a container image the cluster can pull |
| C13 | End-to-end with CAPD in CI, if the runners have Docker: a Machine boots, enrolls, runs a Pod, and is deleted with its Node | CI workflow, `deploy/` | M | C3, C11 | The CI job itself | needs maintainer: a CAPD job needs Docker, so a new CI job on a Docker runner beside the Fedora container job, taking runner time the KEP loop shares; its logs can't be read from here, so it would report through `::error::` annotations, which can |
| C14 | cluster-autoscaler with the `clusterapi` provider: scale up from a Pending Pod, scale down an idle node, scale from zero annotations | `deploy/`, docs | M | C13 | E2E: Pending Pod adds a node, idle node removed | open |
| C15 | `MachineHealthCheck` remediation and spot instances | docs, gaps found | M | C13 | E2E: an unready node's Machine is replaced | open |
| C16 | Live test in AWS with CAPA | — | M | C13 | — | blocked: needs maintainer (cloud account, credentials, spending limit) |
| C17 | Design document for control-plane machines (Raft voters and witnesses) | `docs/` | M | C16 | — | blocked: needs maintainer |

## Later

- **Separate management cluster.** Move the bootstrap provider out into a Go
  controller that requests node-bound tokens through the gr8s API, perhaps
  as upstream bootstrap-token Secrets in `kube-system`. Wait until a user needs
  it, so the token API is designed for a real case.
- **Native driver** for a simple REST cloud, for installations that don't want
  CAPI.
