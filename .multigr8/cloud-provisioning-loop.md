# Cloud provisioning loop: worker nodes that come and go with demand

Start it with:

```
/loop Do one iteration of the cloud provisioning loop in .multigr8/cloud-provisioning-loop.md, then schedule the next.
```

## The goal

A gr8s cluster in a public cloud grows and shrinks its own pool of workers. A
user installs one gr8s server by hand, runs `clusterctl init` against it with
the infrastructure provider for their cloud, applies a `MachineDeployment`, and
from then on:

- a Pod that fits nowhere makes cluster-autoscaler add a machine, and that
  machine boots, enrolls as a gr8s node and takes the Pod, with no human
  involved;
- an idle node is drained, honouring PodDisruptionBudgets, and its machine is
  deleted, along with its Node, certificate, Pod CIDR and network topology;
- an unhealthy machine is replaced by `MachineHealthCheck`;
- nothing a provisioned machine is given at boot lets anyone who reads it do
  more than enroll that one node, once, for a short time.

[docs/design-cloud-node-provisioning.md](../docs/design-cloud-node-provisioning.md)
is the agreed design: CAPI's upstream infrastructure providers create and
delete instances, the bootstrap provider is built into `gr8s serve` and issues
tokens in-process, control-plane machines stay outside CAPI, and
cluster-autoscaler with its `clusterapi` provider does the scaling. Don't
reopen those decisions. If the work shows one of them is wrong, stop and write
up why for the maintainer (see *Stopping*).

## Each iteration

Each iteration does **one unit of work**, then ends: the work list built, one
work item merged, or one blocked item written up. Read [lessons.md](lessons.md)
and the design document first. They hold the state. Don't rely on memory of
earlier iterations.

The maintainer has authorized committing, pushing and merging into
`atgreen/gr8s` without asking. Every change still goes through a pull request,
squash-merged. A pull request that changes code waits for green CI. One that
changes only documentation (`docs/`, `.multigr8/`) merges at once. Never push
to `main` directly, and never force-push a branch someone else is working on.

## Phase 1: the work list (once, then on each change)

If the design document has no **Work list** section, build one and merge it on
its own. Keep it current afterwards: tick items off, record what turned up, and
mark items blocked with the reason.

Give each item an id (C1, C2, ...), a one-line goal, the files involved, a size
(S, M or L), and its test. Split L items before starting them. The order is set
by dependency, not taste:

1. **Prerequisites** (phase 0 in the design), each its own item or items:
   - Node deletion through the API for agent-registered nodes
     (`delete-node-response` in `src/resources/node-taints.lisp` refuses them
     today). Split it: revoke the node's certificate serial and close its
     session; release its Pod CIDR and node id, through Raft in HA; remove its
     topology (VXLAN peers and FDB entries, WireGuard peers, routes) from every
     other node; and decide what happens when the agent is still running (it
     must not re-enroll with its old certificate).
   - `spec.providerID`: an agent flag, reading it from instance metadata,
     carrying it at registration (a protocol field: regenerate
     `src/generated/`, keep older agents working), and serving it on the Node.
     Upstream doesn't allow it to change once set; match that.
   - `--cloud-provider=external` and the
     `node.cloudprovider.kubernetes.io/uninitialized` taint, with the fields a
     cloud controller manager writes (addresses, `topology.kubernetes.io/*`
     labels) kept, not overwritten by the agent's next status update.
   - `install.sh` running unattended from cloud-init: pinned version and
     checksum, CA fingerprint, token file, provider ID, no prompts, safe to run
     twice.
   - Node certificate revocation and join token expiry, which the first
     iteration found missing.
2. **The bootstrap provider** (phase 1): the `GR8sConfig` and
   `GR8sConfigTemplate` CRDs, the controller on the Raft leader, cloud-init
   rendering, token refresh before expiry, revoking unused tokens when a Machine
   is deleted, and the CAPI contract labels and status fields.
3. **CAPI on gr8s** (phase 2): install CAPI core and an infrastructure provider
   on gr8s, and make each API gap they hit an item of its own.
4. **Autoscaling and remediation** (phase 3): cluster-autoscaler,
   `MachineHealthCheck`, scale from zero, spot instances.
5. **Control-plane machines** (phase 4) appear only as one item, "design
   document for control-plane machines", marked as needing the maintainer.

## Phase 2: implement (one item per iteration)

Take the first open item whose dependencies have merged:

1. Branch from current `main` (`git fetch`; `make deps` if `ocicl.csv` changed).
2. Read the upstream contract you are implementing, at its newest release tag,
   from the source and not from memory: the CAPI bootstrap provider contract
   and the `Machine` controller in `kubernetes-sigs/cluster-api` (v1beta2
   renamed the status fields: check which ones the installed CAPI reads),
   cluster-autoscaler's `clusterapi` provider for the annotations and node
   matching it relies on, and the Kubernetes v1.37.2 source for Node fields and
   the cloud-node taint. Clone with `git clone --depth 1`, sparse for large
   repositories. Write the version you read down in the design document.
3. Implement it, with FiveAM tests named for the behaviour. Follow the
   conventions in CLAUDE.md (JSON, garbage) and
   [docs/documentation-style.md](../docs/documentation-style.md).
4. Build and run the test files you touched locally, one build at a time (see
   lessons.md). Fix every new warning.
5. Update the design document: tick the item, add an *As built* note where the
   code differs from the design, and correct the design where it was wrong.
   Update the CHANGELOG, and [docs/kep-coverage.md](../docs/kep-coverage.md)
   where an item closes part of a KEP (KEP-2395, for one).
6. Open the pull request with the REST API, wait for CI, read the logs of any
   failure and fix it, then squash-merge. The pull request's body ends with the
   Claude Code line.
7. Add anything a later iteration should know to lessons.md, in the same pull
   request.

## Testing without a cloud

This sandbox has no cloud account, no Docker socket and no root, and its
network reaches only allowed hosts. Most of the work can still be tested here:

- **Unit tests** cover node deletion, token issue and refresh, cloud-init
  rendering (parse the YAML you produce, and check the token file's mode and
  the checksum step), and the bootstrap controller's status changes.
- **Enrollment from rendered cloud-init:** extract the join parameters from the
  rendered user data and enroll a virtual node with them
  (`src/server/virtual-nodes.lisp` already enrolls over gRPC). That proves the
  output works without booting a machine.
- **CAPI against gr8s:** a control-plane-only gr8s (`--disable-agent`) may run
  as non-root in the project's Kubernetes namespace (see the sandbox notes in
  your instructions; label everything `app.kubernetes.io/part-of`). Run CAPI
  core and CAPI's in-memory infrastructure provider against it to exercise
  CRDs, webhooks and the Machine lifecycle. Find out early whether this works,
  and record the answer in lessons.md either way.
- **CAPD (Docker infrastructure)** needs a Docker host. If CI's runners provide
  one, add an end-to-end CI job: a Machine boots, enrolls, runs a Pod, and is
  deleted with its Node. Otherwise mark that test blocked.

Never create resources in a real cloud. A test in AWS, Azure or GCP needs an
account, credentials and a spending limit from the maintainer. Until those
exist, mark live cloud tests blocked, "needs maintainer: cloud account", and
carry on. If the maintainer does provide them: tag every resource you create
with the run, delete them all at the end of the iteration even when it fails,
and check the deletion went through.

## Rules that hold throughout

- **Security first.** The join token in user data is single-use, bound to one
  node name and short-lived, and is never logged, put in an event or in
  `status`, or left in a Secret after the Machine is deleted. Node deletion
  revokes the certificate before it releases anything else. If a design step
  would weaken any of this, stop and ask.
- **Don't break joining by hand.** `gr8s join-token` and `gr8s agent --server`
  keep working unchanged, and a cluster that never uses CAPI sees no new
  resources, controllers or behaviour.
- **Keep older agents working.** Protocol changes are additions an older agent
  ignores, as `node-session.lisp` negotiates capabilities today.
- **HA:** anything that allocates or frees cluster state (node ids, Pod CIDRs,
  tokens, certificate serials) goes through Raft, and is tested both with and
  without HA.
- **Upstream compatibility:** CAPI and cluster-autoscaler are unmodified
  upstream binaries. When they fail on gr8s, fix gr8s. Don't patch or fork
  them.

## Pacing and stopping

- After each iteration, schedule the next soon (about 60 to 300 seconds) if
  there is work left. While waiting on CI, wake about when the run should
  finish (CI takes about 20 minutes), not more often.
- End the loop and report when the work list has nothing open but blocked or
  maintainer-decision items, or when the goal above is met end to end with
  CAPD or a real cloud. Also end it after three iterations in a row that
  couldn't merge anything.
- Stop at once and report if a decision in the design document turns out to be
  wrong, for example if built-in bootstrap can't meet CAPI's contract, or CAPI
  can't run on gr8s without changes that conflict with gr8s's design.
- Each report says what merged (PR numbers), what's next, what's blocked and
  why, and anything that needs the maintainer.
