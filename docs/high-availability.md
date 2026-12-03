# High availability (pure-Lisp Raft)

The control plane can run with multiple masters on a Raft consensus layer written
from scratch in Common Lisp. It needs **no etcd or external database**. The Raft
engine and its write-ahead log are the external cl-raft library (same author),
vendored under `ocicl/`. Members
use the same ag-gRPC transport as the rest of gr8s. One Raft implementation runs
under real gRPC and a deterministic in-process simulator. The simulator tests
leader election, log replication, the §5.4.2 commit rule, ordered application,
failover, and partitions. The core includes a durable write-ahead log and
snapshot recovery. Production voters and witnesses recover their durable state
before serving. HA servers enable automatic application checkpoints by default;
their production acceptance and current limits are described below.

## The consistency plane

gr8s splits state along a **consistency plane**: durable desired state (the
stored API resources) is proposed through Raft so every member converges, while
endpoint telemetry stays local. Pod observations and
published status, and node heartbeat/readiness deltas, also replicate so a newly
elected leader can serve current API state. Agents reconnect and re-report after
failover.

What is replicated, and verified to survive a leader kill with its identity
intact: core API resources (including controller-written status, Job accounting,
EndpointSlices, CSR/certificate issuance state), **Pods**, and a Node's assigned
PodCIDR.

**Events** are written through Raft too, so `kubectl get events` and `kubectl
describe` show the same ones through every member. An Event lasts an hour from
the time its author's clock read when it was written, and leaves every member in
the same later write, at that write's author's time: no member drops one by its
own clock, so an idle cluster keeps an expired Event until its next write.
Events are not part of a snapshot, so a member that caught up from one may show
fewer until they are next written; a write of an Event is therefore applied
whatever a member held before, and the newest wins. A kubelet's repeated Event
(a probe that fails every few seconds) is shown at once for its first ten
occurrences and then brought up to date once a minute, so that it does not
become a write to every member each time.

**Every member gives an object the same `resourceVersion`.** A client may read
through one member and write through another, and a version it was given by one
must mean the same to the other: otherwise an update is refused as a conflict
for ever and a list at a version is refused as too new. A resource revision is
therefore taken only when a committed write is applied, which every member does
in the same order. Nothing a member does alone takes one: trimming its watch
history keeps the revision, and Events expire as above. A version this member
has not reached is answered with 504 and the `ResourceVersionTooLarge` cause,
as a kube-apiserver does, so a client lists again without one.

Members that ran a version from before this rule counted separately, and an
upgrade must bring them to agree. What two members hold can be compared only at
one place in the replicated log, because every member applies the log in the
same order however busy the cluster is. So the members agree in rounds:

1. A member puts a marker in the log when it starts. At the marker, each member
   notes its revision and a digest of the version of every object it holds.
2. Each member reports what it noted. A member that finds another was ahead of
   it at the marker raises its revision by that much, and logs that it was
   behind.
3. When every voter has reported the same revision, they count alike. If their
   digests differ, the leader has every member renumber the objects it holds,
   500 to a write. Those writes name the objects and do not carry them, so the
   size of the objects does not matter.

Clients see the renumbering as one modification of each object. It happens
once after an upgrade; when the members already agree, a round changes nothing.
A round waits for every voter, so it completes only when all of them run a
version that takes part.

A member that restarts loads its last snapshot and applies the log after it
again. That gives each object the version it had, so a restart changes no
version and costs no renumbering. The member checks this: before it loads the
snapshot it notes its revision and the digest of its versions, and the replay
must come to both. If it does not, a version the member gave out before could
come to name other content, so the member takes revisions above all it gave
out, logs that, and starts a round. This happens to a member that counted by
itself under an older version, and not otherwise in ordinary operation. A
member that is sent a snapshot because it fell too far behind also moves its
revisions above its own, and the round that follows renumbers.

Pods and Nodes are numbered by a second revision. A Pod shows the version of
its last published status, and a member gives a replicated change the number
its author gave it, unless the member has already shown a higher one: a watch
that stands at a higher number must not miss the change. So the members show a
Pod and a Node at one version while they count alike, and a member that counts
ahead numbers what it is sent by itself. A restart keeps this revision as it
keeps the other, checks the replay in the same way, and falls back in the same
way: every Node and every Pod's publication then takes one revision above all
the member gave out.

A round compares this revision too. At the marker each member also notes its
Pod revision and a digest of the version every Pod and Node shows, and reports
them. If every voter has reported them and they are not all alike, the leader
has every member give each Node, and each Pod's publication, one revision 1024
above the highest any voter reported. The members apply that at one place in
the log, so they come to the same revision. A watch on Pods or Nodes from before
is told that it is too old, and its client lists again; that happens once. The
leader then starts another round to see that the members agree, and renumbers
again if they do not, three times at most before it logs that it leaves them.
Without this a Pod that is steady kept the different versions for ever, because
it is not published again. A voter that runs a version from before this says
nothing of its Pods, and nothing is renumbered until it does.

Whether a Node is ready is replicated like the rest of it. The member that
admits node sessions ends a lease, through the log, once it has listened for a
whole lease; no other member decides that a lease has run out. A member that
loads its Nodes when it starts therefore keeps them as the control plane last
said, however long it was stopped. A server that runs on its own has nothing to
tell it, and holds a Node whose lease has run out as not ready when it loads it.
After every member of a control plane has been stopped for longer than a lease,
a Node whose agent is gone is still shown ready until the new leader has
listened for one lease.

Agents keep their sessions with the leader. A member that serves a request
needing a node, such as logs, exec, a flow stream or a proxied request, asks the
member holding that node's session to run it, and the agent's output comes back
over the link between the two members. That output waits in a queue for the
member it goes to, sent by a thread of its own, so a slow member or a busy
stream never holds up an agent's heartbeats, which arrive on the same session.
Past 32 MiB waiting for one member, the operations whose output doesn't fit
fail rather than the queue growing further.

## Around the datastore

- **Controllers are leader-gated.** Reconciliation runs only on the leader. A
  follower idles until promotion.
- **Only the leader writes, and any member takes a write.** The leader handles
  writes one at a time, and rules such as "no two Services hold one node port"
  rest on that. A follower that receives a mutating API request carries it to
  the leader itself and passes the answer back. It has authenticated the
  client, and asks the leader, with its own administrative certificate, to act
  as that client (impersonation, as `kubectl --as`); the leader authorizes,
  validates and writes as it would for the client. Each carried write opens its
  own connection, and until that connection is established the leader has seen
  nothing of the write. So when the leader has just stopped, the follower holds
  the write and offers it to whoever leads next, or serves it itself if that is
  this member; the client waits out the election and no longer. A write that
  was sent is never sent twice: if no answer comes, the client is told 504 and
  that the write may or may not have been carried out. If no leader can take a
  write within 30 seconds the follower answers 503 with `Retry-After`; it holds
  at most 64 writes at a time that way and refuses further ones at once. The
  leader's certificate must be the one issued for the address the membership
  gives for it. A member that is handed a carried write while it does not lead
  says so, and the member that carried it looks for the leader again, so two
  members that take each other for the leader do not pass a write around. Two
  kinds of request are still answered with a 307 to the leader: one that
  upgrades its connection (exec, attach, port-forward, proxy), which is a
  conversation, and one from a client whose identity headers could not carry
  unchanged, such as a certificate group with a comma in its name or a
  certificate named like a ServiceAccount. A few POST paths
  that persist nothing are served locally on any member: patch rollouts,
  self/local subject access and rules reviews, and token reviews.
- **A read is current unless it asks not to be.** As in Kubernetes, a GET, LIST
  or WATCH that names no `resourceVersion` is answered from a quorum: the member
  first asks the leader how far the log has been committed, the leader confirms
  with one round of heartbeats that a quorum still follows it, and the member
  answers once it has applied that far (Raft ReadIndex, as etcd does it). One
  round serves every read that was waiting when it began. A member that cannot
  reach such a leader within five seconds answers 503 with `Retry-After`, as it
  does for a write, because its own state may be arbitrarily old. A read at
  `resourceVersion=0` accepts any version and is still served from the member's
  own state, as are discovery, health and the `gr8s.io` endpoints an operator
  uses to inspect a member that is cut off.
- **The `kubernetes` Service leads to the members that can answer.** A Pod
  finds the API at `10.96.0.1`. The leader keeps that Service's Endpoints and
  EndpointSlice equal to the API listeners of the members it currently hears:
  itself, and each other member that serves the API (a witness does not) from
  which it has had a Raft message in the last three seconds. A member that is
  stopped or cut off is taken out within a few seconds and put back when it
  returns; a new leader takes the task over. A leader hears each follower
  several times a second, so this needs no lease and writes only when the set
  changes. Each member is published at the API URL it advertises to the cluster.
- **A member that has lost the leader is not ready.** `/readyz` and
  `/readyz/etcd` answer 503 on a follower that has heard no leader for an
  election timeout, so a load balancer stops sending to it. `/livez` still
  answers 200: restarting the member would not help.
- **Agents reconnect across failover.** Given more than one control-plane
  endpoint, a node agent rotates through them on reconnect and resumes against the
  new leader.
- **Membership is dynamic.** Single-member, effective-on-commit changes grow or
  shrink the cluster. A **witness** votes for quorum and stores the log but has
  no application state, so a two-node + witness topology survives one node loss.
  It takes no writes and never campaigns on its own timer. It leads only to hand
  over: when a leader fails under load the other voter is often an entry or two
  behind the witness, which must then refuse it its vote. The witness stands for
  election itself, replicates its log to that voter, and transfers leadership to
  it at once (at most one election timeout; see cl-raft's
  `raft-witness-should-stand-in-p`). New members enroll with a
  one-time token, then join with the certificate they receive (a follower
  redirects to the leader).
- **Members use mutual TLS.** Replication carries every Secret, so each member
  needs a certificate from the cluster's own Raft CA, and a message must come from
  the member it names. Worker certificates and tokens aren't accepted, because
  they come from a separate CA and token store. A joiner checks the CA against its
  pin before sending anything. Voters hold the CA key so they can admit
  replacements after a failover; witnesses don't.
- **A witness cannot read the log it stores.** A committed write may exist only
  on the leader and the witness, so the witness has to keep entries and be able
  to return them. A leader sends a witness each command sealed (AES-256-GCM,
  bound to the entry's index and term) under a key derived from the cluster CA
  key, which a witness is never given. Membership changes and barriers stay
  readable. A voter opens a sealed entry before it reaches its log, and accepts
  from a witness nothing but sealed entries and barriers. A witness also may
  not propose a write or relay a node operation through another member. Each
  voter logs the key's id at startup (`log entries are sealed for witnesses
  under key ...`); the ids must match. Replacing the cluster CA key changes the
  key: a witness then holds entries no voter can open, and cannot hand over
  until its log has turned over. Member certificates
  last a year and renew themselves in their last 30 days: a voter signs its own,
  and a witness asks a voter, so a witness that stays offline past expiry has to
  enroll again.
- **Voters share the node CA.** A joining control plane receives the cluster's
  node CA when it enrolls, so agents and API clients keep working after a failover.
  Join with a new state directory, because one that already has a different CA is
  refused rather than orphaning the certificates it issued.

## Commands

```sh
# Found a cluster.
gr8s serve --raft-init --node-name cp1 --raft-listen 10.0.0.1 --raft-port 7000 ...

# On cp1, create a token for each new member. This prints its token and caPin.
gr8s join-token --role control-plane --node-name cp2

# Join through the member that created the token.
gr8s serve --join 10.0.0.1:7000 --node-name cp2 \
  --raft-listen 10.0.0.2 --raft-port 7000 \
  --token "$TOKEN" --ca-pin "$CA_PIN" ...

# On cp1, create a separate witness token. Use its token and caPin below.
gr8s join-token --role witness --node-name arb

# On arb, run miniwit as the headless quorum tie-breaker (no API, no workloads).
miniwit -join-address 10.0.0.1:7000 -node-name arb -member-id arb \
  -listen 0.0.0.0:7000 -advertise 10.0.0.3:7000 -data-dir /var/lib/miniwit \
  -join-token "$WITNESS_TOKEN" -ca-pin "$CA_PIN"
```

[miniwit](../miniwit/README.md) is a small static Go binary, so `arb` can be
almost any always-on machine: a small VM, a Raspberry Pi, or a router. See its
README for building and flags. `gr8s witness` runs the same role from the gr8s
binary, with `--join`, `--node-name`, `--listen`, `--port`, `--token` and
`--ca-pin`.

The addresses above are examples; use each machine's reachable address and allow
member-to-member traffic on the chosen Raft ports. Run token creation against the
same state directory as the issuing member (add `--state-directory PATH` if it
uses a nondefault directory). Each token is bound to its role and node name,
works for a day unless `--ttl` gives another lifetime, and can be used only once;
a worker's token works through any member once the member that made it has
published it, about a second later; the joiner's `--node-name` must match. A member's Raft ID
is its `--node-name` unless `serve`'s `--raft-id` sets another; miniwit takes
both `-node-name` and `-member-id`.

Requested voters first join as learners. Existing voters keep their quorum while
the learner installs application state and catches up. The leader automatically
promotes the learner after it acknowledges application through a current-term
committed boundary. Join success means admission was accepted; promotion follows
asynchronously. Repeating the same Join preserves an already promoted voter;
conflicting endpoints are refused.

HA is **opt-in** for a fresh state directory. Once HA intent is persisted,
restart with the appropriate `--raft-init` or `--join` options; omitting them
is refused before application initialization.

For `serve`, the production Raft port defaults to **7000** and the listening
address defaults to loopback. miniwit listens on `0.0.0.0:7000` by default;
give it `-advertise` with the address the voters reach it at. (`gr8s witness`
defaults to loopback and a kernel-assigned port, so pass `--port` when it must
restart at a stable address.) Set `--raft-listen` for a cluster spanning machines.
Use `--raft-port` to select another
port, and `--raft-listen` to select the reachable member address. The address
must not be a wildcard bind address. Each HA state directory records its member
ID, Raft address and port, and API URL in `metadata/server-ha-endpoint.json`
before startup patches or application files are opened. Restarts must use the
same member ID and Raft address and port, including after an interrupted first
startup; a changed Raft endpoint fails before startup instead of publishing a
new address that other members cannot reach. The API URL is reachability rather
than identity: a changed URL is accepted, rewritten to the persisted record, and
re-advertised to the cluster once this member leads. This release has no Raft
endpoint migration command.

### Membership maintenance

`gr8s member list` shows the durable membership from any member a kubeconfig
reaches: each member's role, address, leadership, and a contact column — a
voter marked `never-heard` is a **ghost**, holding a quorum vote it can never
cast (its host or state directory is gone). The same data is served at
`GET /apis/gr8s.io/v1/controlplanemembers` for other tooling.

`gr8s member remove NAME` proposes dropping a member through the leader. The
change commits once a quorum of the **remaining** voters acknowledges it, so
it cures a ghost only while the survivors still hold a quorum (for example,
one dead voter out of three). A member cannot remove itself. When the dead
members themselves broke the quorum — one dead voter out of two — nothing can
commit anymore, and the escape hatch is `gr8s serve --cluster-reset` on a
surviving voter: see
[disaster recovery](backup-restore.md#disaster-recovery-a-quorum-lost-forever).
A removed member's name may be reused by a later join.

`gr8s member transfer-leadership NAME` has the leader hand its leadership to
voter `NAME`. Use it before you restart or stop the leader: without it the other
members notice the leader is gone only after one to two seconds of silence and
then hold an election, and writes wait for both. In a handover the leader takes
no new writes for a moment, makes sure `NAME` holds everything it does, and tells
it to stand for election at once.

```console
$ gr8s member transfer-leadership gr8s2
control-plane member gr8s2 now leads
```

The command works through any member and returns once `NAME` leads. Writes that
arrive during the handover wait for `NAME` and are not refused. The command exits
with a non-zero status, and the reason, when the handover is refused or does not
happen:

- `NAME` is a witness or a learner. Only a voter can lead.
- The leader has not heard from `NAME` in the last three seconds.
- `NAME` did not take over within ten seconds. The leader gives up on a handover
  after one election timeout and carries on leading.

Naming the member that already leads succeeds and changes nothing. Other tooling
can send `POST /apis/gr8s.io/v1/controlplanemembers/NAME/leadership`; the RBAC
rule is `create` on `controlplanemembers/leadership` in the `gr8s.io` group. A
`202` answer means the handover has started, and the member list names the new
leader when it is done.

The [production recovery validation](evidence/production-ha-recovery-validation-2026-11-10.json)
uses three real CLI processes and a witness with authenticated Raft. It verifies
leader loss, rejoin, full restart, preserved credentials and writes with a witness
participating in quorum. That run disables agents and uses the fake runtime; it
does not establish container, VM or conformance acceptance.

## Replication and recovery

Core API resources and Pods replicate as per-key transactions. Pod changes are
staged under the store lock, frozen into a command, and removed from the local
published view before proposing. Committed application publishes the files,
indexes, status checkpoints, and watch transitions. Failed proposals leave the
previous Pod state visible and durable. Speculative revisions are rolled back
before proposing. A durable committed revision clock prevents unused reservation
ceilings from changing resource versions after restart; replicated Node changes
also advance this shared clock.

Pod UID/version preconditions are checked at application time. Status-only
commands cannot create desired objects, and unmentioned Pods are never removed.
Forwarded writes carry the application conflict result separately from consensus
commit. Core resources, Pods, and Nodes use their respective Raft command types.

Startup restores the persisted application baseline and committed WAL
suffix before opening application services. Raft remains available while a member
waits for committed current-term recovery. A lone member of a saved three-voter
cluster cannot become a new one-voter cluster by restarting. Witnesses recover
voting state without restoring an application state machine. Their snapshots
omit application artifacts, while ordinary replicated log entries can still carry
application commands. State ownership, endpoint checks and legacy-state refusal
are described in
[Raft member recovery](raft-member-recovery.md).

Node writes stage private records, defer file changes, and restore committed
pointers, revisions and watch journals before proposing to Raft. Committed deltas
publish Node watch transitions on every replica; lease-only renewals do not create
client events. Runtime-down reports also replicate. Enrollment retries finish a
previously failed Node file write before acknowledging success. See the
[Node transaction validation](evidence/node-transactions-validation-2026-11-09.json).
Node deltas include their expected committed record. Apply rejects stale writes
before changing any key, assigns successful public changes revisions in commit
order, and returns those revisions to the author. Follower proposals return the
application conflict result too. Exact retries do not duplicate watch events.
Lease parsing during apply preserves committed readiness independently of replica
wall clocks; the heartbeat monitor retries conflicts and unavailable consensus.
The [concurrency validation](evidence/node-conflicts-validation-2026-11-09.json) covers these
paths. Legacy version-1 deltas remain readable; these guarantees require all
members to run the updated implementation. Checked Node deltas also validate
identity, underlay address and every assigned PodCIDR against the proposed final
Node set before writing any record. A stale proposal for a different Node cannot
reuse an existing claim. One delta can release and transfer a claim atomically;
conflicts leave files, revision clocks and watch events unchanged. Legacy
version-1 replay retains its original behavior.

The Raft core preserves its vote when stepping down within the same term, and
persists new terms and votes before publishing them in memory. A failed storage
write leaves the preceding term, vote and role intact and sends no vote grant or
election request. Production startup also restores durable state before serving,
as described above; these primitive checks complement the production recovery
validation.

### Replication bounds

Replication retries use bounded batches: at most 64 entries and a conservative
1 MiB command-weight budget. A single oversized existing command travels alone.
Compaction/truncation release discarded backing-array references, and persistence
errors leave their old in-memory log intact. Current-state snapshot callbacks must
capture exactly the applied boundary. See the
[primitive validation record](evidence/raft-memory-validation-2026-11-09.json).

Explicit file-backed compaction replaces the WAL with the current hard state,
snapshot, and retained suffix. The replacement is written to a private sibling
file, synchronized, renamed, and followed by a directory synchronization. Failure
before rename preserves the old WAL. Failure after rename closes the backend;
recovery must establish its durable outcome before further writes. The write path
does not reread discarded WAL history, and recovery disables reader evaluation.
The [checkpoint validation record](evidence/raft-checkpoint-validation-2026-11-09.json)
includes repeated reclamation, fault injection, and constrained-heap tail recovery.

### Snapshot installation

The core and peer transport support configured snapshot catch-up after log
compaction. Snapshots preserve voter, witness and learner membership, peer
addresses and API URLs. Installation retains a matching suffix or discards a
conflicting one, persists the replacement before restoring application state,
and acknowledges only after restore succeeds. Failed restore blocks voting and
the logical clock until a retry succeeds; restore callbacks must be retryable.

### Snapshot transfer

Transfer uses ordered chunks containing at most 64 KiB of file data, authenticated
by the existing member mTLS connection. SHA-256 and header checks precede install.
One private partial file is retained per member; retries replace it and abandoned
files expire after 60 seconds. Control-plane transfers use the state filesystem;
other members default to their WAL directory, or a temporary directory for
volatile test members. Each transfer is limited to 16 GiB. A log-only checkpoint
without an application snapshot callback cannot be transferred as application state.
Transfer files live in private, versioned directories with lifetime ownership locks.
Startup and subsequent allocations reclaim abandoned directories while preserving
live transfers. Cleanup does not follow symlinks or remove unknown contents;
legacy unmarked directories are preserved. The
[scratch cleanup validation](evidence/raft-snapshot-scratch-validation-2026-11-09.json)
covers process death, live-owner exclusion and native startup.
The [snapshot-transfer validation record](evidence/raft-snapshot-transfer-validation-2026-11-09.json)
covers interrupted mTLS transfer, voter/learner catch-up and leadership handoff
with a witness. Run `make test-raft-snapshots` for the focused suite.

## Validation coverage

The following records identify the tested configuration and workload. Their scope
is validation evidence, rather than a list of Kubernetes compatibility gaps.

Capacity recovery tracks the refused log boundary rather than a moving leader
checkpoint. Bounded cached-log replay uses normal follower admission checks;
an active snapshot is retained until acknowledged progress covers it. The
[full native recovery validation](evidence/capacity-recovery-full-validation-2026-11-11.json)
passed 2,048 churn rounds with three 384 MiB mTLS processes, the full 96 MiB
history window, final convergence, cold recovery, and obsolete-generation and
artifact reclamation. This internal harness does not establish VM/runtime
acceptance. See [member recovery](raft-member-recovery.md) for the protocol and
its validation limits.

The [production CLI recovery validation](evidence/production-recovery-current-validation-2026-11-11.json)
also passed 2,048 churn rounds with one voter offline, followed by catch-up,
leader loss and rejoin, full cold restart, witness restart and quorum writes.
It preserved member identities and exact ConfigMap names, UIDs and contents.
This uses the standard native `serve` and `witness` commands with a fake workload
runtime and disabled agents; container, BPF and VM acceptance remain separate.

## Automatic checkpoints and heap sizing

Automatic checkpointing starts by default for `gr8s serve --raft-init` and
`gr8s serve --join`. Retain each member's original state directory, identity
and endpoints. `--raft-compaction` remains an explicit enable switch;
`--no-raft-compaction` disables scheduling for diagnostics. Disabling it allows
retained log data to grow with writes, so monitor WAL and heap usage while it is
disabled. Standalone servers do not start a Raft checkpoint worker.

The worker periodically checks size and entry thresholds, captures a
streamed application artifact, and publishes a durable checkpoint. It does not
checkpoint on every write.

The streamed path avoids constructing a complete serialized application in the
Lisp heap. It preserves durable application generations and bounds retained
catch-up data. A returning member can require artifact installation after older
log entries have been compacted. When an updated receiver reports that cached
log replay has filled its retention budget, the leader prefers a newer checkpoint
instead of continuing the replay. Keep members on a version that supports this
capacity hint; it does not raise the memory budget or bypass the recovery gate.
Do not delete WALs, selected generations,
metadata, credentials or snapshot artifacts to reclaim space by hand.

[Constrained-heap validation](evidence/async-compaction-validation-2026-11-10.json) covers
large churn, bounded retention, catch-up and cold recovery in an internal
three-process harness. The [production CLI validation](evidence/production-compaction-validation-2026-11-11.json)
passed 2,048 churn rounds (128 MiB of payload) with three 384 MiB heaps,
disconnected-voter catch-up, exact ConfigMap UIDs and contents across full
restart, leader loss and witness quorum operation. That run disables agents and
uses the fake runtime. VM, container/BPF and conformance validation are separate;
automatic checkpointing can be disabled with `--no-raft-compaction`. When disabled,
the production WAL can continue growing.

The native binary defaults to a 2 GiB Lisp dynamic heap. Override it by placing
`--dynamic-space-size SIZE` before `serve`, with SIZE in MiB. The 384 MiB limits
used in validation are stress-test settings, not a recommended production size.
Size the machine for the Lisp heap plus native allocations, thread stacks,
containerd and workload memory; the Lisp limit is not a total process or host
memory limit.

Scrape each member's authenticated `/metrics` endpoint. Compare
`gr8s_lisp_heap_after_gc_bytes` with `gr8s_lisp_heap_limit_bytes` to distinguish
retained memory pressure from transient allocation. Also watch
`gr8s_raft_retained_bytes`, replication lag, and `gr8s_compaction_error`.
[Control-plane metrics](control-plane-metrics.md) documents their meanings and
sampling limits. Preserve logs and state when recovery remains blocked; repeatedly
restarting or removing files does not establish a safe recovery boundary.

Application snapshots support Raft recovery; they are not an operator backup of
cluster identity or signing/encryption keys. Capture/verify primitives exist,
but a complete operator restore-to-live workflow remains separate work; see the
[operational reference](k3s-gap-inventory.md#operational-reference).
The [conformance result](CONFORMANCE.md) records a two-node Kubernetes test run;
it does not establish arbitrary HA failure or recovery acceptance.
