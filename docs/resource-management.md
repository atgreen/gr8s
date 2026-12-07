# Native CPU, NUMA and hugepage resources

Managed containerd nodes can assign exclusive logical CPUs, coordinate CPU,
memory and device-plugin NUMA affinity, and serve the standard kubelet
PodResources v1 API. These policies belong to the node agent: containerd applies
the resulting CRI cgroup settings and device mappings.

## Configure a node

```sh
gr8s serve --runtime containerd \
  --state-directory /var/tmp/gr8s-resources/state \
  --kubeconfig /var/tmp/gr8s-resources/kubeconfig \
  --cpu-manager-policy static --reserved-cpus 0 \
  --topology-manager-policy single-numa-node --topology-manager-scope container
```

The same policy arguments work with `gr8s agent`. CPU policy defaults to `none`;
`static` requires an explicit, nonempty set of online reserved CPUs and at least
one CPU left for exclusive workloads. Reserved CPUs remain in the shared pool
and reduce Node allocatable CPU. Exclusive assignments apply to integer CPU
requests in Guaranteed Pods. Fractional and Burstable workloads use the shared
pool, which is updated before newly dedicated containers start. As upstream's
static policy does, exclusive CPUs are taken a whole physical core at a time where
they can be, so a dedicated container's hyperthread siblings aren't handed to
another. `--cpu-manager-policy-options full-pcpus-only` makes that a rule: a
container must ask for a multiple of the threads per core, or it is refused with
`SMTAlignmentError`, and only whole cores are allocated. The option
`strict-cpu-reservation` (the two may be combined, comma-separated) also keeps
Burstable and BestEffort containers off the `--reserved-cpus`, which otherwise
stay in their shared pool. IRQ and host-daemon pinning are not configured by
these arguments.

`--pod-pids-limit N` caps the processes a container may run (cgroup `pids.max`),
as the kubelet's `podPidsLimit` does; `-1`, the default, sets no limit. Upstream
applies the limit to each Pod's cgroup; gr8s leaves the cgroup layout to the
runtime, so the limit applies to each container. Without it, one workload can
exhaust the node's process IDs.

Topology policy defaults to `none`. The other policies are upstream's, and they work
the same way. The CPU manager (exclusive CPUs), the memory manager (memory and
hugepages of Guaranteed Pods) and the device manager (topology-aware device plugins)
each name the sets of NUMA nodes that could serve a request. Each prefers the
narrowest set that could hold the request on an empty node. Their sets are combined,
and the best result is kept.

- `best-effort` admits every Pod, aligned as well as it can be.
- `restricted` admits a Pod only when every manager's preferred placement agrees, which
  may span several NUMA nodes.
- `single-numa-node` admits a Pod only when that placement is one NUMA node.

A Pod that isn't admitted fails with `TopologyAffinityError`. Exclusive CPUs and
devices are taken from the chosen NUMA nodes first, and from the others only under
`best-effort`. Devices without a NUMA node impose no restriction.

Memory may be pinned to one NUMA node or to a group of them. As in upstream's static
memory manager, a group isn't shared with Pods pinned to other nodes or other groups.
A Guaranteed Pod's containers are confined to the CPUs and memory of their NUMA
nodes.

On a node with swap, `--memory-swap-behavior NoSwap`, the default, gives every container
`memory.swap.max` 0. `LimitedSwap` gives a Burstable container its request's share of the
node's swap. `--fail-swap-on true` refuses to start a node that has swap, as upstream's
kubelet does by default. gr8s's default is `false`, because `NoSwap` already keeps
containers out of swap.

`--memory-manager-policy` is `Static` or `None`. `Static` pins a Guaranteed Pod's memory
and hugepages as described above. `None` leaves memory alone: the topology manager still
aligns CPUs and devices, but no memory is reserved on a NUMA node and `cpuset.mems` is not
set. gr8s's default is `Static`, so memory is pinned whenever a topology policy is set.
Upstream's kubelet defaults to `None`.

`--reserved-memory` keeps memory and hugepages on each NUMA node for the system, in
upstream's format: `0:memory=1Gi,hugepages-2Mi=64Mi;1:memory=1Gi`. Give the flag more
than once and the reservations add up. A reservation comes out of that node's capacity
before any Pod is placed. One naming a missing node, or larger than the node, stops the
agent from starting. Unlike upstream, gr8s doesn't check that the total equals the
kube-reserved, system-reserved and eviction amounts.

`--topology-manager-scope` is `container` by default, as upstream's is.
- **`container`:** each container, init containers first, gets its own placement from
  the managers' hints for it alone, so one Pod's containers may sit on different NUMA
  nodes. An application container may reuse the CPUs a finished init container held,
  and that init container's memory counts only while it runs.
- **`pod`:** one placement covers all of a Pod's containers. A Pod with a Pod-level CPU
  budget is always placed this way, because its containers share that budget.

`--topology-manager-policy-options` takes upstream's two options, comma-separated.

- **`max-allowable-numa-nodes=N`:** a policy other than `none` refuses to start on a
  machine with more NUMA nodes than this; the default is 8, and N may not be lower.
  Hints are every set of NUMA nodes, so their number doubles with each node.
- **`prefer-closest-numa-nodes=true`:** of two placements spanning as many NUMA nodes,
  prefer the one whose nodes are closest, by the distances in
  `/sys/devices/system/node/node*/distance`. This option doesn't apply under
  `single-numa-node`.

NUMA memory entries represent request reservations; they are not RSS measurements or
pre-faulted physical memory.

Regular init containers reuse the Pod's exclusive CPU pool; restartable init
sidecars retain their slice while later containers run. Pod-level CPU budgets
can reserve a pool and partition it between individually exclusive containers
and Pod-shared containers. CPU and memory affinities are retained on container
updates. A resize that changes an admitted dedicated/NUMA reservation remains
`PodResizePending` with reason `Infeasible`; replace the Pod to change it.

The authoritative checkpoint is `<agent-runtime-state>/resources/allocations.json`.
Restart preserves assignments. Changing policies or physical topology with live
reservations, corrupt/overlapping CPU assignments, or a missing checkpoint with
live managed containers fails closed. Drain before resetting this state.
`/var/lib/kubelet/cpu_manager_state` reports policy and CPU assignments for
consumers such as KubeVirt; it is not the authoritative recovery file.
Reservations return after native cleanup, or once a terminal Pod has no
running/created containers.

## Hugepages

Preallocate HugeTLB pools on the node before starting the agent. For a disposable
Linux node with a second NUMA node, for example:

```sh
echo 32 > /sys/devices/system/node/node1/hugepages/hugepages-2048kB/nr_hugepages
```

Nodes advertise `hugepages-2Mi`, `hugepages-1Gi`, and any other supported canonical
page sizes from their actual pools. Requests and limits must match and contain
whole pages. Scheduling and ResourceQuota count bytes; ordinary allocatable
memory excludes those pools. Declare CPU or memory alongside hugepages.

```yaml
resources:
  limits:
    cpu: "2"
    memory: 128Mi
    hugepages-2Mi: 4Mi
```

An `emptyDir` with `medium: HugePages-2Mi` mounts a real, size-limited hugetlbfs.
Bare `HugePages` is accepted when the Pod requests exactly one page size. Mounts
survive container/agent restart and are unmounted on Pod cleanup. CRI hugepage
limits are set for requested sizes and zero for unrequested supported sizes.
Managed containerd explicitly enables its HugeTLB controller and refuses to
silently ignore a missing controller. On a kernel built without the hugetlb
cgroup controller (no `hugetlb` in `/sys/fs/cgroup/cgroup.controllers`), nothing
could enforce a reservation: the node advertises no hugepage capacity, so no Pod
can reserve hugepages there, and managed containerd runs with its HugeTLB
controller disabled so ordinary containers still start. Hugepage resourceFieldRef values can also
be used in downward environment and volume references.

## PodResources v1

The root-only endpoint is `/var/lib/kubelet/pod-resources/kubelet.sock`.
`List`, `Get` and `GetAllocatableResources` use the upstream v1 protocol pinned
to kubelet v0.37.2. Reports include exclusive CPU IDs, NUMA memory/hugepage
reservations, allocated plugin device IDs and their topology, and prepared DRA
claim/device/CDI identifiers. Pod-level fields describe Pod-level allocations;
container entries include applications and restartable init sidecars.
`GetAllocatableResources` returns total allocatable inventory, including resources
already assigned. Subtract assigned resources to calculate availability.

Build the independent upstream Go client and kernel probe on the development
host, then copy it and the native gr8s binary to a disposable guest:

```sh
(cd scripts/resource-probe && CGO_ENABLED=0 go build -o ../../build/resource-probe .)
# Inside the dedicated 4-CPU, 2-NUMA test guest as root:
python3 test-resource-management.py /root/gr8s /root/resource-probe
```

The test requires NUMA0 CPUs 0–1 and NUMA1 CPUs 2–3. It verifies shared/exclusive
CPU sets, NUMA page placement, HugeTLB limits and over-limit faults, aligned
device IDs, standard upstream RPCs, affinity rejection, agent restart without
container replacement, and CPU reuse after cleanup. Evidence includes the
binary hash, upstream RPC results, kernel probe logs and server logs. This is
a native resource-management integration test, not KubeVirt dedicated-CPU or
NUMA conformance certification.

The [native validation record](evidence/resource-management-native-2026-11-09.json)
contains the tested binary hash, live process/container identity, upstream RPC
responses and host-suite comparison with clean main. An independent upstream
client also checks DRA reporting against prepared-claim fixtures: a Pod's
report includes a claim only when it was prepared for that exact Pod UID, so
a claim prepared for a different Pod — even under the same claim name — is
never reported.

The ordinary restart check runs before the deliberate SIGBUS exec. Combined
fault-then-restart recovery is tracked separately in `podster-g2l`.
