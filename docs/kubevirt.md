# KubeVirt on gr8s

KubeVirt v1.9.1 installs on the native containerd runtime. gr8s provides the
Kubernetes APIs and kubelet services. KubeVirt's unmodified operator, controllers,
handler and launcher provide the virtualization stack. QEMU uses the node's KVM
support through containerd's CRI device mappings.

The native validation uses a disposable Fedora 44 guest with nested KVM,
SELinux enforcing, one gr8s node, and the upstream CirrOS container disk. This
is a single-node boot smoke, not Kubernetes or KubeVirt conformance, migration,
HA, storage durability, or performance certification.

## Install

Run native workloads as root inside a disposable VM, as described in
[AGENTS.md](../AGENTS.md). The node needs `/dev/kvm`, `/dev/net/tun` and
`/dev/vhost-net`. Keep `/var/lib/kubelet` dedicated to this node: gr8s and a
separate kubelet cannot share its plugin registry or Pod volume directories.

Start gr8s with the containerd runtime and an explicit kubeconfig:

```sh
gr8s serve --runtime containerd --node-name gr8s-kubevirt \
  --state-directory /var/tmp/gr8s-kubevirt/state \
  --kubeconfig /var/tmp/gr8s-kubevirt/kubeconfig
export KUBECONFIG=/var/tmp/gr8s-kubevirt/kubeconfig
kubectl wait node/gr8s-kubevirt --for=condition=Ready --timeout=180s
kubectl label node gr8s-kubevirt node-role.kubernetes.io/control-plane=
```

Use the release's upstream operator and custom resource:

```sh
curl -fL https://github.com/kubevirt/kubevirt/releases/download/v1.9.1/kubevirt-operator.yaml -o kubevirt-operator.yaml
curl -fL https://github.com/kubevirt/kubevirt/releases/download/v1.9.1/kubevirt-cr.yaml -o kubevirt-cr.yaml
kubectl create -f kubevirt-operator.yaml
kubectl create -f kubevirt-cr.yaml
kubectl -n kubevirt patch kubevirt kubevirt --type=merge \
  -p '{"spec":{"infra":{"replicas":1}}}'
kubectl -n kubevirt wait kubevirt/kubevirt --for=condition=Available --timeout=900s
```

The single infrastructure replica keeps this smoke within a small test node's
memory budget. The operator itself retains its upstream two replicas. Software
emulation is disabled. The validation requires an actual `kvm` domain.

If images cannot be pulled through the registry proxy, pre-stage OCI archives
**before starting gr8s**, using the existing image preload mechanism:

```sh
scripts/save-image-archives.sh images \
  quay.io/kubevirt/virt-operator:v1.9.1 \
  quay.io/kubevirt/virt-api:v1.9.1 \
  quay.io/kubevirt/virt-controller:v1.9.1 \
  quay.io/kubevirt/virt-handler:v1.9.1 \
  quay.io/kubevirt/virt-launcher:v1.9.1 \
  quay.io/kubevirt/virt-exportproxy:v1.9.1 \
  quay.io/kubevirt/virt-template-apiserver:v0.2.3 \
  quay.io/kubevirt/virt-template-controller:v0.2.3 \
  quay.io/kubevirt/cirros-container-disk-demo:latest
mkdir -p /var/tmp/gr8s-kubevirt/state/agent/images
cp -f images/*.tar /var/tmp/gr8s-kubevirt/state/agent/images/
```

In a remote test VM, build/download on the development host and copy the
archives into the guest. The validation used preloaded images after observing
TLS failures in the registry proxy; it does not validate that proxy's Quay pull
path. The demo disk uses upstream's mutable `latest` tag; the proof records the
launcher Pod's resolved image IDs.

## Boot and inspect a guest

```sh
kubectl create -f examples/kubevirt/vm.yaml
kubectl get vm,vmi,pods
python3 scripts/test-kubevirt.py --kubeconfig "$KUBECONFIG" \
  --existing --vm-name gr8s-kubevirt-smoke --report-directory kubevirt-proof
```

The script requires a Running, Ready VMI, a libvirt domain of type `kvm`, and the
`GR8S_KUBEVIRT_BOOT_OK` marker written by the guest's boot script to its serial
console. It saves the VM, VMI, launcher Pod, node inventory, domain XML, console,
and Events alongside its JSON report. Nested virtualization on shared test
hosts can make boot slow; the default deadline is 30 minutes.

Without `--existing`, the script creates a uniquely named smoke VM and removes
it afterward. Use `--keep` to retain that newly created VM. An existing VM is
never changed or deleted by the script.

## On a multi-node cluster

The lab HA cluster (two control-plane members and a laptop agent) runs the same
v1.9.1 release with the KVM work kept on one node. Upstream's operator Deployment
requires a node labeled `node-role.kubernetes.io/control-plane` or `master`, and
gr8s doesn't label its members that way. Replace that requirement with the node
you mean, rather than give a node a role label it doesn't have:

```sh
kubectl create -f kubevirt-operator.yaml
kubectl -n kubevirt patch deployment virt-operator --type=json \
  -p '[{"op":"remove","path":"/spec/template/spec/affinity"}]'
kubectl -n kubevirt patch deployment virt-operator --type=merge \
  -p '{"spec":{"template":{"spec":{"nodeSelector":{"kubernetes.io/hostname":"gr8s-local"}}}}}'
```

Then place the infrastructure and the VMs in the KubeVirt resource:

```yaml
apiVersion: kubevirt.io/v1
kind: KubeVirt
metadata: {name: kubevirt, namespace: kubevirt}
spec:
  imagePullPolicy: IfNotPresent
  infra:
    replicas: 1
    nodePlacement: {nodeSelector: {kubernetes.io/hostname: gr8s-local}}
  workloads:
    nodePlacement: {nodeSelector: {kubernetes.io/hostname: gr8s-local}}
```

## Test clusters on gr8s (gr8s-on-gr8s)

`scripts/test-cluster` makes disposable gr8s test clusters as KubeVirt VMs, in
place of hand-run QEMU guests. Each guest is a Fedora 44 VM with root SSH, a data
disk at `/var/lib/gr8s`, SELinux enforcing and its Pod IP as its own address
(bridge binding), so the guests of one cluster can be each other's nodes.

```sh
export KUBECONFIG=~/.kube/gr8s-laptop.yaml
scripts/test-cluster up t2 --nodes 2              # prints each guest and its address
scripts/test-cluster copy t2 build/gr8s /usr/local/bin/gr8s
scripts/test-cluster ssh t2 0 -- gr8s serve --cluster-pod-cidr 10.112.0.0/12 --mtu 1350 ...
scripts/test-cluster list
scripts/test-cluster down t2
```

Run it where the host cluster's Pod IPs route, such as the node the guests run
on: SSH goes straight to each guest's Pod IP. A guest boots in about three
minutes the first time and under a minute once its image is cached, and `down`
takes seconds.

A gr8s inside a guest needs two things from the outer one:

- **Its own Pod range.** The default, 10.80.0.0/12, is the outer cluster's, which
  the guest's address comes from. A new cluster that names no range of its own
  takes the first of 10.112.0.0/12, 10.128.0.0/12, 10.144.0.0/12 and 10.160.0.0/12
  that no host route overlaps, says so, and keeps it. A cluster that already has
  the default, or names an overlapping one with `--cluster-pod-cidr`, is refused.
- **A smaller MTU.** Its VXLAN rides the outer one: `--mtu 1350` under the
  outer 1450.

Its node gateway takes care of itself: a guest routes through the outer node's
169.254.1.1, so the inner gr8s takes 169.254.2.1 (see "The node gateway" in
[networking.md](networking.md)).

Validated on 2026-11-28 on the lab cluster: a single-node gr8s in one guest ran a
Pod with cluster and outside DNS, and a server and an agent in two guests (the
agent joined with `gr8s join-token`) served one nginx replica per node, reached
Pod to Pod across the nested overlay and through the Service by its DNS name.

## Node integration

The kubelet device-plugin v1beta1 registry lives at
`/var/lib/kubelet/device-plugins/kubelet.sock`. Each plugin's ListAndWatch stream
updates the authenticated node report; disconnected plugins advertise zero
healthy capacity. Allocate results supply CRI devices, mounts, environment,
annotations and CDI names. Pod UID/container/device reservations and Allocate
responses are checkpointed under the agent's `device-plugins/allocations.json`
and retained across retries and native restart. Reservations are released after
native Pod cleanup. Plugins receive PreStartContainer when requested at
registration.

Managed emptyDir volumes use real directories at
`/var/lib/kubelet/pods/<uid>/volumes/kubernetes.io~empty-dir/<name>`. KubeVirt's
handler uses that standard layout to find the launcher's command socket through
its `/pods` mount; symlinks would be rejected by its safe path resolver. These
volumes retain normal per-Pod permissions and mount cleanup.

The API compatibility fixes exercised during installation cover object-level
CEL immutability rules, Kubernetes' permissive JSON Patch replacement of absent
object members and null tests for those members, and multiple named container
ports sharing one port number.

For dedicated CPUs, hugepages and node-local resource reporting, see
[native resource management](resource-management.md). The saved KubeVirt boot
smoke validates basic KVM boot; it does not certify those advanced VM options.
