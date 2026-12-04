<!--
SPDX-FileCopyrightText: 2026 Anthony Green
SPDX-License-Identifier: Apache-2.0
-->
# Cloud workers with Cluster API

gr8s can act as a [Cluster API](https://cluster-api.sigs.k8s.io/) bootstrap
provider, so Cluster API can create worker machines in a public cloud that join
the cluster on their own. You describe a pool of workers with a
`MachineDeployment`; an upstream infrastructure provider (CAPA for AWS, CAPZ for
Azure, CAPG for GCP) creates the instances; gr8s gives each one the cloud-init
that installs `gr8s agent` and enrolls it.

This guide covers the three pieces that make that work: the bootstrap provider
in `gr8s serve`, the agent flags a cloud machine needs, and what deleting a Node
does. The reasoning behind the design is in
[cloud node provisioning](design-cloud-node-provisioning.md).

> **Status.** Everything here is implemented and covered by gr8s's unit and HTTP
> tests. None of it has yet run against a real Cluster API installation or a real
> cloud instance: the generated cloud-init has been checked for valid shell, not
> booted. Expect gaps until that validation (work items C12, C13 and C16 in the
> design) is done. Control-plane machines are out of scope; only workers are
> provisioned.

## How it fits together

The gr8s cluster is its own management cluster. Cluster API core and the
infrastructure provider run on it as ordinary Deployments. The bootstrap
provider is not a separate Deployment: it's built into `gr8s serve` and runs on
the Raft leader.

For each Machine, Cluster API creates a `GR8sConfig` from the
`MachineDeployment`'s `GR8sConfigTemplate`. gr8s then:

1. issues a single-use join token bound to the **Machine's name**, which becomes
   the Node's name;
2. renders cloud-init that writes that token to a mode-0600 file, downloads the
   pinned gr8s release for the machine's architecture, checks its SHA-256, runs
   `install.sh` to install and start `gr8s agent --provider-id auto`, and, once the
   agent stays up, writes `/run/cluster-api/bootstrap-success.complete`;
3. stores the cloud-init in a Secret named after the `GR8sConfig` (type
   `cluster.x-k8s.io/secret`, keys `value` and `format`) and sets
   `status.dataSecretName`, which tells the infrastructure provider it can launch
   the instance.

Cluster API matches the new Node to its Machine by `spec.providerID`, which the
agent reads from the cloud's instance metadata at boot.

## Enable the bootstrap provider

Start the server with `--cluster-api-bootstrap`:

```sh
gr8s serve ... --cluster-api-bootstrap --cluster-api-endpoint 203.0.113.10:7443
```

| Flag | Meaning |
|---|---|
| `--cluster-api-bootstrap` | Register the `GR8sConfig` and `GR8sConfigTemplate` CRDs (`bootstrap.cluster.x-k8s.io/v1alpha1`) and run their controller on the leader. Without it neither CRD exists. |
| `--cluster-api-endpoint HOST:PORT` | A node endpoint (the agent port, 7443 by default) that new machines can reach. Repeat it for several. Without it gr8s uses every HA member's node endpoint, or else `--node-address` on the node port. |

Pick endpoints the instances can actually reach: a private address inside the
VPC, or a load balancer in front of the HA members. If gr8s knows no endpoint,
each `GR8sConfig` reports `NoControlPlaneEndpoint` and gets no Secret.

The server also creates a ClusterRole labelled
`cluster.x-k8s.io/aggregate-to-manager`, so Cluster API's manager can manage
`GR8sConfig` and `GR8sConfigTemplate` objects.

Then install Cluster API core and your infrastructure provider on the cluster,
for example with `clusterctl init --infrastructure aws`. gr8s doesn't use
kubeadm's bootstrap or control-plane providers.

## Describe a pool of workers

A `GR8sConfigTemplate` holds what every machine in the pool installs:

```yaml
apiVersion: bootstrap.cluster.x-k8s.io/v1alpha1
kind: GR8sConfigTemplate
metadata:
  name: workers
  namespace: default
spec:
  template:
    spec:
      version: v1.37.2-gr8s.24
      sha256:
        amd64: "<sha256 of gr8s-1.37.2-gr8s.24-linux-amd64.tar.gz>"
        arm64: "<sha256 of gr8s-1.37.2-gr8s.24-linux-arm64.tar.gz>"
      cloudProvider: external
```

Take the checksums from the release's `SHA256SUMS`. Every field:

| Field | Meaning |
|---|---|
| `version` | The gr8s release tag to install (required). |
| `sha256` | The SHA-256 of that release's tarball, per architecture (`amd64`, `arm64`) (required). A machine whose architecture has no entry refuses to install. |
| `releaseBase` | Where releases are downloaded from, `https` only. Default `https://github.com/atgreen/gr8s/releases/download`; a mirror must use the same layout: `<base>/<version>/gr8s-<version without v>-linux-<arch>.tar.gz`. |
| `cloudProvider` | `external` when a cloud controller manager runs on the cluster (see [agent flags](#agent-flags-for-cloud-machines)). |
| `registerWithTaints` | Taints the Node gets when it first registers. Default `node.cluster.x-k8s.io/uninitialized:NoSchedule`, which Cluster API removes once it has applied the Machine's labels and taints; `[]` for none. |
| `agentArgs` | More `gr8s agent` arguments. `--token` and `--token-file` are refused: the token always comes from the generated file. |

The `MachineDeployment` names the template as its bootstrap config, next to its
infrastructure template (`AWSMachineTemplate` and so on):

```yaml
apiVersion: cluster.x-k8s.io/v1beta2
kind: MachineDeployment
metadata:
  name: workers
  namespace: default
spec:
  clusterName: gr8s
  replicas: 3
  template:
    spec:
      clusterName: gr8s
      bootstrap:
        configRef:
          apiGroup: bootstrap.cluster.x-k8s.io
          kind: GR8sConfigTemplate
          name: workers
      infrastructureRef:
        apiGroup: infrastructure.cluster.x-k8s.io
        kind: AWSMachineTemplate
        name: workers
```

The `Cluster` object, its infrastructure cluster, and how Cluster API reaches
the gr8s API to find Nodes come from your infrastructure provider's setup and are
not specific to gr8s. Running Cluster API with gr8s as its own management cluster
is exactly what the outstanding validation has to confirm.

## What happens to each machine's token

A machine reads its cloud-init once, at first boot, so its token is never
replaced. Instead:

- The token works for two hours from issue.
- While the Machine's Node hasn't registered (a slow boot, no capacity), the
  leader extends the same token whenever under half that time is left.
- Once the Node registers, the token has been spent and nothing more happens.
- Deleting the `GR8sConfig` revokes the token if it is still unused. A finalizer,
  `bootstrap.gr8s.io/join-token`, holds the object until that's done.

The token is in the data Secret and nowhere else: not in status, conditions,
events or logs. The Secret records the token's public identifier in the
`bootstrap.gr8s.io/join-token-id` annotation. In an HA cluster every member
accepts the token, once.

Anyone who can read instance user data in the cloud (on AWS,
`ec2:DescribeInstanceAttribute`) can read the token. It's single-use, bound to
one node name and short-lived, so such a reader can enroll at most that one node,
and only before the real machine does.

## Troubleshooting a GR8sConfig

The controller reports on each `GR8sConfig` in a `DataSecretAvailable`
condition:

| Reason | Meaning |
|---|---|
| `Ready` | The data Secret exists. |
| `NoControlPlaneEndpoint` | gr8s knows no endpoint for machines; set `--cluster-api-endpoint`. |
| `InvalidSpec` | The spec is wrong; the message names the field. No token was issued. |
| `SecretConflict` | A Secret with the `GR8sConfig`'s name exists and isn't owned by it. gr8s never overwrites it, and revokes the token it had issued. |

A paused `GR8sConfig`, or one no Machine owns yet, is left alone.

On the machine, cloud-init's own log has the install script's output, and
`journalctl -u gr8s-agent` has the agent's. A machine that never writes
`/run/cluster-api/bootstrap-success.complete` didn't get the agent running.

## Agent flags for cloud machines

The bootstrap provider sets these, but a machine you install by hand with
[`install.sh`](installing.md) can use them too.

| Flag | Meaning |
|---|---|
| `--provider-id ID` | The cloud's ID for this machine, served as the Node's `spec.providerID`. `auto` reads it from AWS (IMDSv2), Azure or GCE instance metadata, in the format each Cluster API provider uses: `aws:///ZONE/INSTANCE-ID`, `azure://` followed by the VM's resource ID, `gce://PROJECT/ZONE/NAME`. With `auto`, the agent retries for about 30 seconds and then fails to start if no metadata service answers. |
| `--cloud-provider external` | The Node registers with the `node.cloudprovider.kubernetes.io/uninitialized:NoSchedule` taint, so nothing is scheduled on it until a cloud controller manager initializes it and removes the taint. |
| `--register-with-taints TAINTS` | Taints for the Node's first registration, `KEY=VALUE:EFFECT` or `KEY:EFFECT`, comma-separated, as the kubelet takes them. |
| `--token-file FILE` | Read the join token from a file, keeping it out of the process list. |

These apply when the Node **first** registers. A taint someone removed later is
not added back when the agent reconnects or restarts.

`spec.providerID` follows upstream's rules: once set it can't be changed or
cleared. A cloud controller manager can write the Node's `status.addresses` and
its topology labels through `nodes/status`; gr8s keeps those addresses across
agent heartbeats and restarts.

## Deleting a Node

Cluster API, cluster-autoscaler and `kubectl delete node` all delete a Node when
its machine goes away. For a Node an agent registered, gr8s:

1. revokes the node's certificates: every certificate issued to that node name
   before the deletion is refused from then on, for sessions and for renewal;
2. ends the agent's session if it is still connected;
3. removes the Node and frees its Pod CIDR for the next node;
4. drops it from the other nodes' routes and overlay peers, and from the image
   distribution tracker.

The old machine can't bring the Node back: its agent keeps retrying and is
refused. To reuse the name, enroll again with a new join token; the new
certificate is accepted despite the revocation.
