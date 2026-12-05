<!--
SPDX-FileCopyrightText: 2026 Anthony Green
SPDX-License-Identifier: Apache-2.0
-->
# Installing and operating gr8s with systemd

The supported installation lifecycle is Linux with systemd. The installer
needs root to write its destinations — it has no explicit root check, and
without root it fails on the first permission error — and requires
`install.sh`, `gr8s-killall.sh`, and `gr8s-uninstall.sh` in the same directory. It installs one role per machine:
`gr8s-server.service` for a combined control plane and node, or
`gr8s-agent.service` for an agent joining an existing server.

The installer writes the binary and lifecycle tools to `/usr/local/bin`, the
selected role's arguments to `/etc/gr8s/server.env` or `/etc/gr8s/agent.env`,
and its unit to `/etc/systemd/system`. Runtime and cluster data belong under
`/var/lib/gr8s`. Uninstall preserves that directory unless purge is explicit.

The release RPM and DEB packages are an alternative to `install.sh`: they place
the binary and `gr8s-killall.sh` in `/usr/bin`, disabled `gr8s-server` and
`gr8s-agent` units in `/usr/lib/systemd/system`, and editable `/etc/gr8s/*.env`
files. The packages and `install.sh` are alternatives, not layers — don't mix
them on one host. See [release packaging](building-and-testing.md).

### The packaged server is a single-machine server

The packaged `/etc/gr8s/server.env`, which gr8 starts, passes `--listen 127.0.0.1`
and leaves `--node-listen` on its loopback default. No other machine can join such a
server, so gr8s offers nothing to the network:

| Listener | Single-machine server | Server other machines join |
|---|---|---|
| Admin API, `--port` (6443) | `127.0.0.1` | `--listen` (default every address) |
| API for Pods, through the `kubernetes` Service | `10.96.0.1:6443` | every address, port 6443 |
| Kubelet, `--kubelet-port` (10250) | `127.0.0.1` | every address |
| Image peers (7444) | `127.0.0.1` | every address |
| Node endpoint, `--node-port` (7443) | `127.0.0.1` | `--node-listen` |

Pods reach the API at the `kubernetes` Service, `10.96.0.1:443`, which leads to
`10.96.0.1:6443`. gr8s puts `10.96.0.1` on its own `gr8s-services` interface on this
host, and the network has no route to it. A gr8 run reaches the API the same way,
through the node's egress proxy. The kubelet's node proxy (`kubectl get --raw
/api/v1/nodes/NODE/proxy/...`) still works, since the API server dials this host's
kubelet on loopback.

A server is single-machine when `--listen` and `--node-listen` are both loopback
addresses, and it has no `--node-address`, no HA members (`--raft-init` or `--join`)
and no browser or virtual nodes. Any other server listens as before.

To let other machines join, edit `/etc/gr8s/server.env`: replace `--listen 127.0.0.1`
with `--node-listen ADDRESS --node-address ADDRESS`, where ADDRESS is this machine's
address on the network the other machines reach it by. Then restart the server with
`sudo systemctl restart gr8s-server` and add agents as below. Don't keep `--listen
127.0.0.1` on its default port when other machines join: the API for Pods then binds
every address on port 6443 and collides with it. To keep the admin API on loopback,
also give it another port, for example `--listen 127.0.0.1 --port 16443`.

The packages don't replace an `/etc/gr8s/server.env` you already have. A server
installed before this change listens on every address until you add `--listen
127.0.0.1` to it.

## Install from a local binary

Build the binary using the [host setup guide](building-and-testing.md#requirements),
or obtain a verified binary. Both server and worker hosts need the
[runtime prerequisites and network access](building-and-testing.md#network-access).
Replace `192.0.2.10` with the server's reachable address. Run the installer with
the full command line that systemd should preserve:

```sh
sudo env \
  INSTALL_GR8S_BINARY="$PWD/build/gr8s" \
  INSTALL_GR8S_MODE=server \
  INSTALL_GR8S_EXEC_ARGS='serve --state-directory /var/lib/gr8s/server --kubeconfig /etc/gr8s/kubeconfig --node-listen 192.0.2.10 --node-address 192.0.2.10' \
  ./install.sh
```

`INSTALL_GR8S_MODE` defaults to `server` when unset, and
`INSTALL_GR8S_EXEC_ARGS` must begin with the subcommand matching the mode —
`serve` for a server, `agent` for an agent — or the installer refuses it.

The server example exposes its node endpoint on TCP 7443. For a machine that
will never accept remote workers, omit `--node-listen` and `--node-address` to
keep that endpoint on loopback. VXLAN uses UDP 4789 between nodes by default.

On the running server, create a one-time token for this worker identity:

```sh
sudo /usr/local/bin/gr8s join-token --state-directory /var/lib/gr8s/server \
  --node-name worker-1
```

The token works once, for that node name, until the `expiresAt` the JSON shows:
a day by default. `--ttl 2h` (or `30m`, `3d`, a number of seconds) sets another
lifetime, and `--ttl 0` makes a token that never expires.

On the worker, set `TOKEN` and `CA_PIN` to the returned JSON `token` and `caPin`
values. Where the token arrives as a file instead (cloud-init writes one), set
`INSTALL_GR8S_TOKEN_FILE` to its path and leave `--token` out: the installer moves
the token into the service's mode-0600 environment file, as it does a `--token`,
and deletes the file once the install has succeeded. Cloud machines that Cluster API
creates are installed this way; see [cloud workers with Cluster API](cluster-api.md). Set `192.0.2.11` to the worker's reachable address. Run from a checkout
containing the installer and lifecycle scripts plus the binary:

```sh
TOKEN='REPLACE_WITH_TOKEN'
CA_PIN='REPLACE_WITH_CA_PIN'
sudo env \
  INSTALL_GR8S_BINARY="$PWD/build/gr8s" \
  INSTALL_GR8S_MODE=agent \
  INSTALL_GR8S_EXEC_ARGS="agent --server 192.0.2.10:7443 --node-name worker-1 --state-directory /var/lib/gr8s/agent --node-address 192.0.2.11 --token $TOKEN --ca-pin $CA_PIN" \
  ./install.sh
unset TOKEN CA_PIN
```

The worker persists its own key and certificate in its state directory. Subsequent
starts use that identity rather than consuming the token again. If first enrollment
fails after a token is consumed, inspect the worker's state and logs before issuing
a replacement. On the server, check that both nodes become Ready:

```sh
sudo kubectl --kubeconfig /etc/gr8s/kubeconfig get nodes -o wide
sudo systemctl status gr8s-server.service --no-pager
```

Use `sudo systemctl status gr8s-agent.service --no-pager` and
`sudo journalctl -u gr8s-agent.service -n 100 --no-pager` on the worker to diagnose
startup or enrollment failures.

`INSTALL_GR8S_EXEC_ARGS` is stored in a systemd environment file. Quotes,
backslashes, tabs, and newlines are rejected instead of being reinterpreted.

A `--token TOKEN` pair in `INSTALL_GR8S_EXEC_ARGS` is not kept in the command
line, where any local user could read it from `/proc/PID/cmdline`. The installer
removes it from `GR8S_EXEC_ARGS` and writes it as `GR8S_JOIN_TOKEN` in the same
environment file, which only root can read (mode 0600). `gr8s agent` and
`gr8s serve` read `GR8S_JOIN_TOKEN` when no `--token` is given, and remove it
from their environment so the processes they start don't inherit it. When you
run gr8s without the installer, use `--token-file FILE` (a file only root can
read) or `GR8S_JOIN_TOKEN` instead of `--token`. An installation made by an
earlier installer still has the token in `GR8S_EXEC_ARGS`; the token is spent at
first enrollment, but you can run the installer again to move it.

`INSTALL_GR8S_ASSET_ROOT` names the directory the lifecycle scripts are read
from when they are not beside `install.sh`. `INSTALL_GR8S_ROOT` prefixes every
installed path — binary, configuration, and unit directories — which is how
the rootless install contract suite installs into a scratch tree.

## Add a node by pasting one command

`gr8s dashboard` has a Nodes tab. Its **Add node** asks for the new node's name and
how long the command should work (an hour by default), and shows a command to run
as root on the new machine. It then watches the node join and turn Ready. The same
command comes from the API: create a `NodeJoin`, and its `status.command` is the
script. Nothing is stored but the join token, so a `NodeJoin` can only be created.

```sh
kubectl create --raw /apis/gr8s.io/v1/nodejoins -f - <<'EOF' | jq -r .status.command
{"apiVersion": "gr8s.io/v1", "kind": "NodeJoin",
 "metadata": {"name": "worker-3"}, "spec": {"ttlSeconds": 3600}}
EOF
```

The command downloads the release the control plane runs from GitHub and checks
every file before running any of them. The executable must match the SHA-256 of the
control plane's own executable. `install.sh` and the lifecycle scripts must match
the digests built into it. The command then runs `install.sh` as an agent, with
`--server`, `--node-name` and `--ca-pin` set. The token goes into a mode-0600 file,
never onto a command line. It is single-use, bound to the node name, and works until
`status.expiresAt`. A `NodeJoin` is refused for a name a node already has.

Limits:

- The new machine must have the control plane's architecture. That is the only
  executable whose digest the cluster knows.
- The control plane must run a released gr8s, not a development build.
- `--server` is the endpoint machines are told to reach, the same one Cluster API
  machines get: `serve --cluster-api-endpoint`, else every HA member's node
  endpoint, else `--node-address` on the node port.

Creating `nodejoins` in the `gr8s.io` group is the permission to add nodes. Grant it
only to people who may add machines to the cluster. In HA, any member answers: a
follower carries the create to the leader, which publishes the token to every
member.

## Install a checksum-pinned release

Without `INSTALL_GR8S_BINARY`, a SHA-256 digest is mandatory. Supply either an
explicit asset URL:

```sh
sudo env \
  INSTALL_GR8S_URL=https://downloads.example/gr8s \
  INSTALL_GR8S_SHA256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef \
  INSTALL_GR8S_MODE=server \
  INSTALL_GR8S_EXEC_ARGS='serve --state-directory /var/lib/gr8s/server --kubeconfig /etc/gr8s/kubeconfig' \
  ./install.sh
```

or a release tag through `INSTALL_GR8S_VERSION`. Version downloads resolve to
`https://github.com/atgreen/gr8s/releases/download/VERSION/gr8s-linux-ARCH`,
where x86-64 maps to `amd64` and AArch64 maps to `arm64`. `INSTALL_GR8S_ARCH`
overrides the detected architecture, and `INSTALL_GR8S_RELEASE_BASE` replaces
the GitHub download base that the version and asset name are appended to.
Curl follows
redirects, treats HTTP failures as errors, and retries transient failures. The
download is copied to destination-local staging and its digest is checked
before any installed file is published.

## Upgrade and recovery

To upgrade a control plane that has several members, upgrade one member at a
time and wait until it is ready before the next. Take the leader last, and
hand its leadership to a voter that is already upgraded first, so that the
other members do not have to notice its silence and hold an election:

```sh
gr8s member list                          # shows which member leads
gr8s member transfer-leadership NAME      # NAME is an upgraded voter
```

Members that ran a release from before every member numbered objects alike
bring their numbering together once, when the last of them has been upgraded:
clients see each object modified once, and a watch on Pods or Nodes lists
again. See [HA consistency](high-availability.md).

### Upgrading with `gr8s upgrade`

`gr8s upgrade` does the same, host by host, through the cluster API. Each release
is published as a signed OCI artifact, `ghcr.io/atgreen/gr8s-packages:VERSION`,
holding its RPMs, DEBs and executables. A host installs the one it was installed
from, and only after checking the release's Ed25519 signature against the release
keys the gr8s it runs carries.

```sh
gr8s upgrade plan  --to v1.37.2-gr8s.8    # what would happen; changes nothing
gr8s upgrade apply --to v1.37.2-gr8s.8    # do it, after asking
gr8s upgrade status                       # how far it has come
gr8s upgrade rollback                     # each host back to the release it ran
```

`apply` upgrades the voters one at a time, the leader last after handing its
leadership on, then the agents, and waits for each host to come back on the
release. It refuses a step that would leave too few votes for a quorum while a
voter restarts; `--allow-quorum-loss` accepts the outage instead. A node that is
away is upgraded when it returns. A witness needn't run the release, since it
stores the log without reading it, and `apply` leaves it be: upgrade a
`gr8s witness` with `sudo gr8s upgrade self --to VERSION` on its host, and
[miniwit](../miniwit/README.md) by replacing its binary. Progress is kept in a
`ClusterUpgrade` (`kubectl get clusterupgrades`), so running `apply` again
carries on from where it stopped.

When every voter runs the release, `apply` finalizes the upgrade: the cluster may
then use the store and log formats the release introduces. A member running a
release too old for those formats refuses to start, saying so. `rollback` is
possible only until then.

For a cluster that can't reach ghcr.io, copy a release to your own registry, then
name it there:

```sh
gr8s upgrade mirror --from v1.37.2-gr8s.8 --to registry.example:5000/gr8s/packages:v1.37.2-gr8s.8
gr8s upgrade apply --to registry.example:5000/gr8s/packages:v1.37.2-gr8s.8
```

Hosts check the registry's certificate as they check it for images (`--registry-ca`
on `serve` and `agent`). A host running a gr8s from before `gr8s upgrade` must be
upgraded once with `sudo gr8s upgrade self --to VERSION`, or as below.

### Upgrading by hand

Re-run `install.sh` with the replacement binary or release digest and the
desired persisted arguments. The installer retains exactly one prior binary as
`/usr/local/bin/gr8s.previous`, atomically publishes the new files, restarts the
service, and waits for systemd readiness. A failed systemd operation or service
readiness check restores the binary, configuration, unit, role, and lifecycle
tools from the previous installation. A first installation that never becomes
ready is removed rather than left half-installed.

The default readiness deadline is 30 seconds and the service must remain active
continuously for two seconds before publication succeeds. The default bound for
rollback systemctl calls is 45 seconds, longer than the generated unit's
30-second stop timeout. `INSTALL_GR8S_READY_TIMEOUT`,
`INSTALL_GR8S_STABILITY_WINDOW`, and `INSTALL_GR8S_SYSTEMCTL_TIMEOUT` tune these
limits. After a failed upgrade, inspect the service before retrying:

```sh
systemctl status gr8s-server.service
journalctl -u gr8s-server.service
sha256sum /usr/local/bin/gr8s /usr/local/bin/gr8s.previous
```

## Stop, clean up, and uninstall

`gr8s-killall.sh` stops only the two known gr8s services, kills processes in
those units and the containers their shims started, unmounts paths owned
beneath `/var/lib/gr8s`, and removes `/run/gr8s`. It preserves configuration, installed binaries, persistent data,
and unrelated host services and mounts.

```sh
sudo /usr/local/bin/gr8s-killall.sh
sudo /usr/local/bin/gr8s-uninstall.sh
```

Uninstall disables and removes the units, binary, lifecycle tools, and
`/etc/gr8s`, but preserves `/var/lib/gr8s`. Destructive data removal requires
the explicit purge form:

```sh
sudo /usr/local/bin/gr8s-uninstall.sh --purge
```

Both cleanup commands are idempotent and report a nonzero status when a scoped
systemd or mount operation genuinely fails. Resolve that failure and rerun the
same command; uninstall refuses to delete the installation when its preliminary
cleanup fails.

## Validation

The rootless contract suites are:

```sh
python3 scripts/test_install_lifecycle.py
python3 scripts/test_uninstall_lifecycle.py
```

Real service acceptance is intentionally destructive and only for a disposable
systemd VM. Copy the repository lifecycle scripts and a native binary into the
VM, then run:

```sh
sudo python3 scripts/test-install-lifecycle-systemd.py \
  --binary /root/gr8s \
  --output /root/install-lifecycle.json \
  --i-understand-this-is-a-disposable-vm
```

The script refuses non-root and non-systemd hosts. It emits machine-readable
evidence for installation, enablement, successful upgrade, failed-upgrade
rollback, killall, data-preserving uninstall, and explicit purge.
