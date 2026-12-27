# Agent egress control and credential injection

> **Status:** implemented (podster-wv1w, 2026-11-25), with the differences and
> limits listed under *As built* at the end. The design below is as proposed.

## Goal

Make gr8s a safe place to run AI agents: a prompt-injected agent should have
nothing worth stealing and nowhere to send it. Two capabilities, both declared as
Kubernetes resources and enforced by the gr8s node agent:

1. **Egress control by hostname.** A selected Pod reaches only the hosts its
   policy names, and nothing leaves by another route: not raw TCP, not QUIC, not
   DNS queries.
2. **Credential injection.** The Pod never holds a real API key or token. The
   node agent adds the credential, from a Secret, to requests bound for the
   destinations a policy names, and only those.

`gr8` (see the podster-0ii epic) is the first consumer, but nothing here is
specific to it: an agent Deployment elsewhere in the cluster gets the same
protection from the same resources, selected by label.

## Threat model

The agent process is assumed hostile after a prompt injection: it runs arbitrary
code as the Pod's user, may be root inside its container, and wants to send a
secret, or data it read, to an attacker. It may ignore `HTTPS_PROXY`, open raw
sockets, use QUIC, encode data in DNS query names, or send a valid credential to
an allowed host that the attacker controls an account on (a GitHub gist).

Out of scope: a compromised node agent (it already holds the node's Secrets),
timing side channels, and data the agent sends *inside* a request to an allowed
destination with its own credential (an LLM API call carrying the stolen data in
its prompt). The last is why the allowlist should be as narrow as the task allows.

## Prior art

| Project | Shape | What we take |
|---|---|---|
| [network-policy-api `ClusterNetworkPolicy`](https://network-policy-api.sigs.k8s.io/reference/spec/) v1alpha2 | Cluster-scoped, tiered policy; experimental `domainNames` egress peer, Accept rules only | Serve it natively for hostname egress, as gr8s serves cert-manager |
| [OpenKruise Agents `SecurityProfile`](https://openkruise.io/kruiseagents/user-manuals/security/credential-injection) (`agents.kruise.io/v1alpha1`) | Label selector; rules matching domains, paths, methods, schemes; `tokenTransformation` rewrites named headers from a Secret; fail-closed | The resource shape for credential injection (see the decision below) |
| [Agent Substrate](https://github.com/agent-substrate/substrate) egress | Per-actor `EgressPolicy` in its own gRPC API (not Kubernetes objects); TLS-terminating gateway; DNS relay that forwards only policy names | DNS gating; the trust-bundle approach |
| [kubernetes-sigs/agent-sandbox](https://agent-sandbox.sigs.k8s.io/docs/use-cases/examples/network-policy-api-sandbox/) | `Sandbox`/`SandboxTemplate`; NetworkPolicy per template; ClusterNetworkPolicy for cluster-wide egress | Confirms ClusterNetworkPolicy as the upstream egress story |
| [KeyFence](https://github.com/atgreen/keyfence) | Per-user MITM proxy swapping opaque `kf_` tokens | The design pressure: destination-locked credentials, audit, fail-closed |

## Resources

### 1. NetworkPolicy: addresses and ports

Unchanged. A namespace that runs agents should carry a default-deny egress
policy. This depended on fixing security deviation F5 (podster-5hv.10, done):
DNS, the API server and the node's own address used to bypass egress policy.

### 2. ClusterNetworkPolicy: hostnames

gr8s serves `policy.networking.k8s.io/v1alpha2` `ClusterNetworkPolicy` natively
(do not also install the upstream CRDs; see *Built-in APIs* in `gr8s skill`). The
first scope is what agent egress needs: Pod selection by namespace and Pod
labels, egress rules with `domainNames` (Accept), CIDR and Pod peers, and a
lower-precedence Deny to turn the accepts into an allowlist.

```yaml
apiVersion: policy.networking.k8s.io/v1alpha2
kind: ClusterNetworkPolicy
metadata: {name: claude-egress}
spec:
  tier: Admin
  priority: 10
  subject:
    pods:
      namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: gr8}}
      podSelector: {matchLabels: {gr8s.io/gr8-command: claude}}
  egress:
  - action: Accept
    to:
    - domainNames: [api.anthropic.com, platform.claude.com, raw.githubusercontent.com]
  - action: Deny
    to: [{networks: ["0.0.0.0/0", "::/0"]}]
```

Field names follow the v1alpha2 reference; verify them against the current
release before implementing. `domainNames` is experimental upstream.

**Enforcement differs from upstream's DNS-snooping implementations on purpose.**
Allowing the IP addresses a name resolved to is weak here: most API hosts sit
behind shared CDN addresses, so the IP admits every other site on it. gr8s
instead sends a selected Pod's TCP connections to the node egress proxy (below),
which admits a connection by its TLS SNI or HTTP `Host`, never by its address.

### 3. Credential injection

The real credential stays in a Secret. A policy binds it to destinations and
Pods. The proxy overwrites the named header on matching requests, whatever the
agent sent; the agent only needs *some* value so its client sends the header.

```yaml
apiVersion: v1
kind: Secret
metadata: {name: anthropic, namespace: gr8}
stringData: {apiKey: sk-ant-...}
---
apiVersion: agents.kruise.io/v1alpha1     # see the decision below
kind: SecurityProfile
metadata: {name: claude-anthropic, namespace: gr8}
spec:
  selector:
    matchLabels: {gr8s.io/gr8-command: claude}
  rules:
  - name: anthropic-api-key
    match:
    - domains: [api.anthropic.com]
      schemes: [https]
      paths: [{type: Prefix, value: /v1/}]
    actions:
      tokenTransformation:
        type: ApiKey
        failStrategy: Block
        credentialRef: {secret: {name: anthropic}}
        apiKey:
          targetHeaders: {names: [x-api-key]}
          value: {template: "{{ .Token }}"}
```

**Decision: whose API group.** Two options:

- *A compatible subset of OpenKruise's `SecurityProfile`* (recommended). It is the
  closest existing Kubernetes-native shape, and serving it natively follows the
  cert-manager precedent: manifests carry over between gr8s and Kruise Agents
  clusters. gr8s would accept only what it implements (selector, `match` with
  domains/paths/methods/schemes, `tokenTransformation` `ApiKey` with
  `targetHeaders.names` and a `{{ .Token }}` template, `credentialRef.secret`,
  `failStrategy: Block`) and reject the rest at admission. Risks: it is
  `v1alpha1` in a project gr8s doesn't control, and a cluster that also installs
  Kruise Agents would register the group twice.
- *A gr8s group* (`egress.gr8s.io/v1alpha1`) with the same field names, so a
  later move to an upstream standard, if one appears, is a rename.

### 4. Trusting the proxy's CA

Injection needs TLS termination for the hosts that carry a credential. Any other
Pod's other allowed hosts pass through undecrypted, by SNI; a gr8 sandbox's are
terminated too, so every request it makes is seen (section 5). The node
agent signs per-host certificates from a gr8s CA published as a
`ClusterTrustBundle` (for example `gr8s.io:egress`). A Pod trusts it through a
projected `clusterTrustBundle` volume combined with the system roots, plus
`SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE` and `GIT_SSL_CAINFO`.
gr8s already serves both pieces. `gr8` does this automatically for its
sandbox; other Pods declare the volume themselves.

### 5. gr8 sandbox profiles

Which host paths a command gets is `gr8`-specific and has no upstream analog
(agent-sandbox's `SandboxTemplate` describes a Pod, not grants into a user's
home), so it is a gr8s resource:

```yaml
apiVersion: gr8.gr8s.io/v1alpha1
kind: SandboxProfile
metadata: {name: claude}
spec:
  commands: [claude]
  home:
    readWrite: [.claude, .claude.json]
    readOnly: [.gitconfig, .config/git]
  env:
    ANTHROPIC_API_KEY: gr8s-injected   # a placeholder the proxy overwrites
```

`gr8` reads the profile for its command from the cluster in place of its
built-in table. The Pod's labels then select the egress and credential policies
above; `gr8` needs no policy logic of its own.

`spec.egress` is read by the node, not by `gr8` (podster-wv1w.11). It says how the
node egress proxy treats the command's connections:

```yaml
spec:
  commands: [claude]
  namespaceSelector: {matchLabels: {team: a}}   # optional: only these namespaces' gr8 Pods
  egress:
    tls: Terminate              # the default; Passthrough relays TLS undecrypted
    passthroughHosts: ["*.pinned.example"]       # for clients that pin certificates
    enforcement: Enforce        # the default; Audit reports a broken rule and forwards
```

With `Terminate` the proxy presents a leaf from the egress CA for every allowed host,
relays HTTP/1.1 request by request, and reports each request (method, host, path,
status, injected rule) to the flow stream. A WebSocket is relayed after its upgrade.
A rule a request breaks (today a `Host` other than the name the connection was
admitted by) is refused under `Enforce` and reported, with the reason, under `Audit`.
A node without the egress CA relays the TLS undecrypted. The node chooses the profile
by the Pod's `gr8s.io/gr8-command` label and its namespace's labels: among profiles
naming the command, one whose `namespaceSelector` matches wins over one without, then
the first by name. `gr8` chooses the same profile for the home grants, so one profile
governs both. HTTP/2 is not offered to the client (it falls back to HTTP/1.1); a
client that only speaks h2, or pins certificates, needs a passthrough host. So does a
server that speaks only TLS 1.2: the proxy's upstream TLS is TLS 1.3 only, and it
answers a request to such a host with a 502 that says so, and reports it to the flow
stream (podster-2rmp). A passthrough host is relayed undecrypted, so no credential is
injected and no request is reported for it.

## Enforcement in the node agent

**Why the node agent, not a sidecar.** The node agent is already authorized to
read the Secrets of the Pods it runs, so injecting credentials for those Pods
gives it no new authority. A sidecar proxy in the Pod can be bypassed by a
container with `NET_ADMIN` (a documented limit of OpenKruise's sidecar), needs
Pod-spec injection, and fails for Pods taken from a warm pool. In the node agent,
none of these apply.

- **Capture.** For a Pod selected by any egress or injection policy, the agent's
  cgroup connect hook (the mechanism the Service load balancer already uses)
  rewrites every outbound TCP connect to the node egress proxy, recording the
  original destination by socket cookie. UDP 443 is refused, so QUIC clients
  fall back to TCP. Other UDP and raw sockets follow NetworkPolicy, which denies
  them by default.
- **Admission.** The proxy reads SNI (TLS) or `Host` (HTTP) and admits the
  connection only if a policy for that Pod names the host. It never admits by
  destination address.
- **Injection.** For hosts with a matching injection rule, the proxy terminates
  TLS with a certificate for that host, applies the rule's header rewrite with
  the Secret's current value, and opens a fresh TLS connection to the origin.
  A missing or unreadable Secret fails closed (`failStrategy: Block`). A gr8
  sandbox's connections are terminated the same way for every allowed host, so
  each request is seen, unless its SandboxProfile asks for passthrough
  (section 5).
- **Pod identity** comes from the socket's cgroup, which the kernel binds at
  socket creation, not from the source address.
- **DNS.** For a selected Pod, the node DNS server forwards only names its
  policies name (wildcards at a label boundary) and answers `REFUSED` for the
  rest, so query names stop being a channel. This replaces the F5 bypass for
  these Pods.
- **Authorization.** The node authorizer must let the agent read a Secret that
  an injection policy references, for a Pod bound to that node, and nothing
  more. This extends the graph that already covers volume and env Secrets.
- **Reuse.** TLS termination, certificate minting and HTTP forwarding come from
  the Gateway proxy (`src/controllers/gateway-proxy.lisp`); SNI routing from
  `gateway-router.lisp`.

## Observability

Every decision is a flow event in the existing flow stream, its OTLP export and
`observe_flows` (podster-5hv.11), and the dashboard's Network view draws each on
the Pod's edge to the site it named, refusals in red:

- a **connection**: the host it was admitted or refused by, the deciding rule;
- a **request** the proxy relayed (terminated or injected): method, host, path
  without its query, status, the rule that injected a credential (never the
  credential), and under Audit the rule it broke (`l7.audit`);
- a **DNS answer or refusal** for a name outside the cluster zone, so a lookup
  refused before any connection still shows.

That is the per-run audit trail: what this agent asked for, and what it was
refused.

## Binary-scoped rules

Policy says where a sandbox may go. A SandboxProfile can also say which of its programs
may go there (podster-wv1w.13):

```yaml
spec:
  commands: [claude]
  egress:
    binaries:
    - hosts: [api.github.com, "*.githubusercontent.com"]
      paths: [/usr/bin/gh, /usr/bin/git]
```

A host an entry names may be reached only by a connection whose program, or one of its
parents within the Pod, matches one of the entry's paths (`*` within a path segment,
`**` across them). Hosts no entry names are left to policy, which always decides first:
a binaries rule only narrows. Under `enforcement: Audit` a mismatch is reported in
`l7.audit` and allowed.

The node finds the program from the Pod's own `/proc`. The proxy knows the client's
address and port; in the Pod's network namespace, `/proc/PID/net/tcp` gives the
socket's inode for that pair; among the processes in the Pod's containers' cgroups,
the one holding `socket:[inode]` opened it, and `/proc/PID/exe` names its program,
then its parents'. A lookup that finds nothing matches no path. Each connection event
names the program (`l7.process`), so `gr8s doctor observe` shows which program in a
sandbox reached what.

A path is the program's real file as the sandbox sees it, with symlinks resolved:
`/usr/bin/gh`, or for a Homebrew curl `/home/linuxbrew/.linuxbrew/Cellar/curl/*/bin/curl`
(`/proc/PID/exe` names the file run, not the link the shell found). A script runs as
its interpreter: name `/usr/bin/python3*`, not the script. The program is identified by path, not by content; a sandbox that can write a
file at a listed path could run its own program there, so list paths it can't write.

## OAuth refresh at the proxy

An OAuth login's access token expires, and the client refreshes it with its refresh
token, which a sandbox holds only as a stand-in. A SecurityProfile rule of the
gr8s-specific type `OAuthRefresh` (podster-kn03) handles the exchange for the token
endpoint it matches:

```yaml
- name: anthropic-oauth-refresh
  match:
  - domains: [platform.claude.com]
    schemes: [https]
    methods: [POST]
    paths: [{type: Prefix, value: /v1/oauth/token}]
  actions:
    tokenTransformation:
      type: OAuthRefresh
      failStrategy: Block
      credentialRef: {secret: {name: login-claude}}
      oauthRefresh: {accessTokenKey: accessToken, refreshTokenKey: refreshToken}  # the defaults
```

1. The proxy reads the request body (JSON or a form). For a `refresh_token` grant
   carrying a stand-in, it puts the Secret's real refresh token in its place and drops
   `Accept-Encoding`, so the response comes back readable.
2. From a successful response it takes `access_token`, `refresh_token` and
   `expires_in`, and hands the client the body with stand-ins in their place. A
   response still encoded is refused with 502 rather than passed on unread.
3. The node keeps the new tokens and injects the new access token at once. It sends
   them to the server in a `CredentialRotation` message; the server writes them, and
   `expiresAt`, into the Secret only for a Pod bound to that node that an `OAuthRefresh`
   rule of a selecting SecurityProfile names with that Secret. The node's copy serves
   until the Secret changes.
4. `gr8`, while `gr8 claude` runs, keeps the Secret and the host's credentials file in
   step, the later `expiresAt` winning both ways: the refresh retired the file's old
   refresh token, so the host's own `claude` needs the new one.

The sandbox's stand-in file keeps the real expiry, so the client refreshes on time.

## Not in the first version
- Credentials used locally to sign (AWS SigV4, minted JWTs).
- Namespaced hostname rules: `ClusterNetworkPolicy` is cluster-scoped, so a
  namespace owner can't write one. Add a namespaced form only if needed.

## Milestones

1. F5: gate the DNS, node and API-server bypasses with policy (podster-5hv.10).
2. Serve `ClusterNetworkPolicy` v1alpha2 for the scope above.
3. Node egress proxy: capture, SNI/Host admission, QUIC refusal, DNS gating.
4. Credential injection: the injection resource, node-authorizer grant, TLS
   termination, the egress `ClusterTrustBundle`.
5. gr8: `SandboxProfile`, trust bundle and placeholder env in the sandbox,
   policies selected by the Pod's labels.
6. Request-level flows in the dashboard.
7. OAuth subscription tokens.

## As built

- **Secrets reach nodes with Pod assignments**, not through a new node-authorizer
  rule: the control plane adds the Secrets of the SecurityProfiles selecting a Pod to
  that Pod's assignment, and the node accepts them only when a profile in its snapshot
  selects the Pod. The scoping is the one proposed above.
- **One cluster-wide egress CA** (`kube-system/gr8s-egress-ca`), carried to every node
  in its snapshot, so any node can mint leaves for the Pods it runs. A per-node CA,
  so one node's key can't mint for another's Pods, is follow-up work.
- **Synthetic addresses** (podster-wv1w.8, after OpenShell's policy DNS). A Pod with a
  hostname allowlist gets answers from `198.18.0.0/15` that stand for the names, and may
  reach only that range by TCP; the proxy reads the name from the dialled address, so
  protocols that name nothing (Postgres, Redis, SSH) are admitted by name, it dials only
  the real addresses pinned with the answer, and it refuses a TLS SNI that names
  another host. A mapping is keyed by address for the whole node, not by Pod: every
  connection is decided by the dialling Pod's current policy, so a guessed address
  reaches nothing its real one wouldn't. For the same reason a Pod that loses its
  allowlist keeps reaching cached answers through the proxy, decided by its new policy,
  so there is no separate grace period. Pods captured only by a SecurityProfile keep
  real answers and SNI/Host admission. Only A answers are synthesized; AAAA and other
  types get no data. UDP other than DNS and QUIC's 443 is still left to address policy.
  A node whose own address is in `198.18.0.0/15` is not detected.
- **Names the node pins inside the cluster.** The rebinding guard refuses any name
  whose answers are all the cluster's own addresses, with two exceptions that the node
  answers itself. `kubernetes.gr8s.internal` is the in-cluster API (podster-1prn).
  `registry.gr8s.internal` is the cluster's image registry (podster-zouh): the
  ClusterIP of the one Service labelled `gr8s.io/registry: "true"` (none, if
  several are: a second label can break the name, never take it over), read again whenever the name's mapping
  expires. With no such Service it is NXDOMAIN, never looked up upstream. The
  administrator chooses the address by labelling a Service; no resolver does. Its
  upstream TLS is verified against the cluster CA alone, as the Service's
  `gr8s.io/registry-server-name` annotation or `NAME.NAMESPACE.svc`. A missing CA
  refuses the connection. A Pod reaches it only when its policy names the host, so a
  builder's Gr8Run lists `registry.gr8s.internal` and holds a credential for it, which
  the proxy swaps into its requests.
- **A gr8 sandbox is always confined** (podster-1mzb). A Pod labelled
  `gr8s.io/gr8-command` is captured and synthetic whether or not a policy names hosts,
  and its egress ends with a built-in Deny of `0.0.0.0/0` and `::/0` (`gr8-sandbox`)
  below every policy's rules, so it reaches what Admin rules, its NetworkPolicy and
  Baseline rules allow and nothing else. With no policy, its DNS answers nothing outside
  the cluster zone and it reaches only the egress proxy. Its host-redirect table holds
  the proxy alone: the API server and the node's own addresses, which other Pods reach
  past policy (podster-5hv.10), are decided by policy for it.
- **`gr8 --allow NAME`** (podster-xazj) creates a ClusterNetworkPolicy named after the
  run's Pod that accepts NAME for that Pod alone, selected by its `gr8s.io/gr8-run`
  label, and deletes it when the Pod goes. Whether a user may is RBAC on
  `clusternetworkpolicies`; nothing on the Pod widens its own egress.
- **The command waits for its policy** (podster-ae08). A gr8 Pod has the readiness gate
  `gr8s.io/NetworkReady`. The node reports it True once the view its policy, capture and
  DNS gate are written from has the Pod's address, and gr8 starts the command when the
  Pod is Ready. Before, a command's first lookups could fail for up to half a second.
  gr8 gives a node that never reports the condition two seconds. Two things made that
  window: the control plane resolved a policy's subject only from Pods with an address,
  so the node learned a new Pod was selected one round trip after its address; and a
  deleted Pod's address, already given to a new Pod, could still resolve to the old
  Pod. A subject is now resolved from every nonterminal Pod, and a live Pod owns an
  address over one being deleted or finished.
- **Capture is IPv4.** A captured Pod's IPv6 TCP is left to address policy.
  Private, shared and link-local destinations are exempt from capture (address policy
  applies to them as before), and a captured Pod can't reach a public address by IP
  alone: the redirect keeps the port, not the address.
- **Stand-ins are bound to their hosts** (podster-wv1w.12). Every stand-in a gr8
  sandbox holds contains `gr8s-injected`. In a request the proxy relays (terminated or
  injected), a header still carrying one after its rule, if any, has injected is
  refused with 403 and a body naming the header, the request and the hosts the Pod's
  credentials are bound to; under Audit it is reported (`l7.audit`) and forwarded,
  since a stand-in is worthless where it isn't swapped. The client learns why instead
  of the server answering 401.
- **Stand-ins in KeyFence's shape** (podster-wv1w.30). A policy credential's stand-in
  is `gr8_` and 32 hex digits, after any prefix shaping it like the real token
  (`gho_gr8_...`): KeyFence's `kf_` form, with gr8's own prefix so a real KeyFence token
  passes through. The older `gr8s-injected-` form is still known, and logins'
  placeholders still hold `gr8s-injected` (podster-wv1w.28). Each stand-in is minted for
  one run and recorded on that run's own Secret, which gr8 deletes when the run ends
  (and which the run's Pod owns, so it goes with the Pod even if gr8 doesn't): a stand-in
  copied out of a finished run is swapped for nothing. It is swapped only in requests from
  its run's Pod, found by source address, which is the binding KeyFence gets from a
  cgroup. The annotation `gr8s.io/stand-in-expires` (RFC 3339, UTC) ends it sooner; past
  it, or unreadable, a request carrying it is refused.
- **Client certificates** (podster-wv1w.32). A SecurityProfile rule whose
  `tokenTransformation` is `type: ClientCertificate` names a `kubernetes.io/tls` Secret;
  the proxy presents its `tls.crt` and `tls.key` on the upstream handshake for the rule's
  hosts, and the Pod never holds the key. A certificate covers the whole connection, so
  a match narrowed to paths or methods is dropped rather than widened. A Secret missing
  or unreadable refuses the connection. A proxied upstream never resumes a TLS session:
  pure-tls keeps one ticket per host for the whole process, and a resumed session skips
  client authentication, so another Pod could otherwise ride on this one's certificate.
- **SSH keys** (podster-wv1w.31). A SecurityProfile rule whose `tokenTransformation` is
  `type: SSHKey` (optionally `sshKey: {user: git, ports: [22, 443]}`) names a Secret
  holding `ssh-privatekey` and the host's `known_hosts`. A captured connection to the
  rule's host on one of its ports (22 when it lists none, podster-wv1w.36) goes to
  `gr8s-ssh`, a Go helper started for that connection, after one
  JSON line of what to do. It answers as the host with a fresh host key certified by the
  node's egress CA, which the sandbox trusts as an `@cert-authority`; it asks the
  sandbox for no authentication, since the Pod is already known by its address, as for
  an HTTP credential. It connects to the host with the real key once the host's key
  matches a known one, and bridges the command. It bridges an `exec`, which is what git
  uses, or a shell, with a terminal when the client asks for one (`pty-req`), and passes
  on the terminal's size changes and signals while it runs (podster-vwqy). Nothing is
  forwarded: no ports, agent or X11. An SSH rule doesn't make the proxy terminate
  the host's TLS, and on a port it lists, the connection is the bastion's even where
  another rule would inject into HTTPS (`ssh.github.com` on 443 is SSH). The host's
  key is looked up for that port, so a port other than 22 needs a `[host]:port` entry
  in known_hosts. A missing key, known_hosts or CA refuses the connection.
- **Signing keys** (podster-0ii.4). A rule whose `tokenTransformation` is
  `type: SigningKey` (optionally `signingKey: {namespaces: [git]}`, git by default)
  names a Secret holding `ssh-privatekey`, and takes no `match`: it is for no host.
  The node listens at `/run/gr8s/ssh-agent.sock`, outside the state directory so a
  gr8 sandbox can reach it, and gr8 points the sandbox's `SSH_AUTH_SOCK` there and
  sets git's `gpg.format=ssh`. Who connects is the kernel's word: SO_PEERCRED's PID,
  found among the processes of a Pod's containers, names the Pod, and only a Pod a
  SigningKey rule selects gets an agent. Its connection goes to `gr8s-ssh agent`,
  which lists that one key and signs SSHSIG blobs (what `ssh-keygen -Y sign` asks
  for) in the rule's namespaces and nothing else: not an SSH login's session, so the
  key logs in nowhere, and not another namespace. It takes and removes no keys. Each
  signature is a flow event of type `signature` naming the rule, the namespace, the
  key's fingerprint and the hash of what was signed. The key should be one of its own,
  registered as a signing key, so the sandbox's commits verify but stay
  distinguishable from the user's: a stolen agent signs only commits, for as long as
  the run lasts.
- **Domain fronting.** A TLS connection the proxy doesn't terminate is admitted by its
  SNI; a different Host inside it reaches whatever that server routes it to. Hosts
  with an injected credential, and a gr8 sandbox's hosts, are terminated, and their
  Host is checked (refused under Enforce, reported under Audit).
- **The DNS gate** is a small server on the proxy address: cl-dns-proxy's hooks don't
  see the client, so captured Pods' DNS is redirected to the gate, which relays allowed
  names to the node DNS server.
- **OAuth logins** (podster-wv1w.7, kn03, .20): `gr8 --login NAME` stores any tool's
  login described by its file, token key paths, expiry, inject hosts and token
  endpoint (claude is built in; others in `~/.config/gr8/logins.yaml`) as the Secret
  `login-NAME` with a SecurityProfile that injects the access token and handles the
  refresh exchange at the proxy. The sandbox sees the tool's file with stand-ins at
  the token keys and the real expiry, so it refreshes on time; gr8 keeps the Secret
  and the host's file in step, the later expiry winning.
- **Verification.** Unit and in-process tests cover policy compilation, the proxy
  (pass-through, refusal, cleartext and TLS injection), the DNS gate, the CA and the
  APIs; the endpoint guard, socket hooks and sk_lookup steering ran on a real kernel
  (`test-endpoint-policy-kernel`, `test-service-lb-program --kernel`,
  `test-egress-steering-kernel`). A full multi-node run in VMs is follow-up work
  (podster-62dq).
