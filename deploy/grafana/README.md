# gr8s in Grafana

`gr8s-dashboard.json` shows gr8s's control-plane members: the process's CPU and
memory, the Lisp heap and garbage collection, Raft (who leads, the term, commit,
replication and apply lag), the API (requests, p99 latency, 5xx), the controllers
and the datastore. gr8s runs on the host, not in a container, so the stock
Kubernetes dashboards see its load only as whole-node CPU.

It reads `job="apiserver"`, gr8s's `https://NODE:6443/metrics`. Scrape that only on
nodes that run a control-plane member; an agent-only node has nothing on 6443:

```yaml
- job_name: apiserver
  scheme: https
  authorization: { type: Bearer, credentials_file: /var/run/secrets/kubernetes.io/serviceaccount/token }
  tls_config: { insecure_skip_verify: true }
  kubernetes_sd_configs: [{ role: node }]
  relabel_configs:
    - source_labels: [__meta_kubernetes_node_labelpresent_node_role_kubernetes_io_control_plane]
      regex: "true"
      action: keep
    - source_labels: [__meta_kubernetes_node_name]
      target_label: instance
    - source_labels: [__meta_kubernetes_node_address_InternalIP]
      regex: (.+)
      replacement: ${1}:6443
      target_label: __address__
```

Scrape each member once. kube-prometheus-stack already scrapes the API server through
the `kubernetes` Service's endpoints, as `job="apiserver"` with `instance` set to the
member's address. With the job above as well, every member appears twice, once by
node name and once by address. Turn the chart's own scrape off:

    helm upgrade kube-prometheus-stack prometheus-community/kube-prometheus-stack \
      -n monitoring --reuse-values --set kubeApiServer.enabled=false

The chart's API server alerts match `job="apiserver"` and keep working from this job.

Install it, for a Grafana that loads dashboards from labelled ConfigMaps:

    kubectl apply -k deploy/grafana

Change panels in `generate.py`, then `python3 deploy/grafana/generate.py`.
