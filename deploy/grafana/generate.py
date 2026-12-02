#!/usr/bin/env python3
"""Write gr8s-dashboard.json: gr8s's control plane in Grafana, one series per member.

gr8s runs on the host, not in a container, so the stock Kubernetes dashboards count
its load only as whole-node CPU. This one reads what gr8s exports on :6443/metrics,
scraped as job="apiserver": its process, its Lisp heap, Raft, the API and the
controllers. Run it after changing a panel:  python3 deploy/grafana/generate.py
"""
import json, pathlib

SEL = 'job="apiserver", instance=~"$member"'
panels, y = [], 0


def row(title):
    global y
    panels.append({"type": "row", "title": title, "collapsed": False,
                   "gridPos": {"x": 0, "y": y, "w": 24, "h": 1}, "panels": []})
    y += 1


def panel(title, exprs, unit="short", kind="timeseries", w=8, h=8, x=0, description="", **extra):
    targets = [{"refId": chr(65 + i), "expr": e, "legendFormat": legend, "datasource": {"type": "prometheus", "uid": "${datasource}"}}
               for i, (e, legend) in enumerate(exprs)]
    p = {"type": kind, "title": title, "description": description, "datasource": {"type": "prometheus", "uid": "${datasource}"},
         "gridPos": {"x": x, "y": y, "w": w, "h": h}, "targets": targets,
         "fieldConfig": {"defaults": {"unit": unit}, "overrides": []}, "options": {}}
    if kind == "timeseries":
        p["fieldConfig"]["defaults"]["custom"] = {"lineWidth": 1, "fillOpacity": 8, "showPoints": "never"}
        p["options"] = {"legend": {"displayMode": "table", "placement": "bottom", "calcs": ["lastNotNull", "max"]},
                        "tooltip": {"mode": "multi", "sort": "desc"}}
    p.update(extra)
    panels.append(p)
    return p


def line(*specs, h=8):
    """Panels side by side, filling the row's width."""
    global y
    w, x = 24 // len(specs), 0
    for title, exprs, kw in specs:
        panel(title, exprs, w=w, h=h, x=x, **kw)
        x += w
    y += h


row("Members")
leader_mapping = [{"type": "value", "options": {"1": {"text": "leader", "color": "green"}, "0": {"text": "follower", "color": "blue"}}}]
line(("Role", [(f"max by (instance) (gr8s_raft_is_leader{{{SEL}}})", "{{instance}}")],
      dict(kind="stat", description="Which member leads Raft now.",
           fieldConfig={"defaults": {"mappings": leader_mapping, "unit": "short"}, "overrides": []},
           options={"colorMode": "background", "graphMode": "none", "textMode": "value_and_name"})),
     ("Raft term", [(f"max(gr8s_raft_term{{{SEL}}})", "term")],
      dict(kind="stat", description="Each election starts a new term: a term that climbs is leadership moving.",
           options={"graphMode": "area"})),
     ("Up for", [(f"time() - process_start_time_seconds{{{SEL}}}", "{{instance}}")],
      dict(kind="stat", unit="s", options={"graphMode": "none", "textMode": "value_and_name"})),
     ("Leader over time", [(f"gr8s_raft_is_leader{{{SEL}}}", "{{instance}}")],
      dict(kind="state-timeline", description="Who led when; a change nobody asked for is worth a look.",
           fieldConfig={"defaults": {"mappings": leader_mapping, "unit": "short"}, "overrides": []},
           options={"showValue": "never"})), h=6)

row("Load")
line(("CPU", [(f"rate(process_cpu_seconds_total{{{SEL}}}[$__rate_interval])", "{{instance}}")],
      dict(unit="short", description="Cores the gr8s process uses: a host process, so not in the container dashboards.")),
     ("Garbage collection", [(f"rate(gr8s_lisp_gc_cpu_seconds_total{{{SEL}}}[$__rate_interval]) / rate(process_cpu_seconds_total{{{SEL}}}[$__rate_interval])", "{{instance}}")],
      dict(unit="percentunit", description="The share of gr8s's CPU spent collecting garbage.")),
     ("Lisp heap", [(f"gr8s_lisp_heap_used_bytes{{{SEL}}}", "{{instance}} used"),
                    (f"gr8s_lisp_heap_after_gc_bytes{{{SEL}}}", "{{instance}} live after GC"),
                    (f"gr8s_lisp_heap_limit_bytes{{{SEL}}}", "{{instance}} limit")],
      dict(unit="bytes", description="Live after GC creeping toward the limit is a leak or a store outgrowing the heap.")))
line(("Resident memory", [(f"process_resident_memory_bytes{{{SEL}}}", "{{instance}}")], dict(unit="bytes")),
     ("Allocation", [(f"rate(gr8s_lisp_allocated_bytes_total{{{SEL}}}[$__rate_interval])", "{{instance}}")],
      dict(unit="Bps", description="Garbage made per second: what the collector has to keep up with.")),
     ("Open files", [(f"process_open_fds{{{SEL}}}", "{{instance}}"), (f"process_max_fds{{{SEL}}}", "{{instance}} max")],
      dict(unit="short")))

row("Raft")
line(("Commits", [(f"rate(gr8s_raft_commit_index{{{SEL}}}[$__rate_interval])", "{{instance}}")],
      dict(unit="short", description="Entries committed per second: the cluster's write rate.")),
     ("Replication lag", [(f"gr8s_raft_peer_replication_lag_entries{{{SEL}}}", "{{instance}} → {{peer}}")],
      dict(unit="short", description="Entries a peer is behind the member reporting it.")),
     ("Apply lag", [(f"gr8s_raft_apply_lag_entries{{{SEL}}}", "{{instance}}"),
                    (f"gr8s_raft_uncommitted_entries{{{SEL}}}", "{{instance}} uncommitted")],
      dict(unit="short", description="Committed entries not yet applied to the store, and entries not yet committed.")))
line(("Peer silence", [(f"gr8s_raft_peer_last_receive_age_seconds{{{SEL}}}", "{{instance}} ← {{peer}}")],
      dict(unit="s", description="Seconds since a member last heard from a peer: heartbeats keep it near zero.")),
     ("Retained log", [(f"gr8s_raft_retained_bytes{{{SEL}}}", "{{instance}}"), (f"gr8s_raft_retained_limit_bytes{{{SEL}}}", "{{instance}} limit")],
      dict(unit="bytes")))

row("API")
line(("Requests", [(f'sum by (instance, verb) (rate(apiserver_request_total{{{SEL}}}[$__rate_interval]))', "{{instance}} {{verb}}")],
      dict(unit="reqps")),
     ("Latency, p99 (no watches)", [(f'histogram_quantile(0.99, sum by (instance, le) (rate(apiserver_request_duration_seconds_bucket{{{SEL}, verb!~"WATCH|CONNECT"}}[$__rate_interval])))', "{{instance}}")],
      dict(unit="s")),
     ("Errors", [(f'sum by (instance, code) (rate(apiserver_request_total{{{SEL}, code=~"5.."}}[$__rate_interval]))', "{{instance}} {{code}}")],
      dict(unit="reqps", description="5xx answers: a forwarded write the leader didn't answer is one.")))

row("Controllers and store")
line(("Reconciling", [(f"rate(gr8s_reconciliation_duration_seconds_total{{{SEL}}}[$__rate_interval])", "{{instance}}")],
      dict(unit="percentunit", description="The share of a core reconcilers spend: near 1 is one controller loop always busy.")),
     ("Reconcile failures", [(f"rate(gr8s_reconciliation_failures_total{{{SEL}}}[$__rate_interval])", "{{instance}}")],
      dict(unit="short")),
     ("Workloads behind", [(f'sum by (instance, kind) (gr8s_workload_generation_lag_objects{{{SEL}}}) > 0', "{{instance}} {{kind}}")],
      dict(unit="short", description="Objects whose controller hasn't caught up with their latest spec.")))
line(("Datastore", [(f"gr8s_datastore_file_size_bytes{{{SEL}}}", "{{instance}} {{file}}"),
                    (f"gr8s_datastore_filesystem_available_bytes{{{SEL}}}", "{{instance}} disk free")],
      dict(unit="bytes")),
     ("Watch history", [(f"gr8s_watch_history_entries{{{SEL}}}", "{{instance}} {{kind}}")],
      dict(unit="short", description="Events kept for watches to resume from, by kind.")))

dashboard = {
    "uid": "gr8s-control-plane", "title": "gr8s / Control plane", "tags": ["gr8s"],
    "description": "gr8s's members: process load, Lisp heap, Raft, API and controllers.",
    "timezone": "browser", "refresh": "30s", "schemaVersion": 39, "editable": True,
    "time": {"from": "now-3h", "to": "now"},
    "templating": {"list": [
        {"name": "datasource", "type": "datasource", "query": "prometheus", "label": "Data source"},
        # Members up now: series of nodes long gone stay in Prometheus for weeks.
        {"name": "member", "type": "query", "label": "Member", "multi": True, "includeAll": True, "allValue": ".*",
         "datasource": {"type": "prometheus", "uid": "${datasource}"},
         "query": {"query": 'query_result(up{job="apiserver"} == 1)', "refId": "member"},
         "regex": '/instance="([^"]+)"/',
         "refresh": 2, "current": {"text": "All", "value": "$__all"}},
    ]},
    "panels": panels,
}
out = pathlib.Path(__file__).with_name("gr8s-dashboard.json")
out.write_text(json.dumps(dashboard, indent=1) + "\n")
print(f"wrote {out} ({len(panels)} panels)")
