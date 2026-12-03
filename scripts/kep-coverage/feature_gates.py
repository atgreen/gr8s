# SPDX-FileCopyrightText: 2026 Anthony Green
# SPDX-License-Identifier: Apache-2.0
"""Read upstream kube_features.go files and write, for each feature gate, its stage
and default at a Kubernetes release (default v1.37), from the last versioned spec
at or before it, and the release it reached that stage in. A KEP counts as GA in
a release only when its gates went GA there. Used by docs/kep-coverage.md.

Usage: python3 -I feature_gates.py [--release 1.36] OUT.json kube_features.go...
"""
import re,sys,json,glob
args=sys.argv[1:]
release=37
if args[:1]==['--release']:
    release=int(args[1].split('.')[-1]); args=args[2:]
gates={}
for f in args[1:]:
    s=open(f).read()
    # kep.yaml names a gate by its string value, which can differ from the Go
    # identifier (RuntimeClassInImageCriAPI is "RuntimeClassInImageCriApi").
    names=dict(re.findall(r'\n\t([A-Z][A-Za-z0-9]+)\s+featuregate\.Feature\s*=\s*"([^"]+)"',s))
    for m in re.finditer(r'\n\t(?:[a-z]+\.)?([A-Z][A-Za-z0-9]+):\s*\{\s*\n((?:\s*\{Version:[^\n]*\n)+)\s*\}',s):
        name=names.get(m.group(1),m.group(1))
        specs=sorted((int(e.group(1)),e.group(2)=='true',e.group(4)) for e in re.finditer(
            r'Version:\s*version\.MustParse\("1\.(\d+)"\),\s*Default:\s*(true|false),\s*(?:LockToDefault:\s*(true|false),\s*)?PreRelease:\s*featuregate\.(\w+)',m.group(2)))
        specs=[x for x in specs if x[0]<=release]
        if not specs: continue
        ver,default,stage=specs[-1]
        # "since" is when the gate reached its current stage, not its latest
        # spec: GA gates often get a second GA spec locking them to the default.
        since=ver
        for v,_,st in reversed(specs):
            if st!=stage: break
            since=v
        gates[name]=dict(since=since,default=default,stage=stage)
json.dump(gates,open(args[0],'w'),indent=1)
print(len(gates))
