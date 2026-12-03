# SPDX-FileCopyrightText: 2026 Anthony Green
# SPDX-License-Identifier: Apache-2.0
"""Read upstream kube_features.go files and write, for each feature gate, its stage
and default at a Kubernetes release (default v1.37): the last versioned spec at or
before it. A KEP
counts as GA in a release only when its gates went GA there. Used by
docs/kep-coverage.md.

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
    for m in re.finditer(r'\n\t(?:[a-z]+\.)?([A-Z][A-Za-z0-9]+):\s*\{\s*\n((?:\s*\{Version:[^\n]*\n)+)\s*\}',s):
        name=m.group(1); best=None
        for e in re.finditer(r'Version:\s*version\.MustParse\("1\.(\d+)"\),\s*Default:\s*(true|false),\s*(?:LockToDefault:\s*(true|false),\s*)?PreRelease:\s*featuregate\.(\w+)',m.group(2)):
            ver=int(e.group(1))
            if ver<=release and (best is None or ver>=best[0]): best=(ver,e.group(2)=='true',e.group(4))
        if best: gates[name]=dict(since=best[0],default=best[1],stage=best[2])
json.dump(gates,open(args[0],'w'),indent=1)
print(len(gates))
