# SPDX-FileCopyrightText: 2026 Anthony Green
# SPDX-License-Identifier: Apache-2.0
"""Read upstream kube_features.go files and write, for each feature gate, its stage
and default at Kubernetes v1.37: the last versioned spec at or before 1.37. A KEP
counts as GA in a release only when its gates went GA there. Used by
docs/kep-coverage.md.

Usage: python3 -I feature_gates.py OUT.json kube_features.go...
"""
import re,sys,json,glob
gates={}
for f in sys.argv[2:]:
    s=open(f).read()
    for m in re.finditer(r'\n\t(?:[a-z]+\.)?([A-Z][A-Za-z0-9]+):\s*\{\s*\n((?:\s*\{Version:[^\n]*\n)+)\s*\}',s):
        name=m.group(1); best=None
        for e in re.finditer(r'Version:\s*version\.MustParse\("1\.(\d+)"\),\s*Default:\s*(true|false),\s*(?:LockToDefault:\s*(true|false),\s*)?PreRelease:\s*featuregate\.(\w+)',m.group(2)):
            ver=int(e.group(1))
            if ver<=37 and (best is None or ver>=best[0]): best=(ver,e.group(2)=='true',e.group(4))
        if best: gates[name]=dict(since=best[0],default=best[1],stage=best[2])
json.dump(gates,open(sys.argv[1],'w'),indent=1)
print(len(gates))
