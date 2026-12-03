# SPDX-FileCopyrightText: 2026 Anthony Green
# SPDX-License-Identifier: Apache-2.0
"""Read upstream kube_features.go files and write, for each feature gate, its stage
and default at a Kubernetes release (default v1.37), from the last versioned spec
at or before it, and the release it reached that stage in. A KEP counts as GA in
a release only when its gates went GA there. Used by docs/kep-coverage.md.

Usage: python3 -I feature_gates.py [--release 1.36] [--previous 1.35.json] OUT.json FILE.go...

Pass every features file: kube_features.go and, before v1.33,
versioned_kube_features.go. Unversioned gates (before v1.33) are dated by
comparing with --previous, the output for the release before.
"""
import re,sys,json,glob
args=sys.argv[1:]
release=37; previous=None
while args[:1] in (['--release'],['--previous']):
    if args[0]=='--release': release=int(args[1].split('.')[-1])
    else: previous=json.load(open(args[1]))
    args=args[2:]
texts=[open(f).read() for f in args[1:]]
# kep.yaml names a gate by its string value, which can differ from the Go
# identifier (RuntimeClassInImageCriAPI is "RuntimeClassInImageCriApi"). The
# identifier and its specs can be in different files (versioned_kube_features.go).
names={}
for s in texts:
    names.update(re.findall(r'\n\t([A-Z][A-Za-z0-9]+)\s+(?:featuregate|utilfeature)\.Feature\s*=\s*"([^"]+)"',s))
gates={}
for s in texts:
    for m in re.finditer(r'\n\t(?:[a-z]+\.)?([A-Z][A-Za-z0-9]+):\s*\{\s*\n((?:\s*\{Version:[^\n]*\n)+)\s*\}',s):
        name=names.get(m.group(1),m.group(1))
        specs=sorted((int(e.group(1)),e.group(2)=='true',e.group(4)) for e in re.finditer(
            r'Version:\s*version\.MustParse\("1\.(\d+)"\),\s*Default:\s*(true|false),\s*(?:LockToDefault:\s*(true|false),\s*)?PreRelease:\s*(?:featuregate|utilfeature)\.(\w+)',m.group(2)))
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
    # Before v1.33 most gates were unversioned (one spec, no release). Their
    # "since" comes from the previous release's output, given with --previous.
    for m in re.finditer(r'\n\t(?:[a-z]+\.)?([A-Z][A-Za-z0-9]+):\s*\{\s*Default:\s*(true|false),\s*PreRelease:\s*(?:featuregate|utilfeature)\.(\w+)',s):
        name=names.get(m.group(1),m.group(1))
        if name in gates: continue
        stage=m.group(3); since=None
        if previous is not None:
            old=previous.get(name)
            since=old['since'] if old and old['stage']==stage else release
        gates[name]=dict(since=since,default=m.group(2)=='true',stage=stage)
json.dump(gates,open(args[0],'w'),indent=1)
print(len(gates))
