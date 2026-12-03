# SPDX-FileCopyrightText: 2026 Anthony Green
# SPDX-License-Identifier: Apache-2.0
"""Summarize every kep.yaml in a kubernetes/enhancements checkout as JSON: number,
title, SIG, status, stage, alpha/beta/stable milestones, feature gates and the KEPs
it replaces or is superseded by. kep.yaml is parsed by hand, as the fields used are
flat, so no YAML library is needed. Used by docs/kep-coverage.md.

Usage: python3 -I kep_metadata.py ENHANCEMENTS-CHECKOUT OUT.json
"""
import sys, os, json, glob, re
root=sys.argv[1]
def scalar(v):
    v=v.strip()
    if '#' in v and not v.startswith(('"',"'")): v=v.split(' #')[0].strip()
    return v.strip('"').strip("'")
out=[]
for p in glob.glob(os.path.join(root,'keps','*','*','kep.yaml')):
    top={}; ms={}; gates=[]; sec=None; lists={}
    for line in open(p,encoding='utf-8',errors='replace'):
        if not line.strip() or line.lstrip().startswith('#'): continue
        m=re.match(r'^([A-Za-z0-9_-]+):\s*(.*)$',line)
        if m:
            sec=m.group(1); top[sec]=scalar(m.group(2)); continue
        if sec=='milestone':
            m=re.match(r'^\s+(alpha|beta|stable|deprecated|removed):\s*(.*)$',line)
            if m: ms[m.group(1)]=scalar(m.group(2))
        elif sec=='feature-gates':
            m=re.match(r'^\s*-?\s*name:\s*(.*)$',line)
            if m: gates.append(scalar(m.group(1)))
        elif sec in ('replaces','superseded-by'):
            m=re.match(r'^\s*-\s*(.*)$',line)
            if m: lists.setdefault(sec,[]).append(scalar(m.group(1)))
    out.append(dict(number=top.get('kep-number'), title=top.get('title'), sig=top.get('owning-sig'),
        status=top.get('status'), stage=top.get('stage'), latest=top.get('latest-milestone'),
        alpha=ms.get('alpha'), beta=ms.get('beta'), stable=ms.get('stable'),
        replaces=lists.get('replaces'), superseded=lists.get('superseded-by'), gates=gates,
        path=os.path.relpath(os.path.dirname(p),root)))
json.dump(out,open(sys.argv[2],'w'),indent=1)
print(len(out))
