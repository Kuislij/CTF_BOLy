#!/usr/bin/env python3
"""Offline recount of Meridian Stage 13-20; no HTTP or flag search.
Run from a directory containing meridian_stage13_summary.json through Stage 20.
"""
import json
from collections import Counter
from pathlib import Path
import sys

folder = Path(sys.argv[1]) if len(sys.argv) > 1 else Path('.')
total = Counter()
for stage in range(13, 21):
    p = folder / f'meridian_stage{stage}_summary.json'
    if not p.exists() and stage == 20:
        p = folder / 'meridian_stage20_summary(1).json'
    d = json.loads(p.read_text(encoding='utf-8'))
    assert d['stage'] == stage
    if stage == 19:
        rows = [dict(status=x['reconcile_status'], detail=x['detail'])
                for x in d['samples']]
        if 'baseline' in d:
            x=d['baseline']
            rows.append(dict(status=x['reconcile_status'], detail=x['detail']))
    elif stage == 20:
        rows = [x for x in d['results'] if x.get('method') == 'RECONCILE']
    else:
        rows = d['results']
    counts = Counter((x['status'], x.get('detail', '')) for x in rows)
    total.update(counts)
    print(f'Stage {stage}: {len(rows):2d} reconcile; ' + ', '.join(
        f'{n}×{detail}' for (_,detail),n in sorted(counts.items())))
print('\nTotal reconcile:',sum(total.values()))
for (status,detail),n in total.most_common():
    print(status,n,detail)
assert sum(total.values()) == 120
assert all(status == 422 for status,detail in total)
