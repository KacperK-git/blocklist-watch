#!/usr/bin/env python3
"""Test the incremental planner. --native requires an isolated network namespace.
Run native only via: sudo unshare --net -- python3 test-incremental.py --native
"""
import argparse
import importlib.util
import ipaddress
import os
import random
import re
from pathlib import Path

spec = importlib.util.spec_from_file_location('watcher', Path(__file__).with_name('blocklist-watch.py'))
w = importlib.util.module_from_spec(spec)
spec.loader.exec_module(w)
c = dict(w.DEFAULT, forward=True, established_bypass=False, priority=-50)


def sets_from_points(points):
    return w.hybrid_sets({v: w.merge((x, x) for x in points[v]) for v in (4, 6)})


def contents(sets):
    return {n: list(t[2]) for n, t in sets.items()}


def elements(sets):
    """Elements as nftables stores them: host sets hold single addresses only."""
    return {n: list(r) if interval else w.host_elements(r) for n, (_, interval, r) in sets.items()}


def previous_layout(total):
    """Layout before small ranges were stored as single addresses."""
    sets = {}
    for v in (4, 6):
        sets[f'blocked_hosts_v{v}'] = (v, False, [r for r in total[v] if r[0] == r[1]])
        sets[f'blocked_ranges_v{v}'] = (v, True, [r for r in total[v] if r[0] != r[1]])
    return sets


def check_plan(old, new):
    raw = elements(old)
    current = {n: w.merge(r) for n, r in raw.items()}
    tx = w.build_transaction(c, new, current, exact_elements=raw)
    live = {n: set(r) for n, r in raw.items()}
    for line in tx.splitlines():
        m = re.fullmatch(r'(add|delete) element inet blocklist_watch (\w+) \{ (.*) \}', line)
        assert m, line
        action, name, elems = m.groups()
        for value in elems.split(', '):
            a, sep, b = value.partition('-')
            lo, hi = int(ipaddress.ip_address(a)), int(ipaddress.ip_address(b if sep else a))
            elem = (lo, hi)
            if not new[name][1]:
                assert lo == hi
            if action == 'delete':
                live[name].remove(elem)
            else:
                assert elem not in live[name]
                live[name].add(elem)
    for n in new:
        assert w.merge(live[n]) == new[n][2], n
    assert ('flush set' not in tx and 'delete table' not in tx)
    return tx


def examples():
    a, b = int(ipaddress.IPv4Address('11.0.0.0')), int(ipaddress.IPv6Address('2001:4860::'))
    old = sets_from_points({4: [a+i for i in [1,2,3,6,9,10,15,20,21,22,25]], 6: [b+i for i in [1,2,3,8,10,11,20]]})
    new = sets_from_points({4: [a+i for i in [2,3,4,6,7,10,15,20,22,26,27]], 6: [b+i for i in [1,3,8,9,10,11,21]]})
    return old, new


def native():
    # Fail closed if still in the PID 1 network namespace. This cannot touch
    # the host's live table when called using the documented unshare command.
    if os.stat('/proc/self/ns/net').st_ino == os.stat('/proc/1/ns/net').st_ino:
        raise RuntimeError('native test requires a separate network namespace')
    manager = w.NftablesManager(c)
    if manager.inspect() is not None:
        raise RuntimeError('test namespace must not have the managed table')
    old, new = examples()
    manager.apply(w.build_transaction(c, old))
    for expected in (new, old, new):
        objs = manager.inspect()
        raw = {}
        current = manager.normalize(objs, expected, raw)
        tx = w.build_transaction(c, expected, current, exact_elements=raw)
        assert tx
        manager.apply(tx)
        raw = {}
        assert manager.normalize(manager.inspect(), expected, raw) == contents(expected)
        assert not w.build_transaction(c, expected, contents(expected), exact_elements=raw)
        assert all(hi - lo >= w.SMALL_RANGE for name in raw for lo, hi in raw[name])
    print('PASS: native create, populated-set changes, reverse changes, verification and no-op')
    native_bypass(new)


def native_bypass(sets):
    """Switch established_bypass on and off on a live populated table."""
    def rules():
        objs = w.NftablesManager(c).inspect()
        return [(x['rule']['chain'], x['rule']['comment']) for x in objs if 'rule' in x]

    before = rules()
    for enabled in (True, False):
        manager = w.NftablesManager(dict(c, established_bypass=enabled))
        try:
            manager.normalize(manager.inspect(), sets)
        except ValueError as exc:
            assert 'not applied yet' in str(exc)
        else:
            raise AssertionError('pending switch must not look in sync')
        changes = []
        assert manager.normalize(manager.inspect(), sets, rule_changes=changes) == contents(sets)
        assert len(changes) == 2, changes
        manager.apply('\n'.join(changes) + '\n')
        assert manager.normalize(manager.inspect(), sets) == contents(sets)
        expected = [(chain, comment) for chain, _, comment in w.rule_specs(manager.c, sets)]
        assert rules() == expected
    assert rules() == before
    # Any other rule difference must still be refused.
    manager = w.NftablesManager(dict(c, established_bypass=True))
    manager.run(['add', 'rule', 'inet', w.TABLE, 'input_guard', 'accept'])
    try:
        manager.normalize(manager.inspect(), sets, rule_changes=[])
    except ValueError as exc:
        assert 'review before rebuild' in str(exc)
    else:
        raise AssertionError('foreign rule must be refused')
    print('PASS: native established_bypass switch in place, foreign rule refused')


def native_layout():
    """Update a table that still has the previous layout."""
    manager = w.NftablesManager(c)
    if manager.inspect() is not None:
        manager.apply(f'delete table inet {w.TABLE}\n')
    base = int(ipaddress.IPv4Address('11.0.0.0'))
    kept, changed, large = (base, base+1), (base+10, base+12), (base+100, base+399)
    total = {4: [kept, changed, large], 6: []}
    manager.apply(w.build_transaction(c, previous_layout(total)))

    def step(total):
        live = {}
        current = manager.normalize(manager.inspect(), w.hybrid_sets(total), live)
        sets = w.hybrid_sets(total, live)
        tx = w.build_transaction(c, sets, current, exact_elements=live)
        if tx:
            manager.apply(tx)
        assert manager.normalize(manager.inspect(), sets) == contents(sets)
        return tx, contents(sets)

    assert not step(total)[0], 'an unchanged list must not trigger a conversion'
    new, large = (base+10, base+13), (base+100, base+400)
    tx, sets = step({4: [kept, new, large], 6: []})
    assert sets['blocked_hosts_v4'] == [new] and sets['blocked_ranges_v4'] == [kept, large]
    assert not step({4: [kept, new, large], 6: []})[0]
    print('PASS: native update from the previous layout, no bulk conversion')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--native', action='store_true')
    a = p.parse_args()
    old, new = examples()
    check_plan(old, new)
    check_plan(new, old)
    assert not check_plan(new, new)
    rng = random.Random(20261211)
    for _ in range(1000):
        points = lambda: {v: rng.sample(range(1, 300), rng.randrange(0, 200)) for v in (4, 6)}
        old, new = ({v: w.merge((x, x) for x in p[v]) for v in (4, 6)} for p in (points(), points()))
        check_plan(w.hybrid_sets(old), w.hybrid_sets(new))
        # A live table with the previous layout: small ranges that did not
        # change stay in the range set, everything else uses the new layout.
        before = previous_layout(old)
        after = w.hybrid_sets(new, contents(before))
        check_plan(before, after)
        for v in (4, 6):
            assert w.merge(after[f'blocked_hosts_v{v}'][2] + after[f'blocked_ranges_v{v}'][2]) == new[v]
            small = {r for r in after[f'blocked_ranges_v{v}'][2] if r[1] - r[0] < w.SMALL_RANGE}
            assert small <= set(before[f'blocked_ranges_v{v}'][2])
        assert not check_plan(before, w.hybrid_sets(old, contents(before)))
    # Adjacent actual hosts due to external drift must be deleted as hosts,
    # never as an interval in a non-interval set.
    old = w.hybrid_sets({4: [], 6: []})
    old['blocked_hosts_v4'] = (4, False, [(1,1), (2,2), (3,3)])
    old['blocked_hosts_v6'] = (6, False, [(1,1), (2,2)])
    old['blocked_ranges_v4'] = (4, True, [(5,10), (11,15)])
    check_plan(old, sets_from_points({4:[3,7,8,9,10,16],6:[2]}))
    # Large realistic host set: 219,881 target hosts, 6,703 additions,
    # 3,666 removals, unchanged entries must never appear in the batch.
    shared = [(x*2, x*2) for x in range(213178)]
    old = w.hybrid_sets({4: [], 6: []}); new = w.hybrid_sets({4: [], 6: []})
    old['blocked_hosts_v4'] = (4, False, shared+[(1000000+x*2,1000000+x*2) for x in range(3666)])
    new['blocked_hosts_v4'] = (4, False, shared+[(2000000+x*2,2000000+x*2) for x in range(6703)])
    tx = check_plan(old, new)
    delta = w.element_delta(new, contents(old), contents(old))
    assert len(delta['blocked_hosts_v4'][1]) == 3666
    assert len(delta['blocked_hosts_v4'][2]) == 6703
    print(f'PASS: large host delta (10,369 changed elements, {len(tx.encode())} transaction bytes)')
    print('PASS: 1,000 randomized old/new sets, split/merge/migration, empty and unchanged sets')
    if a.native:
        native()
        native_layout()

if __name__ == '__main__':
    main()
