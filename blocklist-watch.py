#!/usr/bin/env python3
"""blocklist-watch: one-shot public threat feed updater and hybrid nftables manager.
Python 3.10+, standard library only. Default refresh caches data but never edits
nftables without --apply. --dry-run also prevents persistent cache writes.
"""
import argparse
import ipaddress as ip
import json
import os
import re
import socket
import sys
import sqlite3
import hashlib
import math
import subprocess
import time
from bisect import bisect_right
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from http.client import IncompleteRead
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import Request, urlopen
from urllib.error import HTTPError
from contextlib import contextmanager, nullcontext
try:
    import fcntl
except ImportError:  # Windows, cache operations only
    fcntl = None

RAW = 'https://raw.githubusercontent.com/'
WHITELIST = [
    '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
    '169.254.0.0/16', '192.168.0.0/16', '192.0.0.0/24',
    '192.0.2.0/24', '198.18.0.0/15', '198.51.100.0/24',
    '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4',
    '::/96', '::ffff:0:0/96', 'fc00::/7', 'fe80::/10',
    'fec0::/10', 'ff00::/8', '2001:db8::/32', '3fff::/20',
]
LIMIT = 32 * 1024 * 1024


def network(value):
    if not isinstance(value, str) or '%' in value:
        raise ValueError('not an unscoped IP or CIDR')
    return ip.ip_network(value, strict=True)


def merge(intervals):
    """Union overlapping or adjacent inclusive integer intervals."""
    out = []
    for lo, hi in sorted(intervals):
        if out and lo <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(hi, out[-1][1]))
        else:
            out.append((lo, hi))
    return out


def subtract(intervals, exclusions):
    """Subtract sorted disjoint intervals, preserving nonexcluded fragments."""
    out, j = [], 0
    for lo, hi in intervals:
        while j < len(exclusions) and exclusions[j][1] < lo:
            j += 1
        k = j
        while k < len(exclusions) and exclusions[k][0] <= hi:
            a, b = exclusions[k]
            if a > lo:
                out.append((lo, a - 1))
            lo = max(lo, b + 1)
            if lo > hi:
                break
            k += 1
        if lo <= hi:
            out.append((lo, hi))
        j = k
    return out


def intervals(nets, version):
    return merge((int(n.network_address), int(n.broadcast_address))
                 for n in nets if n.version == version)


def count(ranges):
    return sum(hi - lo + 1 for lo, hi in ranges)


def nft_elements(ranges, version):
    """One nft syntax element per inclusive address interval."""
    address = ip.IPv4Address if version == 4 else ip.IPv6Address
    return [str(address(lo)) if lo == hi else f'{address(lo)}-{address(hi)}'
            for lo, hi in ranges]


def nft_json_interval(value, version):
    """Decode the address, prefix and range expressions printed by nft -j."""
    address = ip.IPv4Address if version == 4 else ip.IPv6Address
    if isinstance(value, dict):
        if 'elem' in value:
            return nft_json_interval(value['elem']['val'], version)
        if 'range' in value:
            lo, hi = map(address, value['range'])
            if lo > hi:
                raise ValueError('reversed nft range')
            return int(lo), int(hi)
        if 'prefix' in value:
            prefix = value['prefix']
            value = f"{prefix['addr']}/{prefix['len']}"
        else:
            raise ValueError(f'unsupported nft JSON expression: {value!r}')
    n = network(str(value))
    if n.version != version:
        raise ValueError('unexpected nft address family')
    return int(n.network_address), int(n.broadcast_address)


def parse(text, kind):
    """Parse once; return the merged address ranges of all entries and of the
    IPsum score >= 2 subset. Network objects are far bigger than ranges, so
    they are not kept.
    """
    entries = {4: [], 6: []}
    corroborated = {4: [], 6: []}
    valid = invalid = 0
    samples, metadata = [], {}
    for lineno, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        if line.startswith(('#', ';')):
            match = re.match(r'^#\s*(This File Date|Last update)\s*:\s*(.+)$', line, re.I)
            if match:
                metadata[match[1].lower()] = match[2]
            continue
        try:
            if kind.startswith('spamhaus'):
                obj = json.loads(line)
                if not isinstance(obj, dict):
                    raise ValueError('expected JSON object')
                if 'cidr' not in obj:
                    if 'timestamp' in obj and 'copyright' in obj:
                        metadata['timestamp'] = obj['timestamp']
                        metadata['copyright'] = obj['copyright']
                        continue
                    raise ValueError('missing cidr')
                n = network(obj['cidr'])
                if n.version != int(kind[-1]):
                    raise ValueError('unexpected address family')
            else:
                fields = re.split(r'[#;]', line, maxsplit=1)[0].split()
                if kind == 'ipsum':
                    if len(fields) != 2 or not fields[1].isascii() or not fields[1].isdigit():
                        raise ValueError('expected IP and positive integer score')
                    n = network(fields[0])
                    score = int(fields[1])
                    if score < 1 or n.prefixlen != n.max_prefixlen:
                        raise ValueError('invalid score or non-host IPsum entry')
                    if score >= 2:
                        corroborated[n.version].append((int(n.network_address),) * 2)
                else:
                    if len(fields) != 1:
                        raise ValueError('expected one IP or CIDR')
                    n = network(fields[0])
            valid += 1
            lo = int(n.network_address)
            entries[n.version].append((lo, lo if n.prefixlen == n.max_prefixlen else int(n.broadcast_address)))
        except (ValueError, TypeError, OverflowError) as exc:
            invalid += 1
            if len(samples) < 5:
                samples.append(f'line {lineno}: {line[:100]!r} ({exc})')
    variants = {1: entries}
    if kind == 'ipsum':
        variants[2] = corroborated
    variants = {score: {v: merge(ranges) for v, ranges in found.items()} for score, found in variants.items()}
    return variants, valid, invalid, samples, metadata


def published(meta):
    try:
        if 'timestamp' in meta:
            return datetime.fromtimestamp(float(meta['timestamp']), timezone.utc)
        value = meta.get('this file date') or meta.get('last update')
        if value:
            try:
                dt = parsedate_to_datetime(value)
            except ValueError:
                dt = datetime.strptime(value, '%a %b %d %H:%M:%S UTC %Y').replace(tzinfo=timezone.utc)
            return dt if dt.tzinfo else None
    except (ValueError, TypeError, OverflowError, OSError):
        pass
    return None



# Production defaults. The old tester's broad 172/8 exemption is deliberately
# narrowed to RFC1918, matching libpcap-watch. Additional trusted ranges go in config.
TABLE = 'blocklist_watch'
OWNER = 'blocklist-watch managed v1'
BYPASS_RULE = 'ct state { established, related } return'
SMALL_RANGE = 8  # addresses; see hybrid_sets()
PROFILES = {'standard': ([1, 2, 3], 2), 'extended': ([1, 2, 3], 1),
            'aggressive': ([1, 2, 3, 4], 2), 'maximum': ([1, 2, 3, 4], 1)}
DEFAULT = dict(profile='standard', priority=-11,
               forward=False, established_bypass=True, whitelist_ips=[],
               management_allowlist=[], state_dir='blocklist-watch-state',
               timeout=30, nft_timeout=180, workers=4,
               max_ipv4_percent=2.0, max_ipv6_percent=0.01,
               max_elements=1000000, max_record_growth=4.0, min_record_fraction=0.25)
# Poll interval / longest time without a successful check before a feed counts
# as stale (seconds): at least two missed checks. Publication age is reported but
# is not a fault, because providers can go days without changing a list. Neither
# age expires a validated snapshot or prevents firewall updates.
FEEDS = {
    'spamhaus4': ('https://www.spamhaus.org/drop/drop_v4.json', 'spamhaus4', 86400, 180000),
    'spamhaus6': ('https://www.spamhaus.org/drop/drop_v6.json', 'spamhaus6', 86400, 180000),
    **{f'firehol{n}': (RAW + f'firehol/blocklist-ipsets/master/firehol_level{n}.netset', 'plain',
                       10800 if n == 2 else 21600, 28800 if n == 2 else 50400)
       for n in range(1, 5)},
    'ipsum': (RAW + 'stamparm/ipsum/master/ipsum.txt', 'ipsum', 86400, 180000),
    'blocklist_de': ('https://lists.blocklist.de/lists/all.txt', 'plain', 1800, 21600),
}


def timestamp(t=None):
    return datetime.fromtimestamp(time.time() if t is None else t, timezone.utc).isoformat(timespec='seconds')


def log(msg):
    print(f'[{timestamp()}] {msg}', file=sys.stderr, flush=True)


def config_load(path, args):
    c = DEFAULT.copy()
    if path.exists():
        user = json.loads(path.read_text(encoding='utf-8'))
        if not isinstance(user, dict):
            raise ValueError('configuration must be a JSON object')
        unknown = set(user) - set(DEFAULT)
        if unknown:
            raise ValueError('unknown configuration keys: ' + ', '.join(sorted(unknown)))
        c.update(user)
    elif args.config is not None:
        raise ValueError(f'configuration file not found: {path}')
    if args.profile is not None:
        c['profile'] = args.profile
    if c['profile'] not in PROFILES:
        raise ValueError('invalid profile')
    for key in ('forward', 'established_bypass'):
        if type(c[key]) is not bool:
            raise ValueError(f'{key} must be a boolean')
    for key in ('whitelist_ips', 'management_allowlist'):
        if not isinstance(c[key], list):
            raise ValueError(f'{key} must be a list')
        for value in c[key]:
            if network(value).prefixlen == 0:
                raise ValueError(f'{key}: /0 is not allowed')
    for key in ('timeout', 'nft_timeout', 'max_ipv4_percent', 'max_ipv6_percent', 'max_record_growth', 'min_record_fraction'):
        if type(c[key]) not in (int, float) or not math.isfinite(c[key]) or c[key] <= 0:
            raise ValueError(f'{key} must be positive and finite')
    if c['max_ipv4_percent'] > 100 or c['max_ipv6_percent'] > 100 or c['min_record_fraction'] > 1 or c['max_record_growth'] < 1:
        raise ValueError('invalid safety threshold')
    for key in ('workers', 'max_elements', 'priority'):
        if type(c[key]) is not int:
            raise ValueError(f'{key} must be an integer')
    if not 1 <= c['workers'] <= 8 or c['max_elements'] < 1 or not -199 <= c['priority'] <= 100:
        raise ValueError('invalid workers, max_elements or priority')
    if not isinstance(c['state_dir'], str) or not c['state_dir']:
        raise ValueError('invalid state_dir')
    c['state_dir'] = (path.parent / c['state_dir']).resolve()
    return c


def selection(c):
    levels, score = PROFILES[c['profile']]
    names = ['spamhaus4', 'spamhaus6'] + [f'firehol{n}' for n in levels] + ['ipsum', 'blocklist_de']
    return names, score


def exclusions(c):
    nets = [network(x) for x in WHITELIST + ['172.16.0.0/12'] + c['whitelist_ips'] + c['management_allowlist']]
    return {v: intervals(nets, v) for v in (4, 6)}


@contextmanager
def only_run(c):
    """Wait until no other run uses this state directory.

    A run needs a lot of memory for a short time. Two at once, for example an
    update and a health check, can bring a small server to a standstill.
    """
    if fcntl is None or not c['state_dir'].is_dir():
        yield
        return
    with open(c['state_dir'] / 'lock', 'a') as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            log('waiting for another run to finish')
            fcntl.flock(handle, fcntl.LOCK_EX)
        yield


@contextmanager
def state_db(c, dry=False):
    """One writer for refresh/apply; SQLite transaction held over nft operation.
    Downloads are committed before that, see save_downloads().
    Crash between nft commit and DB commit is recovered by reading live sets next run.
    On Windows the same SQLite locking protects persistent cache operations.
    """
    path = c['state_dir'] / 'blocklist-watch.db'
    if dry:
        conn = sqlite3.connect(':memory:')
        if path.exists():
            old = sqlite3.connect(path.as_uri() + '?mode=ro', uri=True)
            try:
                old.backup(conn)
            finally:
                old.close()
    else:
        c['state_dir'].mkdir(mode=0o700, parents=True, exist_ok=True)
        conn = sqlite3.connect(path, timeout=1)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute('CREATE TABLE IF NOT EXISTS feeds (name TEXT PRIMARY KEY, payload TEXT NOT NULL, meta TEXT NOT NULL)')
        conn.execute('CREATE TABLE IF NOT EXISTS history (id INTEGER PRIMARY KEY, ts REAL NOT NULL, event TEXT NOT NULL, details TEXT NOT NULL)')
        conn.commit()
        conn.execute('BEGIN IMMEDIATE')
        yield conn
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    finally:
        conn.close()


def load_cache(conn):
    return {r['name']: (r['payload'], json.loads(r['meta'])) for r in conn.execute('SELECT * FROM feeds')}


def save_cache(conn, name, payload, meta):
    conn.execute('INSERT OR REPLACE INTO feeds VALUES (?, ?, ?)', (name, payload, json.dumps(meta)))


def save_downloads(conn):
    """Commit downloads before the firewall work, then take the write lock again.

    Loading the lists into nftables is the slowest and most memory-hungry step.
    If it fails or the process is killed, the downloads must not be lost with it.
    """
    conn.commit()
    conn.execute('BEGIN IMMEDIATE')


def event(conn, action, details):
    conn.execute('INSERT INTO history(ts,event,details) VALUES(?,?,?)', (time.time(), action, json.dumps(details)))
    conn.execute('DELETE FROM history WHERE id <= (SELECT MAX(id)-10000 FROM history)')


def read_body(response, max_seconds):
    """Read a complete response, or fail.

    http.client returns whatever arrived when a connection ends before
    Content-Length is reached, and its timeout only covers single reads.
    """
    expected = response.length  # None if unknown, for example when chunked
    deadline = time.monotonic() + max_seconds
    data = bytearray()
    while len(data) <= LIMIT:
        try:
            chunk = response.read1(65536)
        except IncompleteRead:
            raise ValueError(f'download cut off after {len(data):,} bytes') from None
        if not chunk:
            if expected is not None and expected != len(data):
                raise ValueError(f'download cut off after {len(data):,} of {expected:,} bytes')
            break
        data += chunk
        if time.monotonic() > deadline:
            raise ValueError(f'download not finished after {max_seconds:.0f} seconds')
    return bytes(data)


def http_get(url, old, timeout):
    headers = {'User-Agent': 'blocklist-watch/0.1', 'Accept': 'text/plain, application/json, */*'}
    if old:
        if old.get('etag'):
            headers['If-None-Match'] = old['etag']
        if old.get('last_modified'):
            headers['If-Modified-Since'] = old['last_modified']
    try:
        with urlopen(Request(url, headers=headers), timeout=timeout) as response:
            if not response.geturl().startswith('https://'):
                raise ValueError('non-HTTPS final URL')
            data = read_body(response, 4 * timeout)
            if len(data) > LIMIT or not data.strip():
                raise ValueError('empty or oversized response')
            return data, {k.lower(): v for k, v in response.headers.items()}
    except HTTPError as exc:
        if exc.code == 304 and old:
            exc.close()
            return None, {}
        raise


def encode_ranges(ranges):
    return {str(v): ranges[v] for v in (4, 6)}


def decode_ranges(obj):
    # Cache contains exact Python integer endpoints, not individual addresses.
    return {v: [tuple(pair) for pair in obj[str(v)]] for v in (4, 6)}


def parse_snapshot(data, kind, headers):
    text = data.decode('utf-8-sig')
    groups, valid, invalid, samples, meta = parse(text, kind)
    if invalid or not valid:
        raise ValueError(f'feed rejected: {valid} valid, {invalid} invalid; {samples[:2]}')
    if any(ranges == [(0, 2 ** (32 if v == 4 else 128) - 1)] for v, ranges in groups[1].items()):
        raise ValueError('feed covers every address')
    # Keep the existing SQLite payload structure; score 3 is no longer generated.
    variants = {str(score): encode_ranges(ranges) for score, ranges in groups.items()}
    stamp = published(meta)
    basis = 'embedded'
    if stamp is None and headers.get('last-modified'):
        stamp = parsedate_to_datetime(headers['last-modified'])
        basis = 'HTTP Last-Modified'
    if stamp is None or stamp.tzinfo is None:
        raise ValueError('feed publication timestamp unavailable')
    if stamp.timestamp() > time.time() + 300:
        raise ValueError('feed publication timestamp is in the future')
    return json.dumps(variants, separators=(',', ':')), valid, stamp.timestamp(), basis, meta.get('copyright')


def refresh_one(name, old_row, c, force, accept_size=False):
    url, kind, poll, _ = FEEDS[name]
    payload, old = old_row if old_row else ('', {})
    now = time.time()
    due = (now - old.get('checked', 0) >= poll - 300 or old.get('error'))
    # Enforce provider minimum even for forced or failed requests.
    last = max(old.get('attempted', 0), old.get('checked', 0))
    if name.startswith('spamhaus') and now - last < 3600:
        return name, payload, old, f'cached (Spamhaus one-hour minimum, next check possible from {timestamp(last + 3600)})'
    # Failed downloads retry on the next timer tick, not in a tight loop.
    if not force and not due:
        return name, payload, old, 'cached (not due)'
    t = time.perf_counter()
    try:
        data, headers = http_get(url, old, c['timeout'])
        if data is None:
            if not payload or 'published' not in old:
                raise ValueError('HTTP 304 without a validated cached snapshot')
            meta = {**old, 'checked': time.time(), 'error': None}
            return name, payload, meta, f'304 unchanged ({time.perf_counter()-t:.3f}s)'
        digest = hashlib.sha256(data).hexdigest()
        if payload and 'published' in old and digest == old.get('sha256'):
            # Never reset the embedded publication timestamp on an unchanged body.
            meta = {**old, 'checked': time.time(), 'error': None,
                    'etag': headers.get('etag'), 'last_modified': headers.get('last-modified')}
            return name, payload, meta, f'identical body ({time.perf_counter()-t:.3f}s)'
        payload_new, records, pub, basis, copyright_text = parse_snapshot(data, kind, headers)
        if payload and pub < old.get('published', 0):
            # Provider mirrors are not always in step. Never go back to an older
            # version, but the provider did answer, so the check succeeded.
            meta = {**old, 'checked': time.time(), 'error': None}
            return name, payload, meta, f'older copy served (published {timestamp(pub)}); kept newer snapshot ({time.perf_counter()-t:.3f}s)'
        # A list that suddenly has a very different size is more likely broken
        # than right, so keep the last good one until someone confirms it.
        if old.get('records') and not accept_size:
            ratio = records / old['records']
            if not c['min_record_fraction'] <= ratio <= c['max_record_growth']:
                raise ValueError(f'size changed from {old["records"]:,} to {records:,} records ({ratio:.2f}x); '
                                 f'if this is right, run: refresh --accept-size {name}')
        meta = dict(checked=time.time(), published=pub, basis=basis, sha256=digest,
                    etag=headers.get('etag'), last_modified=headers.get('last-modified'),
                    records=records, bytes=len(data), copyright=copyright_text, error=None)
        return name, payload_new, meta, f'updated ({records:,} records, published {timestamp(pub)}, {time.perf_counter()-t:.3f}s)'
    except Exception as exc:
        # Whatever goes wrong with one feed must not stop the others. Some
        # exceptions have no text, and an empty error would count as success.
        error = str(exc) or type(exc).__name__
        meta = {**old, 'error': error, 'attempted': time.time()}
        return name, payload, meta, 'ERROR: ' + error


def refresh_cache(conn, cache, c, force=False, accept_size=()):
    names, _ = selection(c)
    with ThreadPoolExecutor(max_workers=c['workers']) as pool:
        jobs = [pool.submit(refresh_one, n, cache.get(n), c, force or n in accept_size, n in accept_size) for n in names]
        for job in jobs:
            n, payload, meta, message = job.result()
            log(f'{n}: {message}')
            if cache.get(n) != (payload, meta):
                save_cache(conn, n, payload, meta)
                cache[n] = (payload, meta)


def desired(cache, c, address=None):
    """Merge the cached lists. Return the merged ranges, a summary per included
    feed (its coverage and whether it lists address), and the safety result.
    Only one feed is decoded at a time to save memory.
    """
    names, score = selection(c)
    allow = exclusions(c)
    total = {4: [], 6: []}
    sources, issues, missing = {}, [], []
    for n in names:
        payload, meta = cache.get(n, ('', {}))
        if not payload or 'published' not in meta:
            missing.append(n)
            issues.append(n + ': no validated snapshot')
            continue
        # Retain validated data even when the feed is stale.
        ranges = decode_ranges(json.loads(payload)[str(score if n == 'ipsum' else 1)])
        sources[n] = {'listed': False, 'coverage': {}}
        for v in (4, 6):
            clean = subtract(ranges.pop(v), allow[v])
            before = count(total[v])
            total[v] = merge(total[v] + clean)
            sources[n]['coverage'][str(v)] = {'addresses': count(clean), 'intervals': len(clean), 'new_addresses': count(total[v]) - before}
            if address is not None and address.version == v:
                sources[n]['listed'] = contains(clean, address)
    # Missing initial snapshots and integrity/coverage failures still block
    # deployment. Age alone never excludes an already validated snapshot.
    safe = not missing and bool(sources)
    for v in (4, 6):
        if 100 * count(total[v]) / (2 ** (32 if v == 4 else 128)) > c[f'max_ipv{v}_percent']:
            issues.append(f'IPv{v}: coverage safety limit exceeded')
            safe = False
    if sum(map(len, total.values())) > c['max_elements']:
        issues.append('logical element safety limit exceeded')
        safe = False
    if not any(total.values()):
        issues.append('empty combined list; refusing automatic clear')
        safe = False
    return total, sources, issues, safe


def hybrid_sets(total, live=None):
    """Split each family into a host set and a range set.

    For every element removed from a range set, nft walks the whole set, which
    made large updates take minutes. Ranges of up to SMALL_RANGE addresses are
    therefore stored as single addresses. Small ranges that are already elements
    of the live range sets (exact_elements from normalize) stay there until they
    change, so an existing table is never converted in one long transaction.
    """
    sets = {}
    for v in (4, 6):
        kept = set((live or {}).get(f'blocked_ranges_v{v}', ()))
        hosts, ranges = [], []
        for r in total[v]:
            single = r[0] == r[1] or (r[1] - r[0] < SMALL_RANGE and r not in kept)
            (hosts if single else ranges).append(r)
        sets[f'blocked_hosts_v{v}'] = (v, False, hosts)
        sets[f'blocked_ranges_v{v}'] = (v, True, ranges)
    return sets


def hooks(c):
    return ['input'] + (['forward'] if c['forward'] else [])


def rule_specs(c, sets):
    for hook in hooks(c):
        chain = hook + '_guard'
        yield chain, 'iifname "lo" return', 'blw:owner:v1' if hook == 'input' else 'blw:loopback'
        if c['established_bypass']:
            yield chain, BYPASS_RULE, 'blw:established'
        for name, (v, _, _) in sets.items():
            family = 'ip' if v == 4 else 'ip6'
            yield chain, f'{family} saddr @{name} counter drop', f'blw:{name}'


def element_commands(action, name, version, ranges):
    """Bound parser line length, not transaction size."""
    for start in range(0, len(ranges), 4096):
        elems = nft_elements(ranges[start:start+4096], version)
        yield f'{action} element inet {TABLE} {name} {{ ' + ', '.join(elems) + ' }'


def add_elements(name, version, ranges):
    yield from element_commands('add', name, version, ranges)


def host_elements(ranges):
    # Only used for host-only sets: merged intervals here represent actual
    # individual elements already present or desired, not arbitrary CIDRs.
    return [(n, n) for lo, hi in ranges for n in range(lo, hi + 1)]


def element_delta(sets, current, exact_elements):
    """Return exact element deletes/adds, not merely address differences.

    Interval changes must delete the original full element before adding its
    replacement(s). Never try to delete just a subrange of an existing element.
    Host differences must be expanded to individual elements even when adjacent.
    """
    delta = {}
    for name, (v, interval, desired_ranges) in sets.items():
        if current[name] == desired_ranges:
            continue
        if interval:
            old = set(exact_elements[name])
            new = set(desired_ranges)
            removed, added = sorted(old - new), sorted(new - old)
        else:
            removed = host_elements(subtract(current[name], desired_ranges))
            added = host_elements(subtract(desired_ranges, current[name]))
        delta[name] = (v, removed, added)
    return delta


def build_transaction(c, sets, current=None, rebuild=False, exact_elements=None):
    lines = []
    if current is None or rebuild:
        if rebuild and current is not None:
            lines.append(f'delete table inet {TABLE}')
        lines.append(f'create table inet {TABLE} {{ comment "{OWNER}"; }}')
        for name, (v, interval, _) in sets.items():
            flags = ' flags interval; auto-merge;' if interval else ''
            lines.append(f'add set inet {TABLE} {name} {{ type ipv{v}_addr;{flags} }}')
        for hook in hooks(c):
            lines.append(f'add chain inet {TABLE} {hook}_guard {{ type filter hook {hook} priority {c["priority"]}; policy accept; }}')
        for chain, expression, comment in rule_specs(c, sets):
            lines.append(f'add rule inet {TABLE} {chain} {expression} comment "{comment}"')
        for name, (v, interval, ranges) in sets.items():
            lines.extend(add_elements(name, v, ranges if interval else host_elements(ranges)))
    else:
        if exact_elements is None:
            raise ValueError('incremental update requires inspected exact elements')
        delta = element_delta(sets, current, exact_elements)
        # All deletes precede adds, including range replacements and addresses
        # moving between host/range sets. The whole batch commits atomically.
        # No flush, rule replacement, or automatic full-rebuild fallback.
        for name, (v, removed, _) in delta.items():
            lines.extend(element_commands('delete', name, v, removed))
        for name, (v, _, added) in delta.items():
            lines.extend(add_elements(name, v, added))
    return '\n'.join(lines) + '\n' if lines else ''


KERNEL_ERRORS = (OSError, RuntimeError, ValueError, KeyError, TypeError, subprocess.SubprocessError)


class NftablesManager:
    def __init__(self, c):
        self.c = c
        if not sys.platform.startswith('linux'):
            raise RuntimeError('kernel operations require Linux')

    def run(self, args, data=None):
        p = subprocess.run(['nft', *args], input=data, capture_output=True, text=True, env={**os.environ, 'LC_ALL': 'C'},
                           timeout=self.c['nft_timeout'], check=False)
        if p.returncode:
            raise RuntimeError(f'nft {" ".join(args)} failed: {p.stderr.strip()}')
        return p.stdout

    def listing(self):
        """The live table as JSON text, or None if there is none.

        With full sets nft needs about 150 MiB for this, whatever it prints. Call
        it once, and while this process does not hold much itself.
        """
        try:
            return self.run(['-j', 'list', 'table', 'inet', TABLE])
        except RuntimeError as exc:
            if 'No such file or directory' in str(exc):
                return None
            raise

    def inspect(self, listing=None):
        """Decode a listing, by default a new one. None means there is no table."""
        listing = listing or self.listing()
        if listing is None:
            return None
        objs = json.loads(listing)['nftables']
        table = next(x['table'] for x in objs if 'table' in x)
        # Older libnftables JSON versions omit table comments. Use the
        # versioned input rule comment as the portable ownership marker.
        if not any(x.get('rule', {}).get('chain') == 'input_guard' and
                   x['rule'].get('comment') == 'blw:owner:v1' for x in objs):
            raise RuntimeError('table exists without expected ownership marker; refusing to touch it')
        if table.get('comment', OWNER) != OWNER or table.get('flags'):
            raise RuntimeError('unexpected table comment or flags; refusing to touch it')
        return objs

    def normalize(self, objs, sets, exact_elements=None, rule_changes=None):
        """Validate the live schema and return the merged contents of each set.

        exact_elements and rule_changes are optional outputs for apply. Without
        rule_changes, any rule difference is an error.
        """
        expected = set(sets)
        actual = {x['set']['name']: x['set'] for x in objs if 'set' in x}
        if set(actual) != expected:
            raise ValueError('set names differ; review the owned table before using --rebuild')
        if any(any(k in obj for k in ('map', 'flowtable', 'counter', 'quota', 'limit', 'ct helper')) for obj in objs):
            raise ValueError('unexpected objects in managed table')
        out = {}
        for name, (v, interval, _) in sets.items():
            obj = actual[name]
            flags = set(obj.get('flags', []))
            if obj.get('type') != f'ipv{v}_addr' or flags != ({'interval'} if interval else set()):
                raise ValueError(f'{name}: set type or flags changed')
            values = obj.get('elem', [])
            values = list(values) if isinstance(values, list) else [values]
            for x in objs:
                element = x.get('element', {})
                if element.get('name') == name:
                    vals = element['elem']
                    values.extend(vals if isinstance(vals, list) else [vals])
            parsed = [nft_json_interval(x, v) for x in values]
            if not interval and any(lo != hi for lo, hi in parsed):
                raise ValueError(f'{name}: ranges in a host-only set')
            if exact_elements is not None and interval:
                exact_elements[name] = parsed
            out[name] = merge(parsed)
        chains = {x['chain']['name']: x['chain'] for x in objs if 'chain' in x}
        if set(chains) != {h + '_guard' for h in hooks(self.c)}:
            raise ValueError('chain names differ')
        for hook in hooks(self.c):
            ch = chains[hook + '_guard']
            if (ch.get('type'), ch.get('hook'), ch.get('prio'), ch.get('policy')) != ('filter', hook, self.c['priority'], 'accept'):
                raise ValueError('chain hook, priority or policy differs')
        # Compare actual expressions as well as comments; ignore live counter values.
        actual_rules = {chain: [] for chain in chains}
        handles = {chain: [] for chain in chains}
        for obj in objs:
            if 'rule' not in obj:
                continue
            r = obj['rule']
            expressions = []
            for expr in r['expr']:
                if 'counter' in expr:
                    expressions.append({'counter': None})
                elif 'match' in expr and isinstance(expr['match'].get('right'), dict) and 'set' in expr['match']['right']:
                    m = dict(expr['match'])
                    m['right'] = {'set': sorted(m['right']['set'])}
                    expressions.append({'match': m})
                else:
                    expressions.append(expr)
            actual_rules[r['chain']].append((r.get('comment'), expressions))
            handles[r['chain']].append(r['handle'])
        # nft JSON uses an anonymous set for a multi-state match.
        bypass = [{'match': {'op': 'in', 'left': {'ct': {'key': 'state'}}, 'right': {'set': ['established', 'related']}}}, {'return': None}]
        expected_rules = {chain: [] for chain in chains}
        for chain, _, comment in rule_specs(self.c, sets):
            if comment in ('blw:loopback', 'blw:owner:v1'):
                expr = [{'match': {'op': '==', 'left': {'meta': {'key': 'iifname'}}, 'right': 'lo'}}, {'return': None}]
            elif comment == 'blw:established':
                expr = bypass
            else:
                name = comment[4:]
                v = sets[name][0]
                expr = [{'match': {'op': '==', 'left': {'payload': {'protocol': 'ip' if v == 4 else 'ip6', 'field': 'saddr'}}, 'right': '@' + name}}, {'counter': None}, {'drop': None}]
            expected_rules[chain].append((comment, expr))
        # Normalize equivalent membership operators; keep strict rule validation.
        for chain, rules in actual_rules.items():
            for i, (comment, expr) in enumerate(rules):
                if not expr or 'match' not in expr[0]:
                    continue
                m = expr[0]['match']
                if comment == 'blw:established' and m.get('left') == {'ct': {'key': 'state'}} and m.get('right') == {'set': ['established', 'related']} and m.get('op') in ('==', 'in'):
                    m['op'] = 'in'
                elif isinstance(comment, str) and comment.startswith('blw:blocked_'):
                    if m.get('op') == 'in':
                        m['op'] = '=='
        changes = []
        for chain, expected_chain in expected_rules.items():
            rules = actual_rules[chain]
            if rules == expected_chain:
                continue
            # Switching established_bypass only adds or removes the second rule
            # of a chain. Do that in place: no set reload, and counters survive.
            if self.c['established_bypass'] and rules == expected_chain[:1] + expected_chain[2:]:
                changes.append(f'add rule inet {TABLE} {chain} handle {handles[chain][0]} {BYPASS_RULE} comment "blw:established"')
            elif not self.c['established_bypass'] and rules[1:2] == [('blw:established', bypass)] and rules[:1] + rules[2:] == expected_chain:
                changes.append(f'delete rule inet {TABLE} {chain} handle {handles[chain][1]}')
            else:
                raise ValueError('rule expressions differ from expected schema (or unsupported nft JSON version); review before rebuild')
        if changes and rule_changes is None:
            raise ValueError('established_bypass was changed in the configuration but not applied yet')
        if changes:
            rule_changes.extend(changes)
        return out

    def apply(self, transaction):
        t = time.perf_counter()
        self.run(['-c', '-f', '-'], transaction)
        checked = time.perf_counter() - t
        t = time.perf_counter()
        self.run(['-f', '-'], transaction)
        return {'check_seconds': checked, 'apply_seconds': time.perf_counter() - t, 'transaction_bytes': len(transaction.encode())}


def fingerprint(ranges):
    return hashlib.sha256(repr(ranges).encode()).hexdigest()


def compare(manager, c, total, listing, apply=False, rebuild=False):
    """Compare the desired lists with a listing of the live table.

    Return the result for the report and, for apply, the transaction and the
    fingerprint every set must have afterwards. Everything big is released on
    return, before nft needs the memory.
    """
    objs = None if listing is None else manager.inspect(listing)
    sets = hybrid_sets(total)
    exact_elements = {}
    rule_changes = [] if apply else None
    current = None if objs is None else {} if rebuild else manager.normalize(objs, sets, exact_elements, rule_changes)
    del objs
    sets = hybrid_sets(total, exact_elements)
    if not apply:
        differences = None if current is None else {n: {'missing_addresses': count(subtract(s[2], current[n])), 'extra_addresses': count(subtract(current[n], s[2]))} for n, s in sets.items()}
        in_sync = current is not None and all(current[n] == s[2] for n, s in sets.items())
        return {'table_present': current is not None, 'in_sync': in_sync, 'differences': differences}, '', {}
    transaction = ''.join(line + '\n' for line in rule_changes)
    transaction += build_transaction(c, sets, current, rebuild=rebuild and current is not None, exact_elements=exact_elements)
    if not transaction:
        return {'action': 'unchanged; skipped transaction'}, '', {}
    result = {'action': 'applied'}
    if current is not None and not rebuild:
        result['update_mode'] = 'incremental'
        if rule_changes:
            result['rule_changes'] = rule_changes
        result['element_changes'] = {n: {'added_elements': len(added), 'removed_elements': len(removed)}
                                     for n, (_, removed, added) in element_delta(sets, current, exact_elements).items()}
        result['changes'] = {n: {'added_addresses': count(subtract(s[2], current[n])), 'removed_addresses': count(subtract(current[n], s[2]))} for n, s in sets.items()}
    return result, transaction, {n: fingerprint(s[2]) for n, s in sets.items()}


def verify(manager, expected):
    """Check the live table after a commit, without the full desired lists.

    The kernel resizes big sets in the background after a change. A listing made
    meanwhile can miss elements, so look again before reporting a mismatch.
    """
    for delay in (1, 2, 4, 8, None):
        live = manager.normalize(manager.inspect(), hybrid_sets({4: [], 6: []}))
        if all(fingerprint(live[n]) == value for n, value in expected.items()):
            return
        if delay is None:
            raise RuntimeError('post-apply coverage mismatch; inspect live table')
        del live
        time.sleep(delay)


def report(total, sources, cache, c, issues, safe):
    names, score = selection(c)
    summary = {'profile': c['profile'], 'layout': 'hybrid', 'ipsum_min': score,
               'safe_to_apply': safe, 'issues': issues, 'warnings': [], 'feeds': {}, 'coverage': {}}
    for n in names:
        _, meta = cache.get(n, ('', {}))
        age = time.time() - meta['published'] if 'published' in meta else None
        checked = time.time() - meta['checked'] if meta.get('checked') else None
        # A check in the future means the clock moved back, which also stops polling.
        stale = age is not None and (checked is None or not -300 <= checked <= FEEDS[n][3])
        if stale:
            detail = 'never checked' if checked is None else f'last successful check {checked/3600:.2f}h ago, limit {FEEDS[n][3]/3600:.0f}h'
            summary['warnings'].append(f'{n}: stale ({detail}); validated snapshot retained')
        if age is not None and age < -300:
            summary['warnings'].append(f'{n}: cached publication timestamp is ahead of local clock; retained')
        info = {'stale': stale, 'max_check_age_hours': FEEDS[n][3]/3600, 'included': n in sources, 'records': meta.get('records'), 'error': meta.get('error'),
                'published': timestamp(meta['published']) if 'published' in meta else None,
                'age_hours': round(age/3600, 3) if age is not None else None,
                'check_age_hours': round(checked/3600, 3) if checked is not None else None,
                'last_checked': timestamp(meta['checked']) if 'checked' in meta else None,
                'timestamp_basis': meta.get('basis'), 'attribution': meta.get('copyright'),
                'last_attempted': timestamp(max(meta.get('attempted', 0), meta.get('checked', 0))) if meta.get('attempted') or meta.get('checked') else None}
        if n in sources:
            info['coverage'] = sources[n]['coverage']
        summary['feeds'][n] = info
    for v in (4, 6):
        singles = sum(a == b for a, b in total[v])
        summary['coverage'][str(v)] = {'addresses': count(total[v]), 'intervals': len(total[v]), 'single_ips': singles, 'multi_address_ranges': len(total[v])-singles}
    return summary


def contains(ranges, address):
    value = int(address)
    i = bisect_right(ranges, (value, 2**128)) - 1
    return i >= 0 and ranges[i][0] <= value <= ranges[i][1]


def blocked_feed_servers(total, c):
    """Warn when the lists cover the servers they are downloaded from.

    Without established bypass their replies are dropped, and a list that blocks
    its own source can no longer be updated to remove that block.
    """
    warnings = []
    for host in sorted({urlsplit(FEEDS[n][0]).hostname for n in selection(c)[0]}):
        try:
            found = {ip.ip_address(a[4][0]) for a in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)}
        except OSError:
            continue
        blocked = sorted(str(x) for x in found if contains(total[x.version], x))
        if blocked:
            warnings.append(f'{host}: replies from {len(blocked)} of {len(found)} addresses are dropped ({", ".join(blocked)}); set established_bypass to true')
    return warnings


def show(summary, as_json):
    if as_json:
        print(json.dumps(summary, indent=2))
    else:
        print(f"Profile: {summary['profile']} | layout: {summary['layout']} | IPsum >= {summary['ipsum_min']}")
        for name, info in summary['feeds'].items():
            published_ago, checked_ago = (f'{x:.1f}h ago' if x is not None else 'unknown' for x in (info['age_hours'], info['check_age_hours']))
            print(f"  {name:13} published {published_ago:>11} | checked {checked_ago:>10} | {'included' if info['included'] else 'excluded'} | {info['records']} records" + (f" | {info['error']}" if info['error'] else ''))
        for v, info in summary['coverage'].items():
            print(f"  IPv{v}: {info['addresses']:,} addresses | {info['intervals']:,} entries ({info['single_ips']:,} single addresses, {info['multi_address_ranges']:,} ranges)")
        print('  Total logical elements:', f"{sum(x['intervals'] for x in summary['coverage'].values()):,}")
        print('  Safe to apply:', summary['safe_to_apply'])
        for issue in summary['issues']:
            print('  ISSUE:', issue)
        for warning in summary['warnings']:
            print('  WARNING:', warning)
        if 'kernel' in summary:
            print('  Kernel:', json.dumps(summary['kernel']))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('command', nargs='?', choices=['refresh', 'status', 'sync', 'test', 'stats', 'history', 'disable'], default='refresh')
    p.add_argument('address', nargs='?', help='IP address for test')
    p.add_argument('--config', type=Path)
    p.add_argument('--profile', choices=PROFILES)
    p.add_argument('--apply', action='store_true', help='explicitly authorize kernel changes')
    p.add_argument('--dry-run', action='store_true', help='do not write cache or firewall')
    p.add_argument('--force', action='store_true', help='ignore polling intervals; use sparingly (Spamhaus >=1h)')
    p.add_argument('--accept-size', action='append', choices=FEEDS, default=[], metavar='FEED',
                   help='download FEED now and accept it even if its size changed a lot; can be repeated')
    p.add_argument('--rebuild', action='store_true', help='explicitly recreate owned table if schema changes; resets counters')
    p.add_argument('--json', action='store_true')
    p.add_argument('--export', type=Path, help='write a fresh-table transaction for review (no execution)')
    a = p.parse_args()
    if a.export and (a.apply or a.command not in ('refresh', 'status')):
        p.error('--export is for refresh/status previews only')
    if a.apply and (a.dry_run or a.command not in ('refresh', 'sync', 'disable')):
        p.error('--apply only with refresh, sync or disable, and not --dry-run')
    if a.rebuild and not (a.apply and a.command in ('refresh', 'sync')):
        p.error('--rebuild requires refresh/sync --apply')
    if a.force and a.command != 'refresh':
        p.error('--force only applies to refresh')
    if a.accept_size and a.command != 'refresh':
        p.error('--accept-size only applies to refresh')
    if (a.command == 'test') != bool(a.address):
        p.error('test requires exactly one IP address; other commands do not')
    if a.command == 'disable' and not a.apply:
        p.error('disable requires --apply')
    path = (a.config or Path(__file__).with_name('blocklist-config.json')).resolve()
    c = config_load(path, a)
    unused = set(a.accept_size) - set(selection(c)[0])
    if unused:
        p.error(f'profile {c["profile"]} does not use {", ".join(sorted(unused))}')
    if a.apply and (not sys.platform.startswith('linux') or os.geteuid() != 0):
        p.error('--apply requires root on Linux')
    if a.apply and a.command != 'disable' and not c['management_allowlist']:
        log('WARNING: management_allowlist is empty; new management connections may be blocked. Keep console access.')
    # Read-only management commands must not accidentally create a DB.
    if a.command in ('status', 'test', 'history', 'stats', 'sync') and not a.apply and not (c['state_dir'] / 'blocklist-watch.db').exists():
        raise RuntimeError('cache not initialized; run refresh first')
    dry = a.dry_run or (a.command not in ('refresh', 'disable') and not a.apply)
    with nullcontext() if a.command == 'history' else only_run(c), state_db(c, dry=dry) as conn:
        if a.command == 'history':
            rows = [{'time': timestamp(r['ts']), 'event': r['event'], 'details': json.loads(r['details'])} for r in conn.execute('SELECT * FROM history ORDER BY id DESC LIMIT 50')]
            print(json.dumps(rows, indent=2))
            return 0
        if a.command == 'disable':
            manager = NftablesManager(c)
            if manager.inspect() is not None:
                metrics = manager.apply(f'delete table inet {TABLE}\n')
                event(conn, 'disabled', metrics)
                log('removed only owned blocklist_watch table')
            else:
                log('table already absent')
            return 0
        if a.command == 'refresh':
            refresh_cache(conn, load_cache(conn), c, a.force, a.accept_size)
            save_downloads(conn)
        listing = kernel_error = None
        if a.command in ('sync', 'stats') or a.apply:
            try:
                manager = NftablesManager(c)
                listing = manager.listing()
            except KERNEL_ERRORS as exc:
                kernel_error = exc
        cache = load_cache(conn)
        address = ip.ip_address(a.address) if a.command == 'test' else None
        if getattr(address, 'scope_id', None):
            raise ValueError('scoped IP not supported')
        total, sources, issues, safe = desired(cache, c, address)
        summary = report(total, sources, cache, c, issues, safe)
        if a.command == 'refresh':
            if not c['established_bypass']:
                summary['warnings'] += blocked_feed_servers(total, c)
            # Recorded before the firewall work, so that it is there if that fails.
            event(conn, 'refresh', {'profile': c['profile'], 'coverage': summary['coverage'], 'issues': issues, 'warnings': summary['warnings'],
                                    'errors': {n: info['error'] for n, info in summary['feeds'].items() if info['error']}})
        if a.export:
            if not safe:
                log('export refused: safety checks failed')
                show(summary, a.json)
                return 1
            with a.export.open('x', encoding='ascii') as out:
                out.write(build_transaction(c, hybrid_sets(total)))
            log(f'exported fresh-table transaction to {a.export}; not executed')
        if a.command == 'test':
            result = {'ip': str(address), 'whitelisted': contains(exclusions(c)[address.version], address),
                      'would_block': contains(total[address.version], address), 'matching_feeds': [n for n, s in sources.items() if s['listed']],
                      'safe_to_apply': safe, 'issues': issues, 'warnings': summary['warnings'], 'basis': 'cached desired state, not live firewall'}
            print(json.dumps(result, indent=2))
            return 0 if safe else 1
        if a.command in ('sync', 'stats') or a.apply:
            if a.apply and not safe:
                summary['kernel'] = {'action': 'held; safety checks failed'}
                event(conn, 'held', {'issues': issues})
                show(summary, a.json)
                return 1
            try:
                if kernel_error:
                    raise kernel_error
                if a.command == 'stats':
                    objs = None if listing is None else manager.inspect(listing)
                    counters = []
                    for obj in objs or []:
                        if 'rule' in obj:
                            r = obj['rule']
                            for expr in r['expr']:
                                if 'counter' in expr:
                                    counters.append({'chain': r['chain'], 'rule': r.get('comment'), **expr['counter']})
                    summary['kernel'] = {'table_present': objs is not None, 'rule_counters': counters}
                else:
                    summary['kernel'], transaction, expected = compare(manager, c, total, listing, a.apply, a.rebuild)
                    del cache, total, sources, listing
                    if transaction:
                        summary['kernel'].update(manager.apply(transaction))
                        verify(manager, expected)
                    if a.apply:
                        event(conn, 'sync', summary['kernel'])
            except KERNEL_ERRORS as exc:
                summary['kernel'] = {'error': str(exc)}
                event(conn, 'kernel_error', summary['kernel'])
                show(summary, a.json)
                return 1
        else:
            summary['kernel'] = {'action': 'not touched'}
        show(summary, a.json)
        # The exit code is about this program and the firewall. A failed download
        # is reported per feed and must not make a working updater look dead.
        healthy = safe
        if a.command == 'sync' and not a.apply:
            healthy = healthy and summary['kernel']['in_sync']
        return 0 if healthy else 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError, sqlite3.Error, subprocess.SubprocessError) as exc:
        log(f'ERROR: {exc}')
        sys.exit(1)
