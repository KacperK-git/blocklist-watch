#!/usr/bin/env python3
"""One-shot Zabbix metrics collector for blocklist-watch. No firewall writes."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

BASE = Path(__file__).resolve().parent
MON = Path('/var/lib/blocklist-watch-monitor')


def run(args, timeout=180):
    p = subprocess.run(args, text=True, capture_output=True, timeout=timeout)
    return p.returncode, p.stdout, p.stderr.strip()


def systemd(unit, properties):
    rc, out, err = run(['systemctl', 'show', unit, *[f'--property={x}' for x in properties]], 10)
    if rc:
        raise RuntimeError(err or f'systemctl returned {rc}')
    return dict(line.split('=', 1) for line in out.splitlines() if '=' in line)


def json_command(args, timeout=180):
    rc, out, err = run(args, timeout)
    # sync returns 1 for a mismatch or unsafe lists; retain its JSON.
    try:
        data = json.loads(out)
        if not isinstance(data, dict):
            raise ValueError('expected JSON object')
    except (ValueError, TypeError) as exc:
        raise RuntimeError(f'command exit {rc}: {err or str(exc)}') from exc
    return rc, data


def collect(base, heartbeat):
    m = {'schema_version':2, 'generated_at':0, 'health':5, 'errors':[],
         'updater':{'last_success':0, 'exit_code':None, 'result':None, 'active_state':None, 'timer_active':None},
         'kernel':{'table_present':None, 'in_sync':None, 'rules_valid':None},
         'feeds':{'total':0, 'failed':0, 'stale':0, 'missing':0, 'failed_names':'none', 'stale_names':'none', 'missing_names':'none', 'items':{}},
         'coverage':{'total_elements':None, 'ipv4_elements':None, 'ipv6_elements':None, 'ipv4_addresses':None, 'ipv6_addresses':None},
         'traffic':{'available':0, 'dropped_packets_v4':None, 'dropped_packets_v6':None, 'dropped_bytes_v4':None, 'dropped_bytes_v6':None}}
    errors = m['errors']
    try:
        s = systemd('blocklist-watch.service', ['LoadState','ActiveState','Result','ExecMainStatus'])
        t = systemd('blocklist-watch.timer', ['LoadState','ActiveState'])
        m['updater'].update(result=s.get('Result'), active_state=s.get('ActiveState'),
                            exit_code=int(s['ExecMainStatus']) if s.get('ExecMainStatus','').isdigit() else None,
                            timer_active=int(t.get('ActiveState') == 'active'))
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        errors.append(f'systemd: {exc}')
    try:
        m['updater']['last_success'] = int(heartbeat.stat().st_mtime)
    except FileNotFoundError:
        pass
    except OSError as exc:
        errors.append(f'heartbeat: {exc}')
    try:
        # This waits for a running update, so allow for one that is slow.
        rc, d = json_command([sys.executable, str(base/'blocklist-watch.py'), 'sync', '--json'], 540)
        k = d['kernel']
        m['sync_exit_code'] = rc
        if 'error' in k:
            errors.append('sync: ' + str(k['error']))
        else:
            m['kernel'].update(table_present=int(k['table_present']), in_sync=int(k['in_sync']),
                               rules_valid=1 if k['table_present'] else 0)
        m['safe_to_apply'] = int(d['safe_to_apply'])
        m['issues'] = d['issues']
        m['profile'] = d['profile']
        m['layout'] = d['layout']
        for name, f in d['feeds'].items():
            age = f['age_hours']
            missing = age is None
            stale = not missing and (f['stale'] or age < -300/3600)
            failed = bool(f['error'])
            m['feeds']['items'][name] = {'age_hours':age, 'check_age_hours':f['check_age_hours'], 'max_check_age_hours':f['max_check_age_hours'], 'included':int(f['included']), 'records':f['records'], 'failed':int(failed), 'stale':int(stale), 'missing':int(missing)}
            for key, value in [('total',1),('failed',failed),('stale',stale),('missing',missing)]:
                m['feeds'][key] += int(value)
        # Zabbix puts these into alert names. "none" is easier to compare than "".
        for key in ('failed','stale','missing'):
            m['feeds'][key+'_names'] = ', '.join(n for n, f in m['feeds']['items'].items() if f[key]) or 'none'
        v4, v6 = d['coverage']['4'], d['coverage']['6']
        m['coverage'].update(total_elements=v4['intervals']+v6['intervals'], ipv4_elements=v4['intervals'], ipv6_elements=v6['intervals'], ipv4_addresses=v4['addresses'], ipv6_addresses=str(v6['addresses']))
        # Read counters only if table structure was successfully verified.
        if m['kernel']['rules_valid'] == 1:
            sums = {f'{metric}_v{v}':0 for metric in ('dropped_packets','dropped_bytes') for v in (4,6)}
            chains = ['input_guard']
            cfg = base/'blocklist-config.json'
            if cfg.exists() and json.loads(cfg.read_text()).get('forward',False):
                chains.append('forward_guard')
            for chain in chains:
                nr, obj = json_command(['nft','-j','list','chain','inet','blocklist_watch',chain], 30)
                if nr:
                    raise RuntimeError('nft counter read failed')
                found = set()
                for block in obj['nftables']:
                    rule = block.get('rule', {})
                    tag = rule.get('comment','')
                    if not tag.startswith('blw:blocked_') or not tag.endswith(('_v4','_v6')):
                        continue
                    for expr in rule['expr']:
                        if 'counter' in expr:
                            v = tag[-1]
                            sums[f'dropped_packets_v{v}'] += expr['counter']['packets']
                            sums[f'dropped_bytes_v{v}'] += expr['counter']['bytes']
                            found.add(tag)
                expected = {f'blw:blocked_{kind}_v{v}' for kind in ('hosts','ranges') for v in (4,6)}
                if found != expected:
                    raise RuntimeError(f'{chain}: incomplete counter read')
            m['traffic'].update(sums, available=1)
    except (OSError, RuntimeError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as exc:
        errors.append(f'inspection: {exc}')
    k, f, u = m['kernel'], m['feeds'], m['updater']
    if k['table_present'] == 0:
        m['health'] = 4
    elif k['in_sync'] == 0:
        m['health'] = 3
    elif errors or k['in_sync'] is None:
        m['health'] = 5
    elif f['stale'] or f['missing'] or not m.get('safe_to_apply'):
        m['health'] = 2
    elif f['failed'] or u['result'] != 'success' or u['timer_active'] != 1 or not u['last_success'] or time.time()-u['last_success'] > 4500:
        m['health'] = 1
    else:
        m['health'] = 0
    m['generated_at'] = int(time.time())
    return m


def publish(path, metrics):
    # Directory should be root-owned, setgid zabbix (2750). Never expose cache/IPs.
    fd, tmp = tempfile.mkstemp(prefix='.metrics-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(metrics, f, separators=(',', ':'), allow_nan=False)
            f.write('\n')
            f.flush()
            os.fchmod(f.fileno(), 0o640)
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output', type=Path, default=MON/'metrics.json')
    p.add_argument('--heartbeat', type=Path, default=MON/'last-success')
    a = p.parse_args()
    m = collect(BASE, a.heartbeat)
    # Diagnostics may contain feed-provided data. Do not publish raw error text.
    m['error_count'] = len(m['errors'])
    for e in m.pop('errors'):
        print(e, file=sys.stderr)
    m.pop('issues', None)
    publish(a.output, m)
    print(f"health={m['health']} sync={m['kernel']['in_sync']} published={a.output}")
    # Publication success != protection health; Zabbix consumes health separately.
    return 0


if __name__ == '__main__':
    sys.exit(main())
