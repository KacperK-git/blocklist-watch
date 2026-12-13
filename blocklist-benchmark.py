#!/usr/bin/env python3
# Standalone Linux staging benchmark; no shell here-document.
import argparse
import csv
import datetime as dt
import json
import os
from pathlib import Path
import shutil
import signal
import statistics as st
import subprocess as sp
import sys
import time

p = argparse.ArgumentParser(prog='blocklist-benchmark.py', description='Measure blocklist-watch refresh, installation and steady-state costs on a Linux test VM.')
p.add_argument('--apply', action='store_true', help='required: authorize real installation of blocklist_watch')
p.add_argument('--watcher', type=Path, default=Path('/usr/local/blocklist-watch/blocklist-watch.py'))
p.add_argument('--config', type=Path, help='defaults to blocklist-config.json beside watcher')
p.add_argument('--profile', choices=['standard','extended','aggressive','maximum'])
p.add_argument('--interface', action='append', help='network interface to measure; repeatable; default all non-loopback interfaces')
p.add_argument('--interval', type=float, default=.25, help='sampling interval seconds (default .25)')
p.add_argument('--baseline', type=float, default=30, help='seconds for each idle baseline (default 30)')
p.add_argument('--settle', type=float, default=10, help='settling seconds after deployment and before installation (default 10)')
p.add_argument('--iperf-host', help='optional authorized iperf3 peer; three tests per direction before and after')
p.add_argument('--iperf-port', type=int, default=5201)
p.add_argument('--iperf-seconds', type=int, default=10)
p.add_argument('--iperf-repeats', type=int, default=3)
p.add_argument('--reset-existing', action='store_true', help='explicitly remove an existing owned blocklist table before the clean baseline; staging only')
p.add_argument('--speedtest-server', type=int, help='Ookla server ID; run before/after Internet throughput tests')
p.add_argument('--speedtest-repeats', type=int, default=3)
p.add_argument('--speedtest-pause', type=float, default=10)
p.add_argument('--output', type=Path, help='new output directory (must not exist)')
a = p.parse_args()
if not a.apply: p.error('--apply required; this benchmark installs a real firewall table')
if os.geteuid() != 0 or sys.platform != 'linux': p.error('run as root on the Linux staging VM')
if not (.05 <= a.interval <= 5 and a.baseline >= a.interval and a.settle >= a.interval and 1 <= a.iperf_seconds <= 300 and 1 <= a.iperf_repeats <= 20 and 1 <= a.iperf_port <= 65535): p.error('invalid sample, duration or iperf settings')
if a.speedtest_server is not None and (a.speedtest_server <= 0 or not 1 <= a.speedtest_repeats <= 20 or not 0 <= a.speedtest_pause <= 300): p.error('invalid Speedtest options')
if a.speedtest_server is not None and a.iperf_host: p.error('choose Speedtest or iperf3, not both')
watcher = a.watcher.resolve(); config = (a.config or watcher.with_name('blocklist-config.json')).resolve()
for path in (watcher, config, Path('/usr/bin/time')):
    if not path.is_file(): p.error(f'missing {path}')
for cmd in ['nft'] + (['iperf3','timeout'] if a.iperf_host else []) + (['speedtest','timeout'] if a.speedtest_server is not None else []):
    if not shutil.which(cmd): p.error(f'missing executable: {cmd}')
# Detect a truncated or wrong watcher before touching the firewall or running tests.
try:
    probe = sp.run([sys.executable, str(watcher), '--help'], capture_output=True, text=True, timeout=15)
except (OSError, sp.SubprocessError) as exc:
    p.error(f'cannot execute watcher: {exc}')
if probe.returncode or not all(token in probe.stdout for token in ('usage:', '--apply', '--json', 'refresh', 'sync', 'disable')):
    p.error(f'watcher CLI validation failed: {watcher}; verify the full file and checksum')
conf = json.loads(config.read_text())
allow = conf.get('management_allowlist', [])
if not isinstance(allow, list) or any(not isinstance(x, str) or not x.strip() for x in allow):
    p.error(f'invalid management_allowlist in {config}; expected a list of IP addresses or CIDRs')
import ipaddress
try:
    for value in allow:
        ipaddress.ip_network(value, strict=True)
except ValueError as exc:
    p.error(f'invalid management_allowlist in {config}: {exc}')

def table_present():
    result = sp.run(['nft','-j','list','tables'], capture_output=True, text=True, check=True, timeout=30)
    return any(x.get('table',{}).get('family')=='inet' and x['table'].get('name')=='blocklist_watch' for x in json.loads(result.stdout)['nftables'])
if Path('/run/systemd/system').exists():
    for unit in ('blocklist-watch.timer','blocklist-health.timer','blocklist-watch.service','blocklist-health.service'):
        result = sp.run(['systemctl','show','-p','LoadState','-p','ActiveState',unit], capture_output=True,text=True,timeout=10)
        props = dict(line.split('=',1) for line in result.stdout.splitlines() if '=' in line)
        load, state = props.get('LoadState'), props.get('ActiveState')
        # Units not installed yet cannot interfere. Require explicit evidence;
        # do not confuse a failed systemd query with a missing unit.
        if load == 'not-found' and state == 'inactive':
            print(f'{unit}: not installed; OK', flush=True)
            continue
        if result.returncode or load not in ('loaded','masked') or state not in ('inactive','failed'):
            p.error(f'cannot confirm {unit} is stopped (load={load!r}, state={state!r}); stop both timers and services first')
if table_present() and not a.reset_existing:
    p.error('inet blocklist_watch already exists; on the staging VM use --reset-existing to explicitly remove the owned table before baseline')
if not allow:
    print('WARNING: management_allowlist empty; keep recovery console access.', file=sys.stderr)
interfaces = sorted(set(a.interface or [x.name for x in Path('/sys/class/net').iterdir() if x.name != 'lo']))
if not interfaces or any(not (Path('/sys/class/net')/n).exists() or '/' in n for n in interfaces): p.error('invalid network interface selection')
os.umask(0o077)
out = (a.output or Path('blocklist-bench-'+dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ'))).resolve()
out.mkdir(parents=False,exist_ok=False)
base = [sys.executable,str(watcher)]
options = ['--config',str(config),'--json']
if a.profile: options += ['--profile',a.profile]
metadata = {'profile':a.profile or conf.get('profile','standard'),'layout':'hybrid', 'established_bypass':conf.get('established_bypass',True),'forward':conf.get('forward',False),'interfaces':interfaces,'kernel':os.uname().release,'logical_cpus':os.cpu_count(),'sample_interval_seconds':a.interval,'iperf_host':a.iperf_host,'speedtest_server':a.speedtest_server,'reset_existing':a.reset_existing,'started_at':dt.datetime.now(dt.timezone.utc).isoformat()}
(out/'metadata.json').write_text(json.dumps(metadata,indent=2)+'\n')
print(f'Results: {out}',flush=True)
print('WARNING: live firewall installation on this VM; no automatic removal. Keep console access.',flush=True)
print('Interfaces: '+', '.join(interfaces),flush=True)

MEM = ['MemAvailable','Slab','SReclaimable','SUnreclaim','SwapFree','Cached']
NET = ['rx_bytes','tx_bytes','rx_packets','tx_packets','rx_dropped','tx_dropped']

def read_raw():
    now = time.monotonic()
    cpu = list(map(int,Path('/proc/stat').read_text().splitlines()[0].split()[1:9]))
    mem = {k:int(v.split()[0]) for k,v in (line.split(':',1) for line in Path('/proc/meminfo').read_text().splitlines())}
    net = {k:sum(int((Path('/sys/class/net')/n/'statistics'/k).read_text()) for n in interfaces) for k in NET}
    return now,cpu,{k:mem[k] for k in MEM},net

def diff(old,new):
    elapsed = new[0]-old[0]; d = [y-x for x,y in zip(old[1],new[1])]; total = sum(d)
    pct = lambda n: 100*n/total if total>0 and min(d)>=0 else None
    rates = {k:(new[3][k]-old[3][k])/elapsed if elapsed>0 and new[3][k]>=old[3][k] else None for k in NET}
    return elapsed, {'cpu_busy_pct':pct(sum(d[i] for i in [0,1,2,5,6])), 'cpu_system_pct':pct(d[2]),'cpu_softirq_pct':pct(d[6]),'cpu_iowait_pct':pct(d[4]),'cpu_steal_pct':pct(d[7])},rates

fields = ['phase','utc','phase_seconds','sample_seconds','cpu_busy_pct','cpu_system_pct','cpu_softirq_pct','cpu_iowait_pct','cpu_steal_pct']+[k+'_KiB' for k in MEM]+[k+'_per_s' for k in NET]
phases={}; throughput=[]; speedtests=[]; failure=None

def snapshot(label):
    for name in ('meminfo','slabinfo','stat','diskstats','net/dev'):
        try: (out/(label+'-'+name.replace('/','_')+'.txt')).write_text(Path('/proc',name).read_text())
        except OSError as e: print(f'Snapshot {name}: {e}',file=sys.stderr)

def phase(name, *, seconds=None, command=None, timed=False):
    print(f'=== {name} ===',flush=True)
    start = prev = read_raw(); samples=[]; proc=None; rc=None
    def sample():
        nonlocal prev
        current=read_raw(); elapsed,cpu,net=diff(prev,current)
        if samples and elapsed < a.interval*0.1: return
        row={'phase':name,'utc':dt.datetime.now(dt.timezone.utc).isoformat(),'phase_seconds':current[0]-start[0],'sample_seconds':elapsed,**cpu,**{k+'_KiB':v for k,v in current[2].items()},**{k+'_per_s':v for k,v in net.items()}}
        writer.writerow(row); csvfile.flush(); samples.append(row); prev=current
    try:
        if command:
            if timed: command=['/usr/bin/time','-v','-o',str(out/(name+'.time.txt'))]+command
            with (out/(name+'.stdout')).open('w') as stdout,(out/(name+'.stderr')).open('w') as stderr:
                proc=sp.Popen(command,stdout=stdout,stderr=stderr,env={**os.environ,'LC_ALL':'C'},start_new_session=True)
                while proc.poll() is None:
                    time.sleep(a.interval); sample()
                rc=proc.wait()
        else:
            deadline=start[0]+seconds
            while time.monotonic()<deadline:
                time.sleep(min(a.interval,max(0,deadline-time.monotonic()))); sample()
    finally:
        if proc is not None and proc.poll() is None:
            # Interrupt only the benchmark child, never flush a firewall on failure.
            try: os.killpg(proc.pid,signal.SIGTERM)
            except ProcessLookupError: pass
            try: proc.wait(timeout=5)
            except sp.TimeoutExpired:
                os.killpg(proc.pid,signal.SIGKILL); proc.wait()
        sample()
        duration,cpu,_=diff(start,prev)
        result={'seconds':round(duration,3),'exit_code':rc,'samples':len(samples),'cpu_average_pct':cpu,'cpu_peak_pct':max((r['cpu_busy_pct'] for r in samples if r['cpu_busy_pct'] is not None),default=None),'memory':{},'network_delta':{k:prev[3][k]-start[3][k] if prev[3][k]>=start[3][k] else None for k in NET}}
        for k in MEM:
            values=[start[2][k]]+[r[k+'_KiB'] for r in samples]
            result['memory'][k]={'start_KiB':values[0],'end_KiB':values[-1],'min_KiB':min(values),'max_KiB':max(values),'median_KiB':st.median(values)}
        phases[name]=result
        print(f'{name}: {duration:.3f}s; exit={rc}',flush=True)
    return rc

def watcher_phase(name, cmd, apply=False):
    rc=phase(name,command=base+[cmd]+options+(['--apply'] if apply else []),timed=True)
    try: data=json.loads((out/(name+'.stdout')).read_text())
    except (OSError,ValueError) as e: raise RuntimeError(f'{name}: invalid watcher JSON; see logs') from e
    phases[name]['watcher']={k:data.get(k) for k in ('safe_to_apply','warnings','issues','coverage','kernel')}
    if rc!=0 or not data.get('safe_to_apply') or data.get('kernel',{}).get('error'):
        raise RuntimeError(f'{name} failed/degraded (exit {rc}); inspect {name}.stdout and .stderr. Firewall may already have changed.')
    if apply and data.get('kernel',{}).get('action') not in ('applied','unchanged; skipped transaction'):
        raise RuntimeError(f'{name}: unexpected kernel action')
    return data

def iperf(stage):
    if not a.iperf_host: return
    for i in range(1,a.iperf_repeats+1):
        for direction in ('upload','download'):
            name=f'{stage}_{direction}_{i}'
            args=['timeout',str(a.iperf_seconds+30),'iperf3','-c',a.iperf_host,'-p',str(a.iperf_port),'-t',str(a.iperf_seconds),'-J']
            if direction=='download': args.append('-R')
            rc=phase(name,command=args)
            try:
                d=json.loads((out/(name+'.stdout')).read_text()); end=d['end']
                if rc or d.get('error'): raise ValueError(d.get('error','nonzero exit'))
                throughput.append({'stage':stage,'direction':direction,'run':i,'Mbps':end['sum_received']['bits_per_second']/1e6,'retransmits':end.get('sum_sent',{}).get('retransmits'),'cpu':end.get('cpu_utilization_percent')})
            except (OSError,ValueError,KeyError,TypeError) as e:
                throughput.append({'stage':stage,'direction':direction,'run':i,'error':str(e)})
                print(f'WARNING: iperf failed: {name}: {e}',file=sys.stderr)

def speedtest(stage):
    if a.speedtest_server is None: return
    for i in range(1, a.speedtest_repeats+1):
        name=f'{stage}_speedtest_{i}'
        rc=phase(name, command=['timeout','180','speedtest','--server-id='+str(a.speedtest_server),'--format=json'])
        try:
            if rc:
                detail=(out/(name+'.stderr')).read_text().strip() or (out/(name+'.stdout')).read_text().strip()
                raise ValueError(f"Speedtest exit {rc}: {detail[:1200] or 'no diagnostic output'}")
            d=json.loads((out/(name+'.stdout')).read_text())
            if d.get('type') != 'result': raise ValueError(f'not a Speedtest result; see {name}.stdout')
            if int(d['server']['id']) != a.speedtest_server: raise ValueError('unexpected Speedtest server')
            row={'stage':stage,'run':i,'download_Mbps':d['download']['bandwidth']*8/1e6,'upload_Mbps':d['upload']['bandwidth']*8/1e6,'idle_ms':d['ping']['latency'],'download_loaded_ms':(d['download'].get('latency') or {}).get('iqm'),'upload_loaded_ms':(d['upload'].get('latency') or {}).get('iqm'),'packet_loss_pct':d.get('packetLoss')}
            speedtests.append(row)
            print(f"{name}: {row['download_Mbps']:.2f} Mbps down, {row['upload_Mbps']:.2f} Mbps up",flush=True)
        except (OSError,ValueError,KeyError,TypeError) as e:
            speedtests.append({'stage':stage,'run':i,'error':str(e)})
            print(f'WARNING: {name}: {e}',file=sys.stderr)
        if i < a.speedtest_repeats and a.speedtest_pause: phase(f'{stage}_speedtest_pause_{i}', seconds=a.speedtest_pause)

with (out/'samples.csv').open('w',newline='') as csvfile:
    writer=csv.DictWriter(csvfile,fieldnames=fields); writer.writeheader()
    try:
        if table_present():
            if not a.reset_existing: raise RuntimeError('managed table appeared before baseline')
            rc=phase('reset_existing', command=base+['disable','--config',str(config),'--apply'])
            if rc or table_present(): raise RuntimeError('could not remove owned table; see reset_existing logs')
            phase('reset_settle', seconds=a.settle)
        snapshot('before'); phase('idle_before',seconds=a.baseline)
        iperf('before'); speedtest('before')
        if a.speedtest_server is not None and not any('download_Mbps' in r for r in speedtests):
            raise RuntimeError('all baseline Speedtests failed; check logs and initialize Ookla client under sudo')
        watcher_phase('refresh','refresh')
        phase('pre_install_settle',seconds=a.settle); snapshot('pre_install')
        if table_present(): raise RuntimeError('table appeared during baseline; refusing to continue')
        watcher_phase('install','sync',apply=True)
        if not table_present(): raise RuntimeError('managed table missing after install')
        phase('post_install_settle',seconds=a.settle); snapshot('after_install')
        phase('idle_after',seconds=a.baseline)
        iperf('after'); speedtest('after')
        phase('pre_cached_settle',seconds=a.settle)
        watcher_phase('cached_sync','sync',apply=True)
        verify=watcher_phase('verify','sync')
        if not verify.get('kernel',{}).get('in_sync'): raise RuntimeError('final kernel verification failed')
        snapshot('final')
        if a.speedtest_server is not None and any(sum(r['stage']==stage and 'download_Mbps' in r for r in speedtests)!=a.speedtest_repeats for stage in ('before','after')):
            raise RuntimeError('Speedtest comparison incomplete; inspect logs (firewall may already be installed)')
    except (Exception,KeyboardInterrupt) as e:
        failure=str(e) or type(e).__name__; print('BENCHMARK STOPPED: '+failure,file=sys.stderr)
    finally:
        result={'metadata':metadata,'phases':phases,'iperf':throughput,'speedtest':speedtests,'error':failure}
        (out/'summary.json').write_text(json.dumps(result,indent=2)+'\n')
        lines=['BLOCKLIST BENCHMARK',str(out),f"Profile: {metadata['profile']} | layout: {metadata['layout']} | interfaces: {', '.join(interfaces)}",'','Phase                     wall(s)  CPU avg%  CPU peak%   Min avail MiB   Max slab MiB  RX MiB  TX MiB']
        def f(v): return f'{v:.2f}' if v is not None else 'n/a'
        for name,r in phases.items():
            m=r['memory']; n=r['network_delta']; avg=r['cpu_average_pct']['cpu_busy_pct']
            lines.append(f"{name:25} {r['seconds']:7.2f} {f(avg):>9} {f(r['cpu_peak_pct']):>10} {m['MemAvailable']['min_KiB']/1024:15.2f} {m['Slab']['max_KiB']/1024:14.2f} {f(n['rx_bytes']/1048576 if n['rx_bytes'] is not None else None):>7} {f(n['tx_bytes']/1048576 if n['tx_bytes'] is not None else None):>7}")
        if 'idle_before' in phases and 'idle_after' in phases:
            lines+=['','Idle median changes (after minus before; system-wide, not attributable solely to nftables):']
            for k in MEM: lines.append(f"  {k}: {(phases['idle_after']['memory'][k]['median_KiB']-phases['idle_before']['memory'][k]['median_KiB'])/1024:+.2f} MiB")
        if 'pre_install_settle' in phases and 'idle_after' in phases:
            lines+=['','Installation-specific median changes (after minus cached pre-install settle):']
            for k in ('MemAvailable','Slab','SUnreclaim'): lines.append(f"  {k}: {(phases['idle_after']['memory'][k]['median_KiB']-phases['pre_install_settle']['memory'][k]['median_KiB'])/1024:+.2f} MiB")
        for name in ('refresh','install','cached_sync','verify'):
            if name in phases:
                tfile=out/(name+'.time.txt'); kernel=phases[name].get('watcher',{}).get('kernel')
                lines+=['',name+': '+str(kernel)]
                if tfile.exists(): lines += ['  '+l.strip() for l in tfile.read_text().splitlines() if any(k in l for k in ('User time','System time','Elapsed (wall','Maximum resident','File system inputs','File system outputs','Exit status'))]
        if throughput:
            lines+=['','iperf3 receiver throughput (Mbps; VM perspective):']
            for direction in ('upload','download'):
                med={}
                for stage in ('before','after'):
                    vals=[r['Mbps'] for r in throughput if r['direction']==direction and r['stage']==stage and 'Mbps' in r]
                    lines.append(f'  {direction} {stage}: {len(vals)}/{a.iperf_repeats} successes; '+(', '.join(f(v) for v in vals) or 'no results'))
                    if vals: med[stage]=st.median(vals); lines.append(f'    median {med[stage]:.2f} Mbps')
                if len(med)==2 and med['before']>0: lines.append(f"    median change: {(med['after']/med['before']-1)*100:+.2f}%")
        if speedtests:
            lines+=['','Ookla Speedtest medians (same server; Internet conditions may vary):']
            for stage in ('before','after'):
                rows=[r for r in speedtests if r['stage']==stage and 'download_Mbps' in r]
                lines.append(f'  {stage}: {len(rows)}/{a.speedtest_repeats} successes')
            for key, unit in [('download_Mbps','Mbps'),('upload_Mbps','Mbps'),('idle_ms','ms'),('download_loaded_ms','ms'),('upload_loaded_ms','ms'),('packet_loss_pct','%')]:
                med={}
                for stage in ('before','after'):
                    vals=[r[key] for r in speedtests if r['stage']==stage and isinstance(r.get(key),(int,float))]
                    if vals: med[stage]=st.median(vals)
                if med:
                    line=f"  {key}: before {f(med.get('before'))} {unit}; after {f(med.get('after'))} {unit}"
                    if len(med)==2: line+=f"; change {med['after']-med['before']:+.2f} {unit}"
                    lines.append(line)
        lines+=['','Status: ' +('FAILED: '+failure if failure else 'completed'),'Firewall is NOT automatically removed. Inspect it before restarting timers.','CPU percentages are host-wide, across all logical CPUs. RSS is GNU time peak, not combined process-tree or kernel memory.']
        if metadata['established_bypass']: lines.append('Established bypass is enabled: bulk TCP throughput is not a direct benchmark of per-packet set lookup.')
        report='\n'.join(lines)+'\n'; (out/'summary.txt').write_text(report); print(report,flush=True)
        print(f'Full results: {out}',flush=True)
sys.exit(1 if failure else 0)
