#!/usr/bin/env python3
"""Offline tests for the health collector and the metrics the Zabbix template reads."""
import importlib.util
import json
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import patch

BASE = Path(__file__).resolve().parent


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace('-', '_'), BASE / f'{name}.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


w, h = load('blocklist-watch'), load('blocklist-health')
NOW = 1797000000


class HealthTests(unittest.TestCase):
    def collect(self, updater='success', table_present=True, in_sync=True, **feeds):
        """Run the collector on a real watcher report; feeds are changes to cached metadata."""
        config = {**w.DEFAULT, 'profile': 'maximum'}
        payload = json.dumps({score: {'4': [[184549377, 184549377]], '6': []} for score in ('1', '2')})
        meta = {'published': NOW-3600, 'checked': NOW-60, 'records': 1, 'error': None}
        cache = {name: (payload, {**meta, **feeds.get(name, {})}) for name in w.FEEDS if feeds.get(name, {}) is not None}
        rules = [{'rule': {'comment': f'blw:blocked_{kind}_v{v}', 'expr': [{'counter': {'packets': 2, 'bytes': 100}}]}}
                 for kind in ('hosts', 'ranges') for v in (4, 6)]

        def json_command(args, timeout=180):
            if args[0] == 'nft':
                return 0, {'nftables': rules}
            total, sources, issues, safe = w.desired(cache, config)
            summary = w.report(total, sources, cache, config, issues, safe)
            summary['kernel'] = {'table_present': table_present, 'in_sync': in_sync}
            return 0, json.loads(json.dumps(summary))

        def systemd(unit, properties):
            return {'ActiveState': 'active' if unit.endswith('timer') else 'inactive', 'Result': updater, 'ExecMainStatus': '0'}

        with tempfile.TemporaryDirectory() as directory, patch.object(h.time, 'time', return_value=NOW), \
                patch.object(h, 'json_command', json_command), patch.object(h, 'systemd', systemd):
            heartbeat = Path(directory, 'last-success')
            heartbeat.touch()
            h.os.utime(heartbeat, (NOW-600, NOW-600))
            metrics = h.collect(Path(directory), heartbeat)
        self.assertEqual(metrics['errors'], [])
        return metrics

    def test_healthy(self):
        metrics = self.collect()
        self.assertEqual(metrics['health'], 0)
        self.assertEqual({metrics['feeds'][key] for key in ('failed_names', 'stale_names', 'missing_names')}, {'none'})
        self.assertEqual(metrics['traffic']['dropped_packets_v4'], 4)

    def test_feed_problems_are_named(self):
        metrics = self.collect(ipsum={'error': 'x'}, spamhaus4={'error': 'x', 'checked': NOW-3*86400}, spamhaus6={'checked': NOW-3*86400})
        self.assertEqual(metrics['health'], 2)
        self.assertEqual(metrics['feeds']['failed_names'], 'spamhaus4, ipsum')
        self.assertEqual(metrics['feeds']['stale_names'], 'spamhaus4, spamhaus6')
        metrics = self.collect(firehol2=None)
        self.assertEqual((metrics['health'], metrics['feeds']['missing_names']), (2, 'firehol2'))

    def test_health_values(self):
        self.assertEqual(self.collect(blocklist_de={'error': 'x'})['health'], 1)
        self.assertEqual(self.collect(updater='exit-code')['health'], 1)
        self.assertEqual(self.collect(in_sync=False)['health'], 3)
        self.assertEqual(self.collect(table_present=False, in_sync=False)['health'], 4)

    def test_template_reads_existing_metrics(self):
        metrics = {**self.collect(), 'error_count': 0}  # added in main()
        template = (BASE / 'zabbix' / 'blocklist-watch-zabbix-7.0.yaml').read_text(encoding='utf-8')
        paths = re.findall(r'^ *- \$\.([\w.]+)$', template, re.M)
        self.assertGreater(len(paths), 30)
        for path in paths:
            with self.subTest(path=path):
                value = metrics
                for key in path.split('.'):
                    self.assertIn(key, value)
                    value = value[key]


if __name__ == '__main__':
    unittest.main()
