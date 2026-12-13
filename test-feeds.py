#!/usr/bin/env python3
"""Offline regression tests for provider timing, cache retention and exclusions."""
import importlib.util
import ipaddress
import json
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('watcher', Path(__file__).with_name('blocklist-watch.py'))
w = importlib.util.module_from_spec(spec)
spec.loader.exec_module(w)
NOW = 1797000000


class FeedTests(unittest.TestCase):
    def test_poll_tolerance_and_unchanged_publication(self):
        for name, (_, _, poll, _) in w.FEEDS.items():
            with self.subTest(feed=name):
                old = {'checked': NOW-poll+60, 'published': NOW-poll-3600, 'records': 1}
                with patch.object(w.time, 'time', return_value=NOW), patch.object(w, 'http_get', return_value=(None, {})) as get:
                    _, payload, meta, msg = w.refresh_one(name, ('cached', old), w.DEFAULT, False)
                    get.assert_called_once()
                self.assertEqual(payload, 'cached')
                self.assertEqual(meta['published'], old['published'])
                self.assertEqual(meta['checked'], NOW)
                self.assertIn('304 unchanged', msg)

    def test_not_due(self):
        old = {'checked': NOW-60, 'published': NOW-3600}
        with patch.object(w.time, 'time', return_value=NOW), patch.object(w, 'http_get') as get:
            _, _, _, msg = w.refresh_one('blocklist_de', ('cached', old), w.DEFAULT, False)
            get.assert_not_called()
        self.assertIn('not due', msg)

    def test_spamhaus_minimum_on_force(self):
        old = {'checked': NOW-3599, 'published': NOW-86400}
        with patch.object(w.time, 'time', return_value=NOW), patch.object(w, 'http_get') as get:
            _, _, _, msg = w.refresh_one('spamhaus4', ('cached', old), w.DEFAULT, True)
            get.assert_not_called()
        self.assertIn('one-hour minimum', msg)

    def test_failure_retains_payload(self):
        old = {'checked': NOW-3600, 'published': NOW-86400, 'records': 1}
        with patch.object(w.time, 'time', return_value=NOW), patch.object(w, 'http_get', side_effect=OSError('synthetic failure')):
            _, payload, meta, msg = w.refresh_one('blocklist_de', ('cached', old), w.DEFAULT, False)
        self.assertEqual(payload, 'cached')
        self.assertEqual(meta['published'], old['published'])
        self.assertTrue(meta['error'])
        self.assertIn('ERROR', msg)

    def test_stale_snapshot_accepted_and_rollback_rejected(self):
        published = NOW-4*86400
        body = (json.dumps({'cidr':'11.0.0.1/32'})+'\n'+json.dumps({'timestamp':published,'copyright':'synthetic test'})+'\n').encode()
        with patch.object(w.time, 'time', return_value=NOW), patch.object(w, 'http_get', return_value=(body, {})):
            _, payload, meta, msg = w.refresh_one('spamhaus4', None, w.DEFAULT, False)
            self.assertTrue(payload)
            self.assertEqual(meta['published'], published)
            self.assertIn('STALE', msg)
            with self.assertRaisesRegex(ValueError, 'backwards'):
                w.parse_snapshot(body, 'spamhaus4', {}, {'published':published+1}, w.DEFAULT)

    def test_exclusions(self):
        allow = w.exclusions(w.DEFAULT)
        for address in ['127.0.0.1','10.1.2.3','172.17.0.1','172.31.255.255','192.168.1.1','100.64.0.1','::1','fd00::1','fe80::1']:
            with self.subTest(address=address):
                addr = ipaddress.ip_address(address)
                self.assertTrue(w.contains(allow[addr.version], addr))
        for address in ['172.15.255.255','172.32.0.0']:
            addr = ipaddress.ip_address(address)
            self.assertFalse(w.contains(allow[4], addr))


if __name__ == '__main__':
    unittest.main()
