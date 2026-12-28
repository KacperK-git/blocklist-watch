#!/usr/bin/env python3
"""Offline regression tests for provider timing, cache retention and exclusions."""
import contextlib
from email.utils import formatdate
import http.client
import importlib.util
import io
import ipaddress
import json
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location('watcher', Path(__file__).with_name('blocklist-watch.py'))
w = importlib.util.module_from_spec(spec)
spec.loader.exec_module(w)
NOW = 1797000000


def http_response(headers, body):
    """A real HTTPResponse that reads from memory, ending where body ends."""
    class Connection:
        def makefile(self, *_):
            return io.BytesIO(b'HTTP/1.1 200 OK\r\n' + headers + b'\r\n\r\n' + body)
    response = http.client.HTTPResponse(Connection())
    response.begin()
    response.url = 'https://feed.invalid/'
    return response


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

    def test_complete_and_broken_downloads(self):
        body = b'11.0.0.1\n' * 20000
        # With a date, the shortened list would otherwise be a valid feed.
        dated = b'\r\nLast-Modified: ' + formatdate(NOW-60, usegmt=True).encode()
        sized = b'Content-Length: %d' % len(body) + dated
        chunked = b'Transfer-Encoding: chunked' + dated
        chunks = b'%x\r\n%b\r\n0\r\n\r\n' % (len(body), body)
        for headers, raw in [(sized, body), (chunked, chunks), (b'Connection: close', body)]:
            with self.subTest(complete=headers), patch.object(w, 'urlopen', return_value=http_response(headers, raw)):
                self.assertEqual(w.http_get('https://feed.invalid/', {}, 30)[0], body)
        old = {'checked': NOW-86400, 'published': NOW-86400, 'records': 20000}
        half = len(body) // 2
        for headers, raw in [(sized, body[:half]), (chunked, chunks[:half]), (chunked, chunks[:-7]), (sized, b'')]:
            with self.subTest(broken=headers, size=len(raw)), patch.object(w.time, 'time', return_value=NOW), \
                    patch.object(w, 'urlopen', return_value=http_response(headers, raw)):
                _, payload, meta, msg = w.refresh_one('blocklist_de', ('cached', old), w.DEFAULT, False)
                self.assertEqual(payload, 'cached')
                self.assertEqual(meta['checked'], old['checked'])
                self.assertIn('cut off' if raw else 'cut off after 0 of', meta['error'])
                self.assertIn('ERROR', msg)

    def test_endless_downloads_are_stopped(self):
        with patch.object(w.time, 'monotonic', side_effect=[0, 60, 121]), \
                patch.object(w, 'urlopen', return_value=http_response(b'Connection: close', b'11.0.0.1\n' * 20000)):
            with self.assertRaisesRegex(ValueError, 'not finished after 120 seconds'):
                w.http_get('https://feed.invalid/', {}, 30)
        with patch.object(w, 'LIMIT', 1000), patch.object(w, 'urlopen', return_value=http_response(b'Connection: close', b'x' * 200000)):
            with self.assertRaisesRegex(ValueError, 'oversized'):
                w.http_get('https://feed.invalid/', {}, 30)

    def test_size_change_needs_confirmation(self):
        headers = {'last-modified': formatdate(NOW-60, usegmt=True)}
        for records, accepted in [(24, False), (25, True), (400, True), (401, False)]:
            body = ''.join(f'11.0.{i // 256}.{i % 256}\n' for i in range(records)).encode()
            old = {'checked': NOW-60, 'published': NOW-86400, 'records': 100}
            with self.subTest(records=records), patch.object(w.time, 'time', return_value=NOW), \
                    patch.object(w, 'http_get', return_value=(body, headers)):
                _, payload, meta, _ = w.refresh_one('blocklist_de', ('cached', old), w.DEFAULT, True)
                self.assertEqual(payload != 'cached', accepted)
                if not accepted:
                    self.assertIn('refresh --accept-size blocklist_de', meta['error'])
                    self.assertEqual(meta['records'], 100)
                    _, payload, meta, _ = w.refresh_one('blocklist_de', (payload, meta), w.DEFAULT, True, True)
                self.assertNotEqual(payload, 'cached')
                self.assertIsNone(meta['error'])
                self.assertEqual(meta['records'], records)

    def test_accept_size_only_affects_the_named_feed(self):
        calls = {}

        def refresh_one(name, row, c, force, accept_size=False):
            calls[name] = (force, accept_size)
            return name, *row, 'synthetic'

        cache = {name: ('cached', {}) for name in w.FEEDS}
        with patch.object(w, 'refresh_one', side_effect=refresh_one), patch.object(w, 'log'):
            w.refresh_cache(None, cache, w.DEFAULT, accept_size=['firehol2'])
        self.assertEqual(calls.pop('firehol2'), (True, True))
        self.assertEqual(set(calls.values()), {(False, False)})

    def test_unexpected_error_is_recorded(self):
        for error in (RuntimeError('synthetic'), TimeoutError()):
            with self.subTest(error=error), patch.object(w, 'http_get', side_effect=error):
                _, payload, meta, _ = w.refresh_one('ipsum', ('cached', {}), w.DEFAULT, False)
                self.assertEqual(payload, 'cached')
                self.assertTrue(meta['error'])

    def test_old_publication_accepted_and_older_copy_ignored(self):
        published = NOW-4*86400
        body = (json.dumps({'cidr':'11.0.0.1/32'})+'\n'+json.dumps({'timestamp':published,'copyright':'synthetic test'})+'\n').encode()
        with patch.object(w.time, 'time', return_value=NOW), patch.object(w, 'http_get', return_value=(body, {})):
            _, payload, meta, msg = w.refresh_one('spamhaus4', None, w.DEFAULT, False)
            self.assertTrue(payload)
            self.assertEqual(meta['published'], published)
            self.assertIn('updated', msg)
            newer = {**meta, 'published': published+1, 'checked': NOW-86400, 'sha256': 'different', 'error': 'earlier failure'}
            _, payload, meta, msg = w.refresh_one('spamhaus4', ('newer payload', newer), w.DEFAULT, False)
        self.assertEqual(payload, 'newer payload')
        self.assertEqual(meta, {**newer, 'checked': NOW, 'error': None})
        self.assertIn('older copy served', msg)

    def test_old_publication_still_sends_conditional_request(self):
        old = {'checked': NOW-86400, 'published': NOW-30*86400, 'last_modified': 'synthetic'}
        with patch.object(w.time, 'time', return_value=NOW), patch.object(w, 'http_get', return_value=(None, {})) as get:
            w.refresh_one('spamhaus6', ('cached', old), w.DEFAULT, False)
        self.assertEqual(get.call_args.args[1], old)

    def report(self, **changes):
        payload = json.dumps({score: {'4': [[184549377, 184549377]], '6': []} for score in ('1', '2')})
        meta = {'published': NOW-3600, 'checked': NOW-60, 'records': 1, 'error': None, **changes}
        config = {**w.DEFAULT, 'profile': 'maximum'}
        cache = {name: (payload, meta) for name in w.FEEDS}
        with patch.object(w.time, 'time', return_value=NOW):
            total, sources, issues, safe = w.desired(cache, config)
            self.assertTrue(safe)
            return w.report(total, sources, cache, config, issues, safe)

    def test_unchanged_upstream_is_not_stale(self):
        summary = self.report(published=NOW-30*86400)
        self.assertEqual(summary['warnings'], [])
        for name, info in summary['feeds'].items():
            with self.subTest(feed=name):
                self.assertFalse(info['stale'])
                self.assertEqual(info['age_hours'], 720)

    def test_stale_after_missed_checks(self):
        for name, (_, _, poll, limit) in w.FEEDS.items():
            with self.subTest(feed=name):
                self.assertGreaterEqual(limit, 2*poll)
                self.assertFalse(self.report(checked=NOW-limit)['feeds'][name]['stale'])
                summary = self.report(checked=NOW-limit-1, error='synthetic failure')
                self.assertTrue(summary['feeds'][name]['stale'])
                self.assertTrue(summary['feeds'][name]['included'])
        self.assertTrue(all(f['stale'] for f in self.report(checked=NOW+3600)['feeds'].values()))
        self.assertTrue(all(f['stale'] for f in self.report(checked=None)['feeds'].values()))

    def refresh(self, directory, failed=(), missing=()):
        """Run "refresh" in directory. Missing feeds failed and have no cached list."""
        payload = json.dumps({score: {'4': [[184549377, 184549377]], '6': []} for score in ('1', '2')})
        meta = {'published': NOW, 'checked': NOW, 'records': 1, 'error': None}

        def refresh_one(name, *_):
            if name in missing:
                return name, '', {'error': 'synthetic failure', 'attempted': NOW}, 'ERROR'
            return name, payload, {**meta, 'error': 'synthetic failure' if name in failed else None}, 'synthetic'

        config = Path(directory, 'config.json')
        config.write_text(json.dumps({'state_dir': 'state'}))
        with patch.object(w.sys, 'argv', ['blocklist-watch.py', 'refresh', '--config', str(config)]), \
                patch.object(w, 'refresh_one', side_effect=refresh_one), patch.object(w, 'log'), \
                contextlib.redirect_stdout(io.StringIO()):
            return w.main()

    def test_exit_code_ignores_failed_downloads(self):
        with tempfile.TemporaryDirectory() as directory:
            self.assertEqual(self.refresh(directory), 0)
            self.assertEqual(self.refresh(directory, failed=['spamhaus4']), 0)
            self.assertEqual(self.refresh(directory, missing=['spamhaus4']), 1)
            db = sqlite3.connect(Path(directory, 'state', 'blocklist-watch.db'))
            errors = [json.loads(details)['errors'] for details, in db.execute("SELECT details FROM history WHERE event='refresh' ORDER BY id")]
            db.close()
        self.assertEqual(errors, [{}, {'spamhaus4': 'synthetic failure'}, {'spamhaus4': 'synthetic failure'}])

    def test_downloads_survive_a_later_crash(self):
        with tempfile.TemporaryDirectory() as directory:
            # MemoryError is not handled anywhere, so it ends the run like a crash.
            with patch.object(w, 'desired', side_effect=MemoryError), self.assertRaises(MemoryError):
                self.refresh(directory)
            db = sqlite3.connect(Path(directory, 'state', 'blocklist-watch.db'))
            saved = {name for name, in db.execute('SELECT name FROM feeds')}
            db.close()
        self.assertEqual(saved, set(w.selection(w.DEFAULT)[0]))

    def test_blocked_feed_servers(self):
        addresses = {'raw.githubusercontent.com': ['11.0.0.1', '11.0.0.2', '2001:4860::1'], 'lists.blocklist.de': ['11.0.0.9']}

        def resolve(host, port, **_):
            if host not in addresses:
                raise OSError('synthetic DNS failure')
            return [(0, 0, 0, '', (address, port)) for address in addresses[host]]

        total = {4: [(int(ipaddress.ip_address('11.0.0.2')),)*2], 6: []}
        with patch.object(w.socket, 'getaddrinfo', side_effect=resolve):
            warnings = w.blocked_feed_servers(total, w.DEFAULT)
            self.assertEqual(w.blocked_feed_servers({4: [], 6: []}, w.DEFAULT), [])
        self.assertEqual(len(warnings), 1)
        self.assertIn('raw.githubusercontent.com: replies from 1 of 3 addresses are dropped (11.0.0.2)', warnings[0])

    def test_shipped_configs_keep_established_bypass(self):
        for name in ('blocklist-config.example.json', 'blocklist-config.maximum.json'):
            with self.subTest(config=name):
                config = json.loads(Path(__file__).with_name(name).read_text())
                self.assertTrue(config['established_bypass'])
                self.assertFalse(set(config) - set(w.DEFAULT))

    def test_one_run_at_a_time(self):
        with tempfile.TemporaryDirectory() as directory:
            config = {'state_dir': Path(directory)}
            entered, waiting = threading.Event(), threading.Event()

            def second():
                with w.only_run(config):
                    entered.set()

            thread = threading.Thread(target=second)
            with patch.object(w, 'log', side_effect=lambda message: waiting.set()):
                with w.only_run(config):
                    thread.start()
                    self.assertTrue(waiting.wait(5))
                    self.assertFalse(entered.is_set())
                self.assertTrue(entered.wait(5))
                thread.join()
        with w.only_run({'state_dir': Path(directory)}):
            self.assertFalse(Path(directory).exists())

    def test_incomplete_listing_is_checked_again(self):
        sets = w.hybrid_sets({4: [(1, 1), (5, 5), (100, 200)], 6: []})
        full = {name: s[2] for name, s in sets.items()}
        expected = {name: w.fingerprint(ranges) for name, ranges in full.items()}
        partial = {**full, 'blocked_hosts_v4': [(1, 1)]}
        for listings, delays in [([full], []), ([partial, partial, full], [1, 2]), ([partial] * 5, None)]:
            manager = Mock()
            manager.normalize.side_effect = listings
            with self.subTest(listings=len(listings)), patch.object(w.time, 'sleep') as sleep:
                if delays is None:
                    with self.assertRaisesRegex(RuntimeError, 'mismatch'):
                        w.verify(manager, expected)
                else:
                    w.verify(manager, expected)
                    self.assertEqual([call.args[0] for call in sleep.call_args_list], delays)

    def test_missing_table_and_other_nft_errors(self):
        manager = object.__new__(w.NftablesManager)
        with patch.object(manager, 'run', side_effect=RuntimeError('nft failed: Error: No such file or directory')):
            self.assertIsNone(manager.inspect())
        with patch.object(manager, 'run', side_effect=RuntimeError('nft failed: Operation not permitted')):
            with self.assertRaises(RuntimeError):
                manager.inspect()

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
