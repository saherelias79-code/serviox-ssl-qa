"""Offline checks for monitoring transitions and notification delivery."""
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import monitor


NOW = 1800000000
DNS = dict(caa=None, delegation=None, txt=None)
CERT = dict(sha256='1'*64, serial='1', issuerCN='Example', keyType='ec',
            tls='TLSv1.3', start=NOW-1, end=NOW+30*monitor.DAY+1)
BOT = dict(type='Bot', login='github-actions[bot]')


class ObservationTests(unittest.TestCase):
    def setUp(self):
        self.rows = []

    def check(self, cert, dns=DNS, *, seconds=1, repeat=False):
        t = self.rows[-1]['epoch'] + seconds if self.rows else NOW
        run = f'{len(self.rows)+1}/attempts/1'
        with patch.object(monitor.time, 'time', return_value=t):
            row = monitor.result(self.rows, dict(epoch=t, cert=cert, dns=dns), run)
        expected = self.rows[-1]['notice_run'] if repeat else run
        self.assertEqual(row['notice_run'], expected)
        self.rows.append(row)
        return row

    def test_repeat_change_recovery_and_recurrence(self):
        self.check('tls_failure')
        ongoing = self.check('tls_failure', repeat=True, seconds=monitor.DAY)
        self.assertFalse(ongoing['ok'])
        self.check('http_status_503')
        self.check('http_status_504')
        self.assertIn('recovered_after_error', self.check(CERT)['alerts'])
        self.check('http_status_504')

    def test_dns_changes_during_same_site_failure(self):
        self.check('tls_failure')
        for txt in ('a'*64, 'b'*64):
            changed = dict(DNS, txt=txt)
            self.check('tls_failure', changed)
            self.check('tls_failure', changed, repeat=True)
        self.check('tls_failure', 'dns_failure')
        self.check('tls_failure', 'dns_failure', repeat=True)
        self.assertIn('dns_recovered', self.check('tls_failure')['alerts'])

    def test_wrong_route_changes_with_incomplete_dns(self):
        for route in ('a'*64, 'b'*64):
            partial = dict(DNS, caa='timeout', route=route)
            self.check('tls_failure', partial)
            self.check('tls_failure', partial, repeat=True)

    def test_untrusted_error_text_is_rejected(self):
        for code in ('unknown_error', 'http_status_503_untrusted', 'certificate_invalid_raw'):
            with self.assertRaises(monitor.Guard):
                self.check(code)

    def test_dns_setup_before_first_success(self):
        old = dict(DNS, txt='a'*64)
        delegated = dict(DNS, delegation='b'*64)
        self.check('tls_handshake_failure', old)
        self.assertIn('dns_records_changed', self.check('tls_handshake_failure', delegated)['alerts'])
        self.check('tls_handshake_failure', delegated, repeat=True)
        self.check(CERT, delegated)
        self.assertEqual([], self.check(CERT, delegated, repeat=True)['alerts'])
        self.assertIn('dns_changed_since_baseline', self.check(CERT, old)['alerts'])
        self.assertIn('dns_recovered', self.check(CERT, delegated)['alerts'])

    def test_setup_change_at_first_success(self):
        self.check('tls_handshake_failure')
        new = dict(DNS, delegation='b'*64)
        self.assertIn('dns_records_changed', self.check(CERT, new)['alerts'])
        self.assertEqual([], self.check(CERT, new, repeat=True)['alerts'])

    def test_expiry_and_renewal_during_ongoing_dns_failure(self):
        def check(cert, **kwargs):
            return self.check(cert, 'dns_failure', **kwargs)

        check(CERT)
        self.assertIn('expiry_within_30d', check(CERT)['alerts'])
        check(CERT, repeat=True)
        candidate = dict(CERT, sha256='2'*64, serial='2', start=NOW+1,
                         end=NOW+90*monitor.DAY)
        self.assertIn('review_renewal_candidate', check(candidate)['alerts'])
        check(candidate, repeat=True)
        again = check(candidate, seconds=monitor.DAY)
        self.assertIn('review_candidate_seen_again', again['alerts'])


class CAATests(unittest.TestCase):
    name = monitor.HOST.split('.', 1)[1] + '.'

    def reply(self, **changes):
        record = dict(Status=0, TC=False, Question=[dict(name=self.name, type=257)])
        record.update(changes)
        return monitor.encode(record) + b'\n200'

    def test_two_empty_responses_required(self):
        answers = [self.reply(), self.reply(Answer=[])]
        with patch.object(monitor.subprocess, 'check_output', side_effect=answers) as curl:
            self.assertTrue(monitor.confirm_empty_caa())
            self.assertEqual(2, curl.call_count)
            self.assertNotEqual(curl.call_args_list[0].args, curl.call_args_list[1].args)

    def test_disagreement_and_invalid_responses_rejected(self):
        for invalid in (
            self.reply(Answer=[dict(type=5)]), self.reply(Answer=[dict(type=257)]),
            self.reply(Question=[dict(name=monitor.HOST+'.', type=257)]),
            self.reply(Question=[dict(name=self.name, type=1)]),
            self.reply(Status=3), self.reply(TC=True), self.reply()[:-3]+b'302',
            b'invalid\n200', monitor.subprocess.TimeoutExpired('curl', 5),
        ):
            with self.subTest(invalid=invalid), patch.object(
                    monitor.subprocess, 'check_output', side_effect=[self.reply(), invalid]):
                self.assertFalse(monitor.confirm_empty_caa())

    def observe(self, caa, confirmed):
        with patch.object(monitor, 'sample', side_effect=monitor.Guard('tls_failure')), \
                patch.object(monitor, 'dns_sample', return_value=dict(DNS, caa=caa)), \
                patch.object(monitor, 'confirm_empty_caa', return_value=confirmed) as confirm, \
                patch.object(monitor.time, 'sleep'):
            observation = monitor.observation()
            expected = (1 if confirmed else 3) if caa == 'timeout' else 0
            self.assertEqual(expected, confirm.call_count)
            return observation

    def test_confirmed_fallback_keeps_original_incident(self):
        prior = monitor.result([], self.observe(None, True), '1/attempts/1')
        row = monitor.result([prior], self.observe('timeout', True), '2/attempts/1')
        self.assertEqual('empty_confirmed', row['caa_fallback'])
        self.assertEqual(prior['dns'], row['dns'])
        self.assertEqual(prior['notice_run'], row['notice_run'])

    def test_other_results_and_unconfirmed_timeout_preserved(self):
        for caa in ('failure', 'f'*64):
            self.assertEqual(caa, self.observe(caa, True)['dns']['caa'])
        x = self.observe('timeout', False)
        self.assertEqual('timeout', x['dns']['caa'])
        self.assertEqual('unconfirmed', x['caa_fallback'])


class TimeoutTests(unittest.TestCase):
    def observe(self, site, dns):
        with patch.object(monitor, 'sample', side_effect=site) as site_call, \
                patch.object(monitor, 'dns_sample', side_effect=dns) as dns_call, \
                patch.object(monitor.time, 'sleep') as sleep:
            obs = monitor.observation()
        return obs, site_call.call_count, dns_call.call_count, sleep.call_count

    def test_http_timeout_then_success_is_evidence_only(self):
        with patch.object(monitor.time, 'time', return_value=NOW):
            prior = monitor.result([], dict(epoch=NOW, cert=CERT, dns=DNS), '1/attempts/1')
            obs, site, dns, pauses = self.observe(
                [monitor.Guard('http_timeout'), monitor.Guard('tls_timeout'), CERT], [DNS])
            row = monitor.result([prior], obs, '2/attempts/1')
        self.assertEqual((3, 1, 2), (site, dns, pauses))
        self.assertEqual({'https': 3}, row['attempts'])
        self.assertEqual([], row['alerts'])
        self.assertEqual(prior['notice_run'], row['notice_run'])

    def test_three_timeouts_are_one_incident_across_days(self):
        rows = []
        for i in range(2):
            with patch.object(monitor.time, 'time', return_value=NOW+i*monitor.DAY):
                obs, site, dns, pauses = self.observe([monitor.Guard('http_timeout')]*3, [DNS])
                rows.append(monitor.result(rows, obs, f'{i+1}/attempts/1'))
            self.assertEqual((3, 1, 2), (site, dns, pauses))
            self.assertEqual(['http_timeout'], rows[-1]['alerts'])
        self.assertEqual(rows[0]['notice_run'], rows[1]['notice_run'])

    def test_bad_certificate_after_timeout_is_reported_immediately(self):
        obs, site, dns, pauses = self.observe(
            [monitor.Guard('connection_timeout'), monitor.Guard('certificate_invalid_10')], [DNS])
        self.assertEqual('certificate_invalid_10', obs['cert'])
        self.assertEqual((2, 1, 1), (site, dns, pauses))

    def test_dns_timeout_retries_only_dns(self):
        obs, site, dns, pauses = self.observe([CERT], [dict(DNS, txt='timeout'), DNS])
        self.assertEqual(DNS, obs['dns'])
        self.assertEqual({'dns': 2}, obs['attempts'])
        self.assertEqual((1, 2, 1), (site, dns, pauses))

    def test_independent_dns_failure_cannot_be_hidden_by_retry(self):
        partial = dict(DNS, txt='timeout', route=None)
        obs, site, dns, pauses = self.observe([CERT], [partial])
        self.assertEqual(partial, obs['dns'])
        self.assertEqual((1, 1, 0), (site, dns, pauses))


class DeliveryTests(unittest.TestCase):
    def setUp(self):
        self.issues = []
        self.comments = []
        self.posts = []
        self.enterContext(patch.dict(os.environ, MODE='observe', ALERTS='tls_failure',
                                     COMMIT='a'*40, NOTICE_RUN='1/attempts/1', FAILED='true'))
        self.enterContext(patch.object(monitor, 'api', side_effect=self.api))
        self.output = self.enterContext(patch.object(monitor, 'output'))

    def api(self, path, method='GET', body=None):
        if method == 'GET' and path.startswith('/issues?'):
            self.assertIn('state=all', path)
            return self.issues
        if method == 'GET' and path.startswith('/issues/1/comments'):
            return self.comments
        self.assertEqual(method, 'POST')
        self.posts.append(path)
        saved = dict(body, user=BOT, html_url='https://example.org/')
        if path == '/issues':
            saved.update(number=1, state='open', comments=0)
            self.issues.append(saved)
        else:
            self.assertEqual(path, '/issues/1/comments')
            self.comments.append(saved)
            self.issues[0]['comments'] += 1
        return saved

    def test_closed_issue_still_proves_delivery(self):
        monitor.notify('1/attempts/1')
        self.output.assert_called_once_with('failed', 'true')
        self.output.reset_mock()
        self.issues[0]['state'] = 'closed'
        os.environ['COMMIT'] = 'b'*40
        monitor.notify('2/attempts/1')
        self.assertEqual(self.posts, ['/issues'])
        self.output.assert_not_called()

    def test_published_repeat_keeps_daily_evidence_and_original_notice(self):
        x = dict(epoch=NOW, cert='tls_failure', dns=DNS)
        first, second = '1/attempts/1', '2/attempts/1'
        with patch.object(monitor.time, 'time', return_value=NOW):
            prior = monitor.encode(monitor.result([], x, first)) + b'\n'
        monitor.notify(first)
        self.output.reset_mock()
        x['epoch'] += monitor.DAY
        old = dict(type='file', encoding='base64', content=monitor.b64(prior), sha='c'*40)
        saved = dict(commit=dict(sha='b'*40))
        with TemporaryDirectory() as directory:
            summary = Path(directory) / 'summary'
            os.environ.update(OBS=monitor.b64(monitor.encode(x)), GITHUB_STEP_SUMMARY=str(summary))
            with patch.object(monitor.time, 'time', return_value=x['epoch']), \
                    patch.object(monitor, 'api', side_effect=[old, saved]) as api:
                monitor.publish(second)
            self.assertIn('HTTPS checks **failed**', summary.read_text())
        data = monitor.base64.b64decode(api.call_args.args[2]['content'])
        self.assertTrue(data.startswith(prior))
        row = monitor.json.loads(data[len(prior):])
        self.assertFalse(row['ok'])
        self.assertEqual(['tls_failure'], row['alerts'])
        self.assertEqual(second, row['run'])
        outputs = {c.args[0].upper(): c.args[1] for c in self.output.call_args_list}
        self.assertEqual(first, outputs['NOTICE_RUN'])
        self.assertEqual('tls_failure', outputs['ALERTS'])
        self.output.reset_mock()
        os.environ.update(outputs)
        monitor.notify(second)
        self.assertEqual(['/issues'], self.posts)
        self.output.assert_not_called()

    def test_retry_if_bot_mention_missing_then_suppress(self):
        monitor.notify('1/attempts/1')
        # An ordinary user copying the missing bot mention cannot confirm it.
        self.comments.append(dict(self.issues[0], user=dict(type='User', login='example')))
        self.issues[0].update(body='Setup', comments=1)
        self.output.reset_mock()
        monitor.notify('2/attempts/1')
        self.output.assert_called_once_with('failed', 'true')
        self.output.reset_mock()
        monitor.notify('3/attempts/1')
        self.assertEqual(self.posts, ['/issues', '/issues/1/comments'])
        self.output.assert_not_called()


if __name__ == '__main__':
    unittest.main()
