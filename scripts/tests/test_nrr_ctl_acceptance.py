"""Failure cases for the isolated nrr-ctl acceptance runner."""
import contextlib
import hashlib
import importlib.util
import io
import json
import pathlib
import subprocess
import tempfile
import unittest
from unittest import mock

PATH = pathlib.Path(__file__).resolve().parents[1] / 'nrr-ctl-acceptance.py'
spec = importlib.util.spec_from_file_location('nrr_ctl_acceptance', PATH)
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)

EMPTY_REVISION = hashlib.sha256(b'{"schema-version":1,"primary":[],"secondary":[]}').hexdigest()


class AcceptanceGuards(unittest.TestCase):
    def test_accepts_only_the_mac_anchor_reconstructed_from_the_exact_id(self):
        snapshot = fixture()
        snapshot['source'] = 'windows-live'
        stable = '00:11:22:33:44:aa'
        snapshot['connections'][1]['id'] = stable
        binding = snapshot['saved_bindings']['secondary']
        binding['stable-id'] = stable
        binding['known-stable-ids'] = ['win-mac:00-11-22-33-44-AA']
        self.assertEqual(runner.check_bindings(snapshot, 'third'), ('first', stable))
        for aliases in (['win-mac:00-11-22-33-44-AB'],
                        ['win-mac:00-11-22-33-44-aa'],
                        ['win-mac:00-11-22-33-44-AA', 'old-id'],
                        ['win-mac:00-11-22-33-44-AA'] * 2):
            with self.subTest(aliases=aliases):
                binding['known-stable-ids'] = aliases
                with self.assertRaises(ValueError):
                    runner.check_bindings(snapshot, 'third')
        binding['known-stable-ids'] = ['win-mac:00-11-22-33-44-AA']
        snapshot['source'] = 'linux-live'
        with self.assertRaises(ValueError):
            runner.check_bindings(snapshot, 'third')

    def test_mac_anchor_does_not_allow_a_different_display_name(self):
        snapshot = fixture()
        stable = '00:11:22:33:44:aa'
        snapshot['connections'][1]['id'] = stable
        binding = snapshot['saved_bindings']['secondary']
        binding.update({'stable-id': stable, 'known-stable-ids': ['win-mac:00-11-22-33-44-AA'],
                        'display-name': 'different name'})
        with self.assertRaises(ValueError):
            runner.check_bindings(snapshot, 'third')

    def test_recovery_waits_only_for_the_exact_restored_fingerprint(self):
        stable = '00:11:22:33:44:aa'
        current = dict(fixture(), source='windows-live', saved_policy_fingerprint='b' * 64)
        current['connections'][1]['id'] = stable
        current['saved_bindings']['secondary'].update({'stable-id': 'third', 'display-name': 'third'})
        pending = dict(fixture(), source='windows-live', saved_policy_fingerprint='c' * 64)
        pending['connections'][1]['id'] = stable
        pending['saved_bindings']['secondary'].update({'stable-id': stable})
        restored = dict(fixture(), source='windows-live', saved_policy_fingerprint='a' * 64)
        restored['connections'][1]['id'] = stable
        restored['saved_bindings']['secondary'].update({
            'stable-id': stable, 'known-stable-ids': ['win-mac:00-11-22-33-44-AA']})
        ctl = mock.Mock()
        ctl.connections.side_effect = [current, pending, restored]
        with mock.patch.object(runner.time, 'sleep') as sleep:
            runner.recover_connection(ctl, {
                'primary': 'first', 'secondary': stable, 'test_adapter': 'third',
                'secondary_name': 'second', 'test_adapter_name': 'third',
                'policy_fingerprint': 'a' * 64})
        ctl.assign.assert_called_once_with(stable, 'b' * 64, 'third')
        sleep.assert_called_once()

    def test_empty_book_normalized_on_delete_is_refused_before_assignment(self):
        ctl = mock.Mock()
        ctl.connections.return_value = dict(fixture(), saved_policy_fingerprint='a' * 64)
        replies = {
            'dns.check': {'status': 'complete', 'readiness': {
                'listener': 'ready', 'redirect': 'ready', 'upstream': 'ready',
                'system-path': 'reachable'}},
            'connections.preview': {'policy-fingerprint': 'a' * 64, 'current-adapter-id': 'second'},
        }
        ctl.call.side_effect = lambda command, *args: replies[command]
        for raw in (b'{"schema-version":6,"primary":[],"secondary":[]}',
                    b'{"schema-version":1, "primary":[],"secondary":[]}'):
            with self.subTest(raw=raw), mock.patch.object(runner, 'write_journal') as journal:
                ctl.rules.return_value = {'revision': hashlib.sha256(raw).hexdigest(),
                                          'rules': [], 'unrecognized': 0, 'book_source': 'caller'}
                with self.assertRaisesRegex(ValueError, 'empty rulebook'):
                    runner.preflight(ctl, 'third')
                journal.assert_not_called()
                ctl.assign.assert_not_called()
                ctl.rule.assert_not_called()

    def test_preflight_checks_readiness_without_journal_or_mutations(self):
        ctl = mock.Mock()
        ctl.connections.return_value = dict(fixture(), saved_policy_fingerprint='a' * 64)
        ctl.rules.return_value = {'revision': EMPTY_REVISION, 'rules': [], 'unrecognized': 0,
                                  'book_source': 'caller'}

        def observe(command, *args):
            if command == 'dns.check':
                return {'status': 'complete', 'readiness': {
                    'listener': 'ready', 'redirect': 'ready', 'upstream': 'ready',
                    'system-path': 'reachable'}}
            if command == 'connections.preview':
                return {'policy-fingerprint': 'a' * 64, 'current-adapter-id': 'second'}
            raise AssertionError('unexpected command ' + command)

        ctl.call.side_effect = observe
        with tempfile.TemporaryDirectory() as home:
            executable = pathlib.Path(home).resolve() / 'test-ctl'
            executable.touch()
            args = ['acceptance', '--ctl', str(executable), '--hostname', 'lab',
                    '--adapter-id', 'third', '--confirm-isolated-test', '--preflight']
            output = io.StringIO()
            with (mock.patch.object(runner.sys, 'argv', args),
                  mock.patch.object(runner.socket, 'gethostname', return_value='lab'),
                  mock.patch.object(runner, 'Ctl', return_value=ctl),
                  mock.patch.object(runner, 'write_journal') as journal,
                  contextlib.redirect_stdout(output)):
                self.assertEqual(runner.main(), 0)
            self.assertEqual(json.loads(output.getvalue())['state'], 'preflight-ready')
            journal.assert_not_called()
            ctl.assign.assert_not_called()
            ctl.rule.assert_not_called()
            ctl.confirm.assert_not_called()
            ctl.rules.return_value['book_source'] = 'baseline'
            output = io.StringIO()
            with (mock.patch.object(runner.sys, 'argv', args),
                  mock.patch.object(runner.socket, 'gethostname', return_value='lab'),
                  mock.patch.object(runner, 'Ctl', return_value=ctl),
                  contextlib.redirect_stderr(output)):
                self.assertEqual(runner.main(), 1)
            self.assertEqual(json.loads(output.getvalue())['state'], 'failed')
            ctl.assign.assert_not_called()
            ctl.rule.assert_not_called()
            ctl.confirm.assert_not_called()

    def test_refuses_unapproved_or_wrong_host(self):
        for approved, expected in [(False, 'lab'), (True, 'other')]:
            with self.assertRaises(ValueError):
                runner.check_authorization(approved, expected, 'lab')

    def test_refuses_missing_or_ambiguous_binding(self):
        snapshot = fixture()
        snapshot['connections'][2]['selected_role_status'] = 'ambiguous'
        with self.assertRaises(ValueError):
            runner.check_bindings(snapshot, 'third')

    def test_refuses_existing_role_as_test_adapter(self):
        with self.assertRaises(ValueError):
            runner.check_bindings(fixture(), 'second')

    def test_refuses_ids_that_do_not_match_the_cli_adapter_id_exactly(self):
        for saved_id, test_id in [('SECOND', 'third'), ('second', 'THIRD')]:
            with self.subTest(saved_id=saved_id, test_id=test_id):
                snapshot = fixture()
                snapshot['saved_bindings']['secondary']['stable-id'] = saved_id
                with self.assertRaises(ValueError):
                    runner.check_bindings(snapshot, test_id)

    def test_refuses_binding_without_confirmation_metadata(self):
        snapshot = fixture()
        del snapshot['saved_bindings']['secondary']['user-confirmed']
        with self.assertRaises(ValueError):
            runner.check_bindings(snapshot, 'third')

    def test_refuses_incomplete_connection_metadata_as_a_validation_error(self):
        for field, value in [('stable-id', None), ('stable-id', 42)]:
            with self.subTest(field=field, value=value):
                snapshot = fixture()
                snapshot['saved_bindings']['secondary'][field] = value
                with self.assertRaises(ValueError):
                    runner.check_bindings(snapshot, 'third')
        for rows in [None, [None], [{'id': None}], [{'id': 42}]]:
            with self.subTest(rows=rows):
                snapshot = fixture()
                snapshot['connections'] = rows
                with self.assertRaises(ValueError):
                    runner.check_bindings(snapshot, 'third')

    def test_refuses_drift_before_restoration(self):
        baseline = [{'id': 'R1', 'type': 'domain', 'match_value': 'example.org'}]
        changed = [{'id': 'R1', 'type': 'domain', 'match_value': 'other.org'}]
        with self.assertRaises(ValueError):
            runner.check_rule_baseline(baseline, changed, 'nrr-ctl-test.invalid')

    def test_refuses_hidden_rule_changes_before_adding_fixture(self):
        class Fake:
            reads = 0
            assigned = False

            def call(self, command, *args):
                if command == 'dns.check':
                    return {'status': 'complete', 'readiness': {
                        'listener': 'ready', 'redirect': 'ready', 'upstream': 'ready',
                        'system-path': 'reachable'}}
                if command == 'connections.preview':
                    return {'policy-fingerprint': 'a' * 64, 'current-adapter-id': 'second'}
                raise AssertionError('unexpected command')

            def connections(self):
                result = fixture()
                result['saved_policy_fingerprint'] = 'a' * 64
                if self.assigned:
                    result['saved_bindings']['secondary']['stable-id'] = 'third'
                return result

            def rules(self):
                self.reads += 1
                return {'rules': [{'id': 'R1', 'type': 'application', 'match_value': None}],
                        'book_source': 'caller',
                        'revision': ('a' if self.reads == 1 else 'b') * 64}

            def assign(self, *args):
                self.assigned = True

            def rule(self, *args):
                raise AssertionError('must not add a rule after hidden drift')

        with mock.patch.object(runner, 'write_journal'), mock.patch.object(runner, 'recover'):
            with self.assertRaisesRegex(ValueError, 'rules changed during assignment'):
                runner.run_acceptance(Fake(), 'third', 'unused.json', 'lab')

    def test_inherited_rulebook_is_not_restored_by_deleting_a_temporary_rule(self):
        class Fake:
            def call(self, command, *args):
                if command == 'dns.check':
                    return {'status': 'complete', 'readiness': {
                        'listener': 'ready', 'redirect': 'ready', 'upstream': 'ready',
                        'system-path': 'reachable'}}
                if command == 'connections.preview':
                    return {'policy-fingerprint': 'a' * 64, 'current-adapter-id': 'second'}
                raise AssertionError('unexpected command ' + command)

            def connections(self):
                return dict(fixture(), saved_policy_fingerprint='a' * 64)

            def rules(self):
                return {'revision': 'b' * 64, 'rules': [], 'unrecognized': 0,
                        'book_source': 'baseline'}

            def assign(self, *args):
                raise AssertionError('inherited rules must be refused before mutation')

        with mock.patch.object(runner, 'write_journal'), mock.patch.object(runner, 'recover'):
            with self.assertRaisesRegex(ValueError, 'caller-owned'):
                runner.run_acceptance(Fake(), 'third', 'unused.json', 'lab')

    def test_recovery_never_deletes_from_a_book_that_became_inherited(self):
        ctl = mock.Mock()
        ctl.rules.return_value = {
            'book_source': 'baseline', 'revision': 'b' * 64,
            'rules': [{'id': 'R1', 'type': 'domain', 'target_route': 'primary',
                       'match_value': 'test.invalid', 'enabled': True}],
        }
        with self.assertRaisesRegex(ValueError, 'caller-owned'):
            runner.recover_rules(ctl, {'domain': 'test.invalid',
                                       'rules_digest': runner.digest_rules([])})
        ctl.rule.assert_not_called()

    def test_accepts_only_own_temporary_rule(self):
        baseline = [{'id': 'R1', 'type': 'domain', 'match_value': 'example.org'}]
        extra = {'id': 'R2', 'type': 'domain', 'match_value': 'nrr-ctl-test.invalid',
                 'target_route': 'primary', 'enabled': True}
        self.assertEqual(runner.check_rule_baseline(baseline, baseline + [extra],
                                                    'nrr-ctl-test.invalid'), 'R2')

    def test_refuses_duplicate_temporary_rule(self):
        extra = {'id': 'R2', 'type': 'domain', 'match_value': 'nrr-ctl-test.invalid',
                 'target_route': 'primary', 'enabled': True}
        with self.assertRaises(ValueError):
            runner.check_rule_baseline([], [extra, extra], 'nrr-ctl-test.invalid')

    def test_requires_completed_dns_observation(self):
        for result in [{}, {'status': 'pending'}, {'status': 'complete', 'readiness': None},
                       {'status': 'complete', 'readiness': ['ready']}]:
            with self.assertRaises(ValueError):
                runner.check_dns(result)

    def test_bad_connection_metadata_during_recovery_requires_review_without_assignment(self):
        journal = dict(primary='first', secondary='second', test_adapter='third',
                       secondary_name='second', test_adapter_name='third',
                       policy_fingerprint='a' * 64)
        for field in ('saved_bindings', 'primary', 'secondary', 'connections'):
            with self.subTest(field=field):
                snapshot = dict(fixture(), saved_policy_fingerprint='b' * 64)
                saved = snapshot['saved_bindings']
                saved['secondary'].update({'stable-id': 'third', 'display-name': 'third'})
                target = saved if field in ('primary', 'secondary') else snapshot
                target[field] = [None]
                ctl = mock.Mock()
                ctl.connections.return_value = snapshot
                with self.assertRaises(ValueError):
                    runner.recover_connection(ctl, journal)
                ctl.assign.assert_not_called()

    def test_requires_full_policy_fingerprint(self):
        for value in [None, '', 'not-a-fingerprint', 'g' * 64]:
            with self.assertRaises(ValueError):
                runner.fingerprint({'saved_policy_fingerprint': value})

    def test_recovery_refuses_foreign_rule_changes_before_mutating(self):
        class Fake:
            def rules(self):
                return {'rules': [{'id': 'R9', 'match_value': 'foreign.example'}],
                        'revision': 'rev', 'book_source': 'caller'}

            def rule(self, *args):
                self.fail_if_called()

            def connections(self):
                raise ValueError('connection state unavailable')

            def fail_if_called(self):
                raise AssertionError('must not change unrelated rules')

        with self.assertRaises(ValueError):
            runner.recover(Fake(), {'domain': 'nrr-ctl-accept-test.invalid',
                                   'rules_digest': runner.digest_rules([])})

    def test_recovery_checks_full_fingerprints_even_when_projection_matches(self):
        class Fake:
            def rules(self):
                return {'rules': [], 'revision': 'b' * 64, 'book_source': 'caller'}

            def connections(self):
                return dict(fixture(), saved_policy_fingerprint='b' * 64)

        with (mock.patch.object(runner.time, 'monotonic', side_effect=[0, 9]),
              self.assertRaisesRegex(ValueError, 'full rulebook.*full policy')):
            runner.recover(Fake(), {'domain': 'nrr-ctl-accept-test.invalid',
                'rules_digest': runner.digest_rules([]), 'rules_fingerprint': 'a' * 64,
                'policy_fingerprint': 'a' * 64, 'primary': 'first', 'secondary': 'second',
                'secondary_name': 'second', 'test_adapter': 'third'})

    def test_recovery_restores_connection_even_if_rules_drifted(self):
        class Fake:
            restored = False

            def rules(self):
                return {'rules': [{'id': 'foreign'}], 'revision': 'b' * 64,
                        'book_source': 'caller'}

            def connections(self):
                snapshot = fixture()
                snapshot['saved_policy_fingerprint'] = ('a' if self.restored else 'b') * 64
                if not self.restored:
                    snapshot['saved_bindings']['secondary'].update({
                        'stable-id': 'third', 'display-name': 'third',
                    })
                return snapshot

            def assign(self, adapter, fingerprint, current):
                if (adapter, fingerprint, current) != ('second', 'b' * 64, 'third'):
                    raise AssertionError('unsafe restoration')
                self.restored = True

        fake = Fake()
        with self.assertRaises(ValueError):
            runner.recover(fake, {'domain': 'nrr-ctl-accept-test.invalid',
                'rules_digest': runner.digest_rules([]), 'rules_fingerprint': 'a' * 64,
                'policy_fingerprint': 'a' * 64, 'primary': 'first', 'secondary': 'second',
                'test_adapter': 'third', 'secondary_name': 'second', 'test_adapter_name': 'third'})
        self.assertTrue(fake.restored)

    def test_recovery_does_not_overwrite_foreign_binding_metadata(self):
        snapshot = fixture()
        snapshot['saved_bindings']['secondary'].update({
            'stable-id': 'third', 'display-name': 'third',
            'known-stable-ids': ['foreign-adapter'],
        })
        snapshot['saved_policy_fingerprint'] = 'b' * 64
        ctl = mock.Mock()
        ctl.connections.return_value = snapshot
        with self.assertRaises(ValueError):
            runner.recover_connection(ctl, {
                'primary': 'first', 'secondary': 'second', 'test_adapter': 'third',
                'policy_fingerprint': 'a' * 64, 'secondary_name': 'second',
                'test_adapter_name': 'third',
            })
        ctl.assign.assert_not_called()

    def test_invalid_rule_rows_do_not_skip_independent_binding_restore(self):
        baseline = dict(fixture(), saved_policy_fingerprint='a' * 64)
        changed = dict(fixture(), saved_policy_fingerprint='b' * 64)
        changed['saved_bindings']['secondary'].update({
            'stable-id': 'third', 'display-name': 'third',
        })
        journal = dict(primary='first', secondary='second', test_adapter='third',
                       secondary_name='second', test_adapter_name='third',
                       policy_fingerprint='a' * 64, domain='test.invalid',
                       rules_digest=runner.digest_rules([]), rules_fingerprint='c' * 64)
        for rows in ([None], ['broken'], [{'id': ''}], [{'id': 'R1'}, {'id': 'R1'}]):
            with self.subTest(rows=rows):
                ctl = runner.Ctl('test-ctl')
                ctl.call = mock.Mock(return_value=dict(book_source='caller', rules=rows,
                                                       revision='c' * 64, unrecognized=0))
                ctl.connections = mock.Mock(side_effect=[changed, baseline])
                ctl.assign = mock.Mock()
                ctl.rule = mock.Mock()
                with self.assertRaises(ValueError):
                    runner.recover(ctl, journal)
                ctl.assign.assert_called_once_with('second', 'b' * 64, 'third')
                ctl.rule.assert_not_called()

    def test_incomplete_rule_rows_rejected_before_assignment(self):
        ctl = runner.Ctl('test-ctl')
        for rows in ([None], [{}], [{'id': ''}], [{'id': 'R1'}, {'id': 'R1'}]):
            with self.subTest(rows=rows):
                ctl.call = mock.Mock(return_value=dict(book_source='caller', rules=rows,
                                                       revision='c' * 64, unrecognized=0))
                with self.assertRaises(ValueError):
                    ctl.rules()

    def test_malformed_rule_response_does_not_skip_connection_recovery(self):
        ctl = runner.Ctl('test-ctl')
        connections = subprocess.CompletedProcess([], 0, stdout=json.dumps({
            'schema_version': 1, 'command': 'connections.list', 'ok': True,
            'result': dict(fixture(), saved_policy_fingerprint='a' * 64),
        }))
        observations = [
            subprocess.CompletedProcess([], 0, stdout='[]'),
            connections,
            connections,
        ]
        journal = {'primary': 'first', 'secondary': 'second', 'test_adapter': 'third',
                   'policy_fingerprint': 'a' * 64}
        with mock.patch.object(runner.subprocess, 'run', side_effect=observations) as run:
            with self.assertRaisesRegex(ValueError, 'rules.list'):
                runner.recover(ctl, journal)
        self.assertIn(['test-ctl', 'connections', 'list'],
                      [call.args[0] for call in run.call_args_list])

    def test_unresolved_confirmation_prevents_recovery_after_restart(self):
        class FakeCtl(runner.Ctl):
            def __init__(self):
                super().__init__('test-ctl')
                self.confirm_started = False
                self.read_after_confirm = 0

            def call(self, command, *args, token=None):
                if self.confirm_started:
                    self.read_after_confirm += 1
                if command == 'dns.check':
                    return {'status': 'complete', 'readiness': {
                        'listener': 'ready', 'redirect': 'ready', 'upstream': 'ready',
                        'system-path': 'reachable'}}
                if command == 'connections.list':
                    return dict(fixture(), saved_policy_fingerprint='a' * 64)
                if command == 'rules.list':
                    return {'revision': EMPTY_REVISION, 'rules': [], 'unrecognized': 0,
                            'book_source': 'caller'}
                if command == 'connections.preview':
                    return {'policy-fingerprint': 'a' * 64, 'current-adapter-id': 'second'}
                if command == 'connections.propose':
                    return {'policy-fingerprint': 'a' * 64, 'adapter-id': 'third',
                            'role': 'secondary', 'confirmation-token': 'test-token'}
                if command == 'connections.confirm':
                    self.confirm_started = True
                    raise ValueError('connections.confirm failed: confirmation-result-unknown')
                raise AssertionError('unexpected command ' + command)

        with tempfile.TemporaryDirectory() as home:
            home = pathlib.Path(home).resolve()
            path = home / 'recovery.json'
            executable = home / 'test-ctl'
            executable.touch()
            ctl = FakeCtl()
            with mock.patch.object(runner.pathlib.Path, 'home', return_value=home):
                with self.assertRaises(ValueError):
                    runner.run_acceptance(ctl, 'third', path, 'lab')
                self.assertTrue(ctl.confirm_started)
                self.assertTrue(path.is_file())
                # The service can still commit the original operation after
                # returning baseline snapshots to a new recovery invocation.
                args = ['acceptance', '--ctl', str(executable), '--hostname', 'lab',
                        '--adapter-id', 'third', '--journal', str(path),
                        '--confirm-isolated-test', '--recover']
                with (mock.patch.object(runner.sys, 'argv', args),
                      mock.patch.object(runner.socket, 'gethostname', return_value='lab'),
                      mock.patch.object(runner, 'Ctl', return_value=ctl)):
                    self.assertEqual(runner.main(), 1)
                self.assertEqual(ctl.read_after_confirm, 0)
                self.assertTrue(path.is_file())
                self.assertTrue(runner.pending_marker(path).is_file())

    def test_terminal_failure_allows_recovery_but_timeout_leaves_marker(self):
        with tempfile.TemporaryDirectory() as home:
            home = pathlib.Path(home).resolve()
            ctl = runner.Ctl('test-ctl')
            ctl.journal = home / 'recovery.json'
            preview = {'confirmation-token': 'test-token'}
            terminal_failure = subprocess.CompletedProcess([], 5, stdout=json.dumps({
                'schema_version': 1, 'command': 'rules.confirm', 'ok': False,
                'error': {'code': 'operation-failed'},
            }))

            def finish_confirm(*args, **kwargs):
                self.assertTrue(runner.pending_marker(ctl.journal).is_file())
                return terminal_failure

            with mock.patch.object(runner.pathlib.Path, 'home', return_value=home):
                with mock.patch.object(runner.subprocess, 'run', side_effect=finish_confirm):
                    with self.assertRaisesRegex(ValueError, 'operation-failed'):
                        ctl.confirm('rules', preview)
                self.assertFalse(runner.pending_marker(ctl.journal).exists())
                with mock.patch.object(runner.subprocess, 'run',
                                       side_effect=subprocess.TimeoutExpired('test-ctl', 100)):
                    with self.assertRaisesRegex(ValueError, 'transport failed'):
                        ctl.confirm('rules', preview)
                self.assertTrue(runner.pending_marker(ctl.journal).is_file())


def fixture():
    return {'saved_bindings': {'status': 'present',
            'primary': {'stable-id': 'first', 'known-stable-ids': [],
                        'user-confirmed': True, 'display-name': 'first'},
            'secondary': {'stable-id': 'second', 'known-stable-ids': [],
                          'user-confirmed': True, 'display-name': 'second'}},
            'connections': [dict(id=i, name=i, assignment_name=i, usable=True, selected_role=r,
                                 selected_role_status='assigned' if r else 'unassigned')
                            for i, r in [('first', 'primary'), ('second', 'secondary'),
                                         ('third', None)]]}


if __name__ == '__main__':
    unittest.main()
