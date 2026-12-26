"""Failure cases for the isolated nrr-ctl acceptance runner."""
import importlib.util
import pathlib
import unittest
from unittest import mock

PATH = pathlib.Path(__file__).resolve().parents[1] / 'nrr-ctl-acceptance.py'
spec = importlib.util.spec_from_file_location('nrr_ctl_acceptance', PATH)
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class AcceptanceGuards(unittest.TestCase):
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

    def test_refuses_binding_without_confirmation_metadata(self):
        snapshot = fixture()
        del snapshot['saved_bindings']['secondary']['user-confirmed']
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
                        'revision': ('a' if self.reads == 1 else 'b') * 64}

            def assign(self, *args):
                self.assigned = True

            def rule(self, *args):
                raise AssertionError('must not add a rule after hidden drift')

        with mock.patch.object(runner, 'write_journal'), mock.patch.object(runner, 'recover'):
            with self.assertRaisesRegex(ValueError, 'rules changed during assignment'):
                runner.run_acceptance(Fake(), 'third', 'unused.json', 'lab')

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
        for result in [{}, {'status': 'pending'}, {'status': 'complete', 'readiness': None}]:
            with self.assertRaises(ValueError):
                runner.check_dns(result)

    def test_requires_full_policy_fingerprint(self):
        for value in [None, '', 'not-a-fingerprint', 'g' * 64]:
            with self.assertRaises(ValueError):
                runner.fingerprint({'saved_policy_fingerprint': value})

    def test_recovery_refuses_foreign_rule_changes_before_mutating(self):
        class Fake:
            def rules(self):
                return {'rules': [{'id': 'R9', 'match_value': 'foreign.example'}],
                        'revision': 'rev'}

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
                return {'rules': [], 'revision': 'b' * 64}

            def connections(self):
                return {'saved_bindings': {'status': 'present',
                        'primary': {'stable-id': 'first'},
                        'secondary': {'stable-id': 'second'}},
                        'saved_policy_fingerprint': 'b' * 64}

        with self.assertRaisesRegex(ValueError, 'full rulebook.*full policy'):
            runner.recover(Fake(), {'domain': 'nrr-ctl-accept-test.invalid',
                'rules_digest': runner.digest_rules([]), 'rules_fingerprint': 'a' * 64,
                'policy_fingerprint': 'a' * 64, 'primary': 'first', 'secondary': 'second',
                'test_adapter': 'third'})

    def test_recovery_restores_connection_even_if_rules_drifted(self):
        class Fake:
            restored = False

            def rules(self):
                return {'rules': [{'id': 'foreign'}], 'revision': 'b' * 64}

            def connections(self):
                return {'saved_bindings': {'status': 'present',
                        'primary': {'stable-id': 'first'},
                        'secondary': {'stable-id': 'second' if self.restored else 'third'}},
                        'saved_policy_fingerprint': ('a' if self.restored else 'b') * 64}

            def assign(self, adapter, fingerprint, current):
                if (adapter, fingerprint, current) != ('second', 'b' * 64, 'third'):
                    raise AssertionError('unsafe restoration')
                self.restored = True

        fake = Fake()
        with self.assertRaises(ValueError):
            runner.recover(fake, {'domain': 'nrr-ctl-accept-test.invalid',
                'rules_digest': runner.digest_rules([]), 'rules_fingerprint': 'a' * 64,
                'policy_fingerprint': 'a' * 64, 'primary': 'first', 'secondary': 'second',
                'test_adapter': 'third'})
        self.assertTrue(fake.restored)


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
