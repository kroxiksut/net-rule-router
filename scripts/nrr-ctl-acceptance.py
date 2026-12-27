"""Exercise nrr-ctl on an explicitly authorized, disposable test profile.

Requires two confirmed, reconstructible bindings and a third usable adapter.
The profile must already have a committed caller-owned rulebook. An absent or
inherited rulebook cannot be restored by deleting a temporary rule, so those
profiles are refused. Run with exclusive access to the disposable profile;
the rule revision alone does not distinguish equal content from different owners.
Never changes protection settings. The journal permits guarded recovery after
interruption. Run with --help for the required host and adapter safeguards.
This tests control-plane operations; it does not prove packet enforcement.

Run only in an authorized isolated guest with a disposable user policy:
  python nrr-ctl-acceptance.py --ctl ABSOLUTE_CTL_PATH --hostname GUEST_NAME --adapter-id TEST_ID --journal HOME/unique-test.json --confirm-isolated-test

Add --preflight instead of --journal to check readiness without changing policy.

The journal must be a new .json directly in the current user's home. It contains
adapter IDs, hostname, a synthetic domain and fingerprints, never tokens or
rule contents. Retain it until restoration is verified. After interruption,
repeat the command with --recover and the same arguments. Recovery refuses
unexpected changes. A pending confirmation marker requires manual review
because a lost reply does not establish whether the service is still writing.
Retain the journal and any marker until restoration has been checked.
"""
import argparse
import hashlib
import json
import os
import pathlib
import re
import secrets
import socket
import stat
import subprocess
import sys


def check_authorization(approved, expected, actual):
    if not approved or not expected or expected.casefold() != actual.casefold():
        raise ValueError('isolated test authorization or hostname mismatch')


def check_bindings(snapshot, adapter):
    if not isinstance(snapshot, dict) or not isinstance(adapter, str) or not adapter:
        raise ValueError('connection snapshot unavailable')
    saved = snapshot.get('saved_bindings')
    if not isinstance(saved, dict) or saved.get('status') != 'present':
        raise ValueError('saved bindings unavailable')
    rows = snapshot.get('connections')
    if not isinstance(rows, list):
        raise ValueError('connection list unavailable')
    by_id = {}
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get('id'), str):
            raise ValueError('invalid adapter identity')
        key = row['id'].casefold()
        if not key or key in by_id:
            raise ValueError('ambiguous adapter identity')
        by_id[key] = row
    ids = []
    for role in ('primary', 'secondary'):
        binding = saved.get(role)
        if not isinstance(binding, dict) or not isinstance(binding.get('stable-id'), str):
            raise ValueError('binding cannot be restored exactly: ' + role)
        stable = binding['stable-id']
        row = by_id.get(stable.casefold())
        # Assignment reconstructs only a confirmed binding with the current
        # adapter name and no historical IDs. Refuse all other metadata.
        if (not row or stable != row.get('id') or binding.get('user-confirmed') is not True
                or not binding.get('display-name')
                or binding['display-name'] != row.get('assignment_name')
                or binding.get('known-stable-ids', [])
                or row.get('usable') is not True
                or row.get('selected_role') != role
                or row.get('selected_role_status') != 'assigned'):
            raise ValueError('binding cannot be restored exactly: ' + role)
        ids.append(stable)
    target = by_id.get(adapter.casefold())
    if (ids[0].casefold() == ids[1].casefold() or adapter.casefold() in
            {i.casefold() for i in ids} or not target or adapter != target.get('id')
            or target.get('usable') is not True
            or not target.get('assignment_name')
            or target.get('selected_role_status') != 'unassigned'
            or target.get('selected_role') is not None):
        raise ValueError('test adapter must be a distinct usable unassigned adapter')
    return tuple(ids)


def check_rule_baseline(baseline, current, domain):
    def keyed(rows):
        result = {}
        for row in rows:
            key = row.get('id')
            if not isinstance(key, str) or not key or key in result:
                raise ValueError('ambiguous rule identity')
            result[key] = row
        return result
    before, after = keyed(baseline), keyed(current)
    if any(after.get(key) != row for key, row in before.items()):
        raise ValueError('existing rules changed')
    extra = [row for key, row in after.items() if key not in before]
    if not extra:
        return None
    if (len(extra) != 1 or extra[0].get('type') != 'domain'
            or extra[0].get('match_value') != domain
            or extra[0].get('target_route') != 'primary'
            or extra[0].get('enabled') is not True):
        raise ValueError('unexpected rule changes')
    return extra[0]['id']


def check_dns(result):
    readiness = result.get('readiness') or {}
    if (result.get('status') != 'complete'
            or any(readiness.get(k) != 'ready' for k in ('listener', 'redirect', 'upstream'))
            or readiness.get('system-path') != 'reachable'):
        raise ValueError('DNS observation did not establish a ready system path')


def digest_rules(rows):
    rows = sorted(rows, key=lambda row: row['id'])
    data = json.dumps(rows, sort_keys=True, separators=(',', ':'), ensure_ascii=True)
    return hashlib.sha256(data.encode('ascii')).hexdigest()


def require_caller_book(snapshot):
    # Equal rule content does not restore inheritance after creating a user book.
    if snapshot.get('book_source') != 'caller':
        raise ValueError('caller-owned committed rulebook required')


def fingerprint(snapshot):
    value = snapshot.get('saved_policy_fingerprint')
    if not isinstance(value, str) or len(value) != 64 or any(
            c not in '0123456789abcdef' for c in value):
        raise ValueError('full saved policy fingerprint unavailable')
    return value


class CtlError(ValueError):
    def __init__(self, command, code, exit_code):
        super().__init__(command + ' failed: ' + code)
        self.code = code
        self.exit_code = exit_code


class Ctl:
    def __init__(self, executable):
        self.executable = str(executable)
        self.journal = None

    def call(self, command, *args, token=None):
        argv = [self.executable, *args]
        try:
            proc = subprocess.run(argv, input=None if token is None else token + '\n',
                                  capture_output=True, text=True, encoding='utf-8',
                                  timeout=100, check=False)
            if len(proc.stdout) > 4 * 1024 * 1024:
                raise ValueError('response too large')
            reply = json.loads(proc.stdout)
        except (OSError, subprocess.TimeoutExpired, UnicodeError, json.JSONDecodeError) as exc:
            # Do not log stdout, stderr or a confirmation token.
            raise ValueError('nrr-ctl transport failed: ' + command) from exc
        if (not isinstance(reply, dict) or type(reply.get('schema_version')) is not int
                or reply['schema_version'] != 1 or reply.get('command') != command):
            raise ValueError(command + ' failed: invalid-response')
        if proc.returncode or reply.get('ok') is not True:
            error = reply.get('error')
            code = error.get('code') if isinstance(error, dict) else None
            if (not proc.returncode or reply.get('ok') is not False
                    or not isinstance(code, str) or not re.fullmatch(r'[a-z0-9-]{1,80}', code)):
                raise ValueError(command + ' failed: invalid-response')
            raise CtlError(command, code, proc.returncode)
        result = reply.get('result')
        if not isinstance(result, dict):
            raise ValueError(command + ' returned no result')
        return result

    def connections(self):
        return self.call('connections.list', 'connections', 'list')

    def rules(self):
        result = self.call('rules.list', 'rules', 'list')
        if (not isinstance(result.get('revision'), str) or not result['revision']
                or result.get('unrecognized') != 0 or not isinstance(result.get('rules'), list)):
            raise ValueError('complete rules snapshot unavailable')
        require_caller_book(result)
        return result

    def confirm(self, kind, preview):
        token = preview.get('confirmation-token')
        if not isinstance(token, str) or not token or len(token) > 128:
            raise ValueError('confirmation token unavailable')
        if self.journal is None:
            raise ValueError('confirmation requires a recovery journal')
        marker = pending_marker(self.journal)
        write_journal(marker, {'command': kind + '.confirm'})
        try:
            result = self.call(kind + '.confirm', kind, 'confirm', token=token)
        except CtlError as exc:
            if exc.exit_code == 5 and exc.code in ('confirmation-rejected', 'operation-failed'):
                marker.unlink()
            raise
        if result.get('state') != 'completed':
            raise ValueError(kind + ' confirmation did not complete')
        marker.unlink()

    def assign(self, adapter, expected_fingerprint, expected_current):
        preview = self.call('connections.preview', 'connections', 'preview', 'secondary', adapter)
        fp = preview.get('policy-fingerprint')
        if (fp != expected_fingerprint or preview.get('current-adapter-id') != expected_current
                or preview.get('first-policy') is not None):
            raise ValueError('existing connection policy unavailable')
        proposal = self.call('connections.propose', 'connections', 'propose',
                             'secondary', adapter, '--expect-fingerprint', fp)
        if (proposal.get('policy-fingerprint') != fp or proposal.get('adapter-id') != adapter
                or proposal.get('role') != 'secondary' or proposal.get('unbind', False)):
            raise ValueError('connection proposal differs from preview')
        self.confirm('connections', proposal)

    def rule(self, kind, value, revision):
        preview = self.call('rules.preview', 'rules', 'preview', 'primary', kind, value,
                            '--base-revision', revision)
        if (preview.get('route') != 'primary' or preview.get('rule-type') != kind
                or preview.get('value') != value or preview.get('base-revision') != revision):
            raise ValueError('rule preview differs from requested change')
        self.confirm('rules', preview)

    def toggle(self, enabled, rule_id, revision):
        kind = 'enable' if enabled else 'disable'
        preview = self.call('rules.preview', 'rules', 'preview', 'primary', kind, rule_id,
                            '--base-revision', revision)
        if (preview.get('route') != 'primary' or preview.get('rule-type') != kind
                or preview.get('value') != rule_id or preview.get('base-revision') != revision):
            raise ValueError('rule toggle preview differs from requested change')
        self.confirm('rules', preview)


def journal_path(path):
    # Keep identifiers in the current user's home, never in the checkout or a
    # shared staging directory. Reject redirected parent paths.
    path = pathlib.Path(path).absolute()
    home = pathlib.Path.home().resolve(strict=True)
    if path.parent != home or path.parent.resolve(strict=True) != home or not path.name.endswith('.json'):
        raise ValueError('journal must be a .json file directly in the current user home')
    return path


def pending_marker(path):
    path = journal_path(path)
    return path.with_name(path.name + '.pending.json')


def check_no_pending_confirmation(path):
    try:
        pending_marker(path).lstat()
    except FileNotFoundError:
        return
    raise ValueError('confirmation may still be in progress; manual review required')


def private_windows_file(path, read=False):
    import ctypes
    import msvcrt
    from ctypes import wintypes
    class SecurityAttributes(ctypes.Structure):
        _fields_ = [('length', wintypes.DWORD), ('descriptor', wintypes.LPVOID),
                    ('inherit', wintypes.BOOL)]
    advapi = ctypes.WinDLL('advapi32', use_last_error=True)
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    convert = advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW
    convert.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(wintypes.LPVOID),
                        ctypes.POINTER(wintypes.DWORD)]
    convert.restype = wintypes.BOOL
    descriptor = wintypes.LPVOID()
    # Protected DACL: owner and LocalSystem only.
    if not convert('D:P(A;;FA;;;OW)(A;;FA;;;SY)', 1, ctypes.byref(descriptor), None):
        raise OSError(ctypes.get_last_error(), 'cannot create private journal descriptor')
    kernel.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                  ctypes.POINTER(SecurityAttributes), wintypes.DWORD,
                                  wintypes.DWORD, wintypes.HANDLE]
    kernel.CreateFileW.restype = wintypes.HANDLE
    kernel.LocalFree.argtypes = [wintypes.HANDLE]
    kernel.LocalFree.restype = wintypes.HANDLE
    try:
        attrs = SecurityAttributes(ctypes.sizeof(SecurityAttributes), descriptor, False)
        handle = kernel.CreateFileW(str(path), 0x80000000 if read else 0x40000000,
                                    0, ctypes.byref(attrs), 3 if read else 1,
                                    0x00200000 | 0x80, None)  # OPEN_EXISTING/CREATE_NEW
        if handle == ctypes.c_void_p(-1).value:
            raise OSError(ctypes.get_last_error(), 'cannot create private journal')
        try:
            if read:
                class AttributeTagInfo(ctypes.Structure):
                    _fields_ = [('attributes', wintypes.DWORD), ('tag', wintypes.DWORD)]
                info = AttributeTagInfo()
                query = kernel.GetFileInformationByHandleEx
                query.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD]
                query.restype = wintypes.BOOL
                if (not query(handle, 9, ctypes.byref(info), ctypes.sizeof(info))
                        or info.attributes & 0x400):
                    raise OSError('journal is a reparse point or cannot be inspected')
            return msvcrt.open_osfhandle(handle, (os.O_RDONLY if read else os.O_WRONLY) | os.O_BINARY)
        except OSError:
            kernel.CloseHandle.argtypes = [wintypes.HANDLE]
            kernel.CloseHandle(handle)
            raise
    finally:
        kernel.LocalFree(descriptor)


def write_journal(path, data):
    path = journal_path(path)
    encoded = json.dumps(data, sort_keys=True).encode('utf-8')
    if len(encoded) > 4096:
        raise ValueError('journal exceeds size limit')
    if os.name == 'nt':
        fd = private_windows_file(path)
    else:
        home = path.parent.stat()
        if home.st_uid != os.getuid() or home.st_mode & 0o022:
            raise ValueError('journal home must be owned and not writable by others')
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0)
        fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as stream:
        stream.write(encoded.decode('utf-8'))
        stream.flush()
        os.fsync(stream.fileno())


def read_journal(path):
    path = journal_path(path)
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_size > 4096
            or getattr(info, 'st_file_attributes', 0) & 0x400):
        raise ValueError('journal must be a small regular file')
    if os.name != 'nt' and (info.st_uid != os.getuid() or info.st_mode & 0o077):
        raise ValueError('journal must be private to the current user')
    fd = (private_windows_file(path, read=True) if os.name == 'nt'
          else os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)))
    with os.fdopen(fd, 'rb') as stream:
        opened = os.fstat(stream.fileno())
        if (not stat.S_ISREG(opened.st_mode) or opened.st_size > 4096
                or (os.name != 'nt' and (opened.st_uid != os.getuid() or opened.st_mode & 0o077))):
            raise ValueError('opened journal is not private or regular')
        data = stream.read(4097)
    if len(data) > 4096:
        raise ValueError('journal exceeds size limit')
    return json.loads(data)


def recover_rules(ctl, journal):
    snapshot = ctl.rules()
    require_caller_book(snapshot)
    domain = journal['domain']
    fixture = [r for r in snapshot['rules'] if r.get('match_value') == domain]
    other = [r for r in snapshot['rules'] if r.get('match_value') != domain]
    if digest_rules(other) != journal['rules_digest'] or len(fixture) > 1:
        raise ValueError('rules changed outside the test; manual review required')
    if fixture:
        row = fixture[0]
        if (row.get('type') != 'domain' or row.get('target_route') != 'primary'
                or not isinstance(row.get('id'), str) or not isinstance(row.get('enabled'), bool)):
            raise ValueError('unexpected test rule; manual review required')
        ctl.rule('delete', row['id'], snapshot['revision'])
    restored = ctl.rules()
    if (digest_rules(restored['rules']) != journal['rules_digest']
            or restored['revision'] != journal['rules_fingerprint']):
        raise ValueError('full rulebook restoration not verified')


def recover_connection(ctl, journal):
    snapshot = ctl.connections()
    saved = snapshot.get('saved_bindings') or {}
    primary = (saved.get('primary') or {}).get('stable-id')
    binding = saved.get('secondary') or {}
    secondary = binding.get('stable-id')
    if saved.get('status') != 'present' or primary != journal['primary']:
        raise ValueError('primary binding changed; manual review required')
    if secondary == journal['test_adapter']:
        if (binding.get('user-confirmed') is not True or binding.get('known-stable-ids')
                or binding.get('display-name') != journal.get('test_adapter_name')):
            raise ValueError('test adapter binding changed; manual review required')
        originals = [row for row in snapshot.get('connections', [])
                     if row.get('id') == journal['secondary']]
        if (len(originals) != 1 or originals[0].get('usable') is not True
                or originals[0].get('assignment_name') != journal.get('secondary_name')):
            raise ValueError('original adapter cannot be reconstructed; manual review required')
        ctl.assign(journal['secondary'], fingerprint(snapshot), journal['test_adapter'])
    elif secondary != journal['secondary']:
        raise ValueError('secondary binding changed; manual review required')
    if fingerprint(ctl.connections()) != journal['policy_fingerprint']:
        raise ValueError('full policy restoration not verified; manual review required')


def recover(ctl, journal, path=None):
    """Attempt both restorations independently, retaining the journal on failure."""
    if path is not None:
        check_no_pending_confirmation(path)
        ctl.journal = path
    failures = []
    for action in (recover_rules, recover_connection):
        if path is not None:
            check_no_pending_confirmation(path)
        try:
            action(ctl, journal)
        except (ValueError, OSError, KeyError, TypeError) as exc:
            failures.append(str(exc))
    if path is not None:
        check_no_pending_confirmation(path)
    if failures:
        raise ValueError('recovery requires review: ' + '; '.join(failures))


def preflight(ctl, adapter):
    check_dns(ctl.call('dns.check', 'dns', 'check'))
    snapshot = ctl.connections()
    primary, secondary = check_bindings(snapshot, adapter)
    fp = fingerprint(snapshot)
    preview = ctl.call('connections.preview', 'connections', 'preview', 'secondary', adapter)
    if (preview.get('policy-fingerprint') != fp or preview.get('current-adapter-id') != secondary
            or preview.get('first-policy') is not None):
        raise ValueError('connection policy changed during preflight')
    rules = ctl.rules()
    require_caller_book(rules)
    if not re.fullmatch(r'[0-9a-f]{64}', rules['revision']):
        raise ValueError('full rulebook fingerprint unavailable')
    return snapshot, primary, secondary, fp, rules


def run_acceptance(ctl, adapter, journal_path, hostname):
    snapshot, primary, secondary, fp, rules = preflight(ctl, adapter)
    domain = 'nrr-ctl-accept-' + secrets.token_hex(12) + '.invalid'
    if any(row.get('match_value') == domain for row in rules['rules']):
        raise ValueError('test domain already exists')
    by_id = {row['id']: row for row in snapshot['connections']}
    journal = dict(version=3, hostname=hostname, primary=primary, secondary=secondary,
                   test_adapter=adapter, domain=domain, policy_fingerprint=fp,
                   secondary_name=by_id[secondary]['assignment_name'],
                   test_adapter_name=by_id[adapter]['assignment_name'],
                   rules_digest=digest_rules(rules['rules']), rules_fingerprint=rules['revision'])
    write_journal(journal_path, journal)
    ctl.journal = journal_path
    try:
        ctl.assign(adapter, fp, secondary)
        changed = ctl.connections().get('saved_bindings') or {}
        if ((changed.get('primary') or {}).get('stable-id') != primary
                or (changed.get('secondary') or {}).get('stable-id') != adapter):
            raise ValueError('test assignment not observed')
        current = ctl.rules()
        if (current['revision'] != journal['rules_fingerprint']
                or digest_rules(current['rules']) != journal['rules_digest']):
            raise ValueError('rules changed during assignment')
        ctl.rule('domain', domain, current['revision'])
        after = ctl.rules()
        if not check_rule_baseline(rules['rules'], after['rules'], domain):
            raise ValueError('temporary rule not observed')
        exercise_rule_edit(ctl, after, domain, rules['rules'])
    finally:
        recover(ctl, journal, journal_path)
    return {'state': 'completed', 'restoration': 'full-policy-and-rulebook-fingerprints-verified',
            'enforcement': 'not-tested', 'journal': str(journal_path)}


def exercise_rule_edit(ctl, snapshot, domain, baseline):
    rule_id = check_rule_baseline(baseline, snapshot['rules'], domain)
    if not rule_id:
        raise ValueError('temporary rule missing')
    ctl.toggle(False, rule_id, snapshot['revision'])
    disabled = ctl.rules()
    rows = [r for r in disabled['rules'] if r.get('id') == rule_id]
    if len(rows) != 1 or rows[0].get('enabled') is not False:
        raise ValueError('temporary rule was not disabled')
    normalized = [dict(r, enabled=True) if r.get('id') == rule_id else r
                  for r in disabled['rules']]
    if check_rule_baseline(baseline, normalized, domain) != rule_id:
        raise ValueError('unexpected changes while disabling test rule')
    ctl.toggle(True, rule_id, disabled['revision'])
    enabled = ctl.rules()
    if check_rule_baseline(baseline, enabled['rules'], domain) != rule_id:
        raise ValueError('temporary rule was not re-enabled')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ctl', required=True, type=pathlib.Path, help='absolute trusted nrr-ctl executable')
    parser.add_argument('--hostname', required=True, help='exact isolated guest hostname')
    parser.add_argument('--adapter-id', required=True, help='unassigned disposable test adapter ID')
    parser.add_argument('--journal', type=pathlib.Path,
                        help='new private journal path, retained for recovery')
    parser.add_argument('--confirm-isolated-test', action='store_true',
                        help='attest that this is a disposable isolated test profile')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--recover', action='store_true', help='recover from the specified journal')
    mode.add_argument('--preflight', action='store_true',
                      help='check readiness without changing policy or writing a journal')
    args = parser.parse_args()
    if args.preflight and args.journal is not None:
        parser.error('--preflight does not use a journal')
    if not args.preflight and args.journal is None:
        parser.error('--journal is required unless --preflight is used')
    try:
        host = socket.gethostname()
        check_authorization(args.confirm_isolated_test, args.hostname, host)
        if not args.ctl.is_absolute() or not args.ctl.is_file():
            raise ValueError('absolute trusted nrr-ctl executable required')
        ctl = Ctl(args.ctl)
        if args.preflight:
            preflight(ctl, args.adapter_id)
            result = {'state': 'preflight-ready', 'enforcement': 'not-tested'}
        elif args.recover:
            journal = read_journal(args.journal)
            if isinstance(journal, dict) and journal.get('version') in (1, 2):
                raise ValueError('journal lacks rulebook provenance tracking; manual review required')
            if (not isinstance(journal, dict) or journal.get('version') != 3
                    or not isinstance(journal.get('hostname'), str)
                    or journal['hostname'].casefold() != host.casefold()
                    or journal.get('test_adapter') != args.adapter_id
                    or not isinstance(journal.get('domain'), str)
                    or not re.fullmatch(r'nrr-ctl-accept-[0-9a-f]{24}\.invalid', journal['domain'])
                    or any(not isinstance(journal.get(k), str) or not 1 <= len(journal[k]) <= 512
                           or any(ord(c) < 32 for c in journal[k])
                           for k in ('primary', 'secondary', 'test_adapter'))
                    or any(not isinstance(journal.get(k), str) or not journal[k]
                           for k in ('secondary_name', 'test_adapter_name'))
                    or any(not isinstance(journal.get(k), str) or not re.fullmatch(r'[0-9a-f]{64}', journal[k])
                           for k in ('policy_fingerprint', 'rules_digest', 'rules_fingerprint'))):
                raise ValueError('journal does not match the authorized test')
            recover(ctl, journal, args.journal)
            result = {'state': 'restored', 'enforcement': 'not-tested'}
        else:
            result = run_acceptance(ctl, args.adapter_id, args.journal, host)
        print(json.dumps(result, sort_keys=True))
        return 0
    except (ValueError, OSError, KeyError, TypeError) as exc:
        failure = {'state': 'failed', 'reason': str(exc)}
        if args.journal is not None:
            failure['journal'] = str(args.journal)
        print(json.dumps(failure, sort_keys=True), file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
