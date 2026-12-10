"""Offline-only assembly adapter. Never contacts a server or instantiates a device.
Assertions below are caller claims, not independent verification or permission to
restore. No companion normalization or fake runtime keybag is supplied.
"""
import copy
import hashlib
import json
import os
from pathlib import Path
import plistlib
import stat
from dataclasses import dataclass
import setup_candidate as setup
import strict_mbdb as mbdb
import enrollment_contract as contract

MAX_FILE = 16 * 1024 * 1024
MAX_TOTAL = 64 * 1024 * 1024
DOMAIN = 'SysSharedContainerDomain-systemgroup.com.apple.configurationprofiles'
PAYLOAD_PATH = 'Library/ConfigurationProfiles/CloudConfigurationDetails.plist'
PATHS = ('', 'Library', 'Library/ConfigurationProfiles', PAYLOAD_PATH)
PAYLOAD_NAME = hashlib.sha1((DOMAIN + '-' + PAYLOAD_PATH).encode()).hexdigest()
NAMES = frozenset(('Info.plist', 'Manifest.plist', 'Status.plist', 'Manifest.mbdb', PAYLOAD_NAME))
CHANGES = frozenset(('CloudConfigurationUIComplete', 'ConfigurationWasApplied', 'AwaitDeviceConfigured', 'ConfigurationURL'))

class StageError(ValueError):
    """Redacted failure; do not log chained dependency exceptions."""

@dataclass(frozen=True)
class Assertions:
    entrypoint_contract_verified: bool = False
    existing_enrollment_absent: bool = False
    current_state_fresh: bool = False
    same_test_device_confirmed: bool = False
    source_companions_same_device: bool = False
    source_cloud_same_capture: bool = False
    status_finished_partial_accepted: bool = False
    unresolved_attempt: bool = False

def _plist(data):
    if type(data) is not bytes or not 0 < len(data) <= MAX_FILE:
        raise StageError('invalid_input_bytes')
    try:
        value = plistlib.loads(data)
    except Exception:
        raise StageError('invalid_plist') from None
    if type(value) is not dict:
        raise StageError('plist_not_dictionary')
    return value

def _encode(value):
    try:
        return plistlib.dumps(value, fmt=plistlib.FMT_BINARY, sort_keys=True)
    except Exception:
        raise StageError('unsupported_plist_value') from None

def _digest(data):
    return hashlib.sha256(data).hexdigest()

def _safe_stat(path, directory=False):
    s = path.lstat()
    if stat.S_ISLNK(s.st_mode) or getattr(s, 'st_file_attributes', 0) & 0x400:
        raise StageError('linked_path_rejected')
    if directory:
        if not stat.S_ISDIR(s.st_mode):
            raise StageError('not_directory')
    elif not stat.S_ISREG(s.st_mode) or s.st_nlink != 1:
        raise StageError('not_single_link_regular_file')
    return s

def _parents(path):
    for p in reversed((path,) + tuple(path.parents)):
        _safe_stat(p, directory=True)

def _identity(s):
    return s.st_dev, s.st_ino

def _read(path):
    before = _safe_stat(path)
    if before.st_size > MAX_FILE:
        raise StageError('file_too_large')
    flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, 'rb') as stream:
        opened = os.fstat(stream.fileno())
        if _identity(opened) != _identity(before):
            raise StageError('file_changed_during_read')
        data = stream.read(MAX_FILE + 1)
        after = os.fstat(stream.fileno())
    if len(data) > MAX_FILE or len(data) != before.st_size:
        raise StageError('invalid_file_size')
    if (opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
        raise StageError('file_changed_during_read')
    if _identity(_safe_stat(path)) != _identity(opened):
        raise StageError('file_replaced_during_read')
    return data

def _snapshot(path):
    _parents(path)
    if {p.name for p in path.iterdir()} != NAMES:
        raise StageError('unexpected_stage_members')
    files = {name: _read(path / name) for name in sorted(NAMES)}
    if sum(map(len, files.values())) > MAX_TOTAL:
        raise StageError('stage_too_large')
    payload = files[PAYLOAD_NAME]
    if not payload.startswith(b'bplist00'):
        raise StageError('payload_not_binary_plist')
    _plist(payload)
    _plist(files['Info.plist'])
    status = _plist(files['Status.plist'])
    manifest = _plist(files['Manifest.plist'])
    _check_companions(status, manifest)
    records = mbdb.parse_mbdb(files['Manifest.mbdb'], cloud_plist=payload)
    if len(records) != 4 or tuple((r.domain, r.path) for r in records) != tuple((DOMAIN, p) for p in PATHS):
        raise StageError('noncanonical_mbdb_paths')
    if {p.name for p in path.iterdir()} != NAMES:
        raise StageError('stage_changed_during_read')
    # This is validation against accidental/tamper changes, not complete race hardening.
    _parents(path)
    return {name: _digest(data) for name, data in files.items()}

def _check_companions(status, manifest):
    if status.get('SnapshotState') != 'finished' or status.get('IsFullBackup') is not False:
        raise StageError('status_normalization_not_permitted')
    if manifest.get('IsEncrypted') is not False or type(manifest.get('BackupKeyBag')) is not bytes or not manifest['BackupKeyBag']:
        raise StageError('invalid_manifest_structure')

@dataclass(frozen=True)
class StagedCandidate:
    path: Path
    report: dict
    _hashes: tuple

    def validate_staged(self):
        """Runner callback, bound to the assembly-time baseline. No new trust baseline."""
        try:
            hashes = _snapshot(self.path)
            if hashes != dict(self._hashes):
                raise StageError('stage_integrity_mismatch')
            return _digest(json.dumps(hashes, sort_keys=True, separators=(',', ':')).encode('ascii'))
        except StageError:
            raise
        except Exception:
            raise StageError('stage_validation_failed') from None

def assemble(output, current, *, source_cloud_plist, info, status, manifest,
             enrollment_entrypoint, known_mdm_urls, assertions=None, timestamp=0):
    """Assemble NEW offline output. Any residual newly created files need review.
    Original capture/output is never overwritten. Companion bytes are exact;
    metadata keybag compatibility and same-device provenance are NOT established.
    """
    try:
        return _assemble(output, current, source_cloud_plist, info, status, manifest,
                         enrollment_entrypoint, known_mdm_urls, assertions, timestamp)
    except StageError:
        raise
    except Exception:
        raise StageError('assembly_failed_review_new_output_if_present') from None

def _assemble(output, current, source, info, status, manifest, endpoint, known_urls, assertions, timestamp):
    if type(assertions) is not Assertions:
        raise StageError('explicit_assertions_required')
    for key, value in vars(assertions).items():
        if type(value) is not bool or value != (key != 'unresolved_attempt'):
            raise StageError('caller_gate_not_satisfied')
    if type(timestamp) is not int or not 0 <= timestamp <= 0xffffffff:
        raise StageError('invalid_timestamp')
    if type(current) is not dict or type(endpoint) is not str:
        raise StageError('invalid_input_type')
    if type(known_urls) not in (tuple, list) or any(type(u) is not str for u in known_urls):
        raise StageError('explicit_known_url_list_required')
    original = _encode(current)
    if _encode(_plist(source)) != original:
        raise StageError('source_cloud_mapping_mismatch')
    _plist(info)
    _check_companions(_plist(status), _plist(manifest))
    if sum(map(len, (source, info, status, manifest))) > MAX_TOTAL:
        raise StageError('inputs_too_large')
    if (mbdb.WIRE_DOMAIN, mbdb.PAYLOAD_PATH, tuple(mbdb.PATHS), mbdb.PAYLOAD_NAME) != (DOMAIN, PAYLOAD_PATH, PATHS, PAYLOAD_NAME):
        raise StageError('dependency_contract_mismatch')
    classification = contract.classify_candidate_url(endpoint, known_urls)
    if classification.get('syntax_eligible') is not True:
        raise StageError('endpoint_syntax_rejected')
    candidate, _ = setup.prepare(copy.deepcopy(current), endpoint,
        entrypoint_contract_verified=assertions.entrypoint_contract_verified,
        existing_enrollment_absent=assertions.existing_enrollment_absent,
        current_state_fresh=assertions.current_state_fresh,
        same_test_device_confirmed=assertions.same_test_device_confirmed,
        unresolved_attempt=assertions.unresolved_attempt)
    if type(candidate) is not dict or set(candidate) != set(current) | CHANGES:
        raise StageError('candidate_key_set_mismatch')
    for key in set(current) - CHANGES:
        if _encode({'v': candidate[key]}) != _encode({'v': current[key]}):
            raise StageError('nonallowlisted_change')
    if any(candidate.get(k) is not False for k in CHANGES - {'ConfigurationURL'}):
        raise StageError('candidate_state_mismatch')
    if candidate.get('ConfigurationURL') != endpoint:
        raise StageError('candidate_endpoint_mismatch')
    certs = current.get('SupervisorHostCertificates')
    if type(certs) is not list or len(certs) != 1 or type(certs[0]) is not bytes or not certs[0]:
        raise StageError('invalid_source_certificate_shape')
    if candidate.get('SupervisorHostCertificates') != certs:
        raise StageError('certificate_identity_mismatch')
    if _encode(current) != original:
        raise StageError('input_mutated')
    payload = _encode(candidate)
    if len(payload) > MAX_FILE:
        raise StageError('payload_too_large')
    supplied = Path(output)
    if '..' in supplied.parts:
        raise StageError('parent_traversal_rejected')
    path = Path(os.path.abspath(supplied))
    _parents(path.parent)
    if os.path.lexists(path):
        raise StageError('output_already_exists')
    mbdb.write_candidate(path, payload, info=info, status=status, manifest=manifest, timestamp=timestamp)
    hashes = _snapshot(path)
    expected = {'Info.plist': info, 'Status.plist': status, 'Manifest.plist': manifest, PAYLOAD_NAME: payload}
    if any(hashes[name] != _digest(data) for name, data in expected.items()):
        raise StageError('writer_changed_expected_bytes')
    report = {
        'mode': 'offline_candidate_only',
        'status_policy': 'require_finished_partial_preserve_bytes',
        'provenance': 'caller_asserted_not_independently_verified',
        'contract_evidence': 'caller_asserted_not_independently_verified',
        'live_execution_allowed': False, 'device_execution_allowed': False,
        'endpoint_contacted': False, 'endpoint_verified': False,
        'same_device_independently_verified': False, 'keybag_device_validity_proven': False,
        'ios_acceptance_proven': False, 'abm_independence_proven': False,
        'unremovable_management_proven': False, 'safe_restore_proven': False,
        'data_retention_proven': False, 'filesystem_race_hardening_complete': False,
        'failure_policy': 'adapter_leaves_new_output_for_explicit_review',
    }
    result = StagedCandidate(path, report, tuple(sorted(hashes.items())))
    result.validate_staged()
    return result
