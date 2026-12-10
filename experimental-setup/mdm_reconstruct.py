"""EXPERIMENTAL Windows reconstruction; NOT tested on an actual iPhone.
Default/import/inspect/stage do not connect to a device. Only the separately
confirmed apply command can attempt a conservative restore. No MDM installation,
management removal, erase, migration, automatic reboot, retry or rollback.
Keep all backups and generated bundles private. Never upload them.
"""
import argparse
import contextlib
import copy
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import sqlite3
import stat
import sys

VERSION = '11.70.0'
SOURCES = (
    'https://raw.githubusercontent.com/doronz88/pymobiledevice3/v11.70.0/pymobiledevice3/lockdown.py',
    'https://raw.githubusercontent.com/doronz88/pymobiledevice3/v11.70.0/pymobiledevice3/usbmux.py',
    'https://raw.githubusercontent.com/doronz88/pymobiledevice3/v11.70.0/pymobiledevice3/services/mobilebackup2.py',
    'https://raw.githubusercontent.com/doronz88/pymobiledevice3/v11.70.0/pymobiledevice3/services/mobile_config.py',
    'https://raw.githubusercontent.com/doronz88/pymobiledevice3/v11.70.0/pymobiledevice3/services/device_link.py',
)
DOMAIN = 'SysSharedContainerDomain-systemgroup.com.apple.configurationprofiles'
RELATIVE = 'Library/ConfigurationProfiles/CloudConfigurationDetails.plist'
FILE_ID = hashlib.sha1((DOMAIN + '-' + RELATIVE).encode()).hexdigest()
META = ('Info.plist', 'Status.plist', 'Manifest.plist', 'Manifest.db')
NOTICE = ('EXPERIMENTAL: device effect UNTESTED. Running without a command does '
          'nothing. Only separate apply can attempt a conservative restore, which '
          'may lose data or require computer recovery. Already supervised/locked '
          'devices are refused. Do NOT clear or erase them for this experiment. '
          'This is not an MDM installer or a verified vendor replacement.')

class Refusal(Exception):
    pass

def require(condition, message):
    if not condition:
        raise Refusal(message)

def read_bytes(path):
    path = Path(path)
    require(path.is_file() and not path.is_symlink(), 'Required regular local file missing or linked.')
    return path.read_bytes()

def load_plist(path):
    value = plistlib.loads(read_bytes(path))
    require(isinstance(value, dict), 'Expected a plist dictionary.')
    return value

def readonly_db(path):
    path = Path(path)
    require(path.is_file() and not path.is_symlink(), 'Manifest missing or linked.')
    path = path.resolve()
    for suffix in ('-wal', '-shm', '-journal'):
        require(not Path(str(path) + suffix).exists(), 'Backup database has SQLite sidecars.')
    return contextlib.closing(sqlite3.connect(path.as_uri() + '?mode=ro&immutable=1', uri=True))

def file_hash(domain, relative):
    require(isinstance(domain, str) and isinstance(relative, str), 'Invalid manifest path types.')
    require(bool(domain) and not any(x in domain for x in ('/', '\\', '..', '\x00')), 'Unsafe domain.')
    require(not relative.startswith('/') and not any(x in relative for x in ('\\', '\x00')), 'Unsafe path.')
    require(all(x not in ('.', '..') for x in relative.split('/')), 'Unsafe path components.')
    return hashlib.sha1((domain + '-' + relative).encode()).hexdigest()

def payload_path(backup, fid):
    require(isinstance(fid, str) and re.fullmatch('[0-9a-f]{40}', fid) is not None, 'Invalid file ID.')
    backup = Path(backup).resolve()
    sharded, flat = backup / fid[:2] / fid, backup / fid
    require(not sharded.parent.is_symlink(), 'Linked backup directory refused.')
    existing = [p for p in (sharded, flat) if p.is_file()]
    require(len(existing) == 1, 'Backup payload missing or ambiguous.')
    require(not existing[0].is_symlink(), 'Linked backup payload refused.')
    return existing[0]

def archive_root(blob):
    archive = plistlib.loads(blob)
    require(isinstance(archive, dict) and archive.get('$archiver') == 'NSKeyedArchiver', 'Unsupported metadata archive.')
    objects = archive.get('$objects')
    root_ref = archive.get('$top', {}).get('root')
    require(isinstance(objects, list) and isinstance(root_ref, plistlib.UID), 'Unsupported archive root.')
    require(0 <= root_ref.data < len(objects), 'Invalid archive reference.')
    root = objects[root_ref.data]
    require(isinstance(root, dict), 'Invalid MBFile root.')
    class_ref = root.get('$class')
    require(isinstance(class_ref, plistlib.UID) and 0 <= class_ref.data < len(objects), 'Invalid archive class.')
    cls = objects[class_ref.data]
    require(isinstance(cls, dict) and cls.get('$classname') == 'MBFile', 'Not an MBFile archive.')
    require(type(root.get('Size')) is int and root['Size'] >= 0, 'Missing file size.')
    require(type(root.get('Mode')) is int and stat.S_ISREG(root['Mode']), 'Target is not regular.')
    require(not root.get('EncryptionKey'), 'Encrypted file metadata unsupported.')
    return archive, root

def recorded_digest(archive, root):
    # A genuinely absent Digest is not checksum verification. Preserve absence.
    # A PRESENT null, invalid UID, wrapper or other unsupported form is refused.
    if 'Digest' not in root:
        return None
    digest = root['Digest']
    if isinstance(digest, plistlib.UID):
        require(0 <= digest.data < len(archive['$objects']), 'Invalid digest reference.')
        digest = archive['$objects'][digest.data]
    require(isinstance(digest, bytes) and len(digest) == 20, 'Present digest encoding unsupported.')
    return digest


def update_archive(blob, original, candidate):
    archive, root = archive_root(blob)
    require(root['Size'] == len(original), 'Target file size mismatch.')
    digest = recorded_digest(archive, root)
    if digest is not None:
        require(digest == hashlib.sha1(original).digest(), 'Target digest mismatch.')
        if isinstance(root['Digest'], plistlib.UID):
            # Append instead of overwriting a potentially shared archive object.
            root['Digest'] = plistlib.UID(len(archive['$objects']))
            archive['$objects'].append(hashlib.sha1(candidate).digest())
        else:
            root['Digest'] = hashlib.sha1(candidate).digest()
    root['Size'] = len(candidate)
    return plistlib.dumps(archive, fmt=plistlib.FMT_BINARY, sort_keys=False)


CAPTURE_RECEIPT = 'CAPTURE-RECEIPT-PRIVATE.json'


def payload_hashes(path):
    sha1, sha256 = hashlib.sha1(), hashlib.sha256()
    with open(path, 'rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            sha1.update(chunk)
            sha256.update(chunk)
    return sha1.digest(), sha256.hexdigest()


def capture_fingerprint(data):
    return {
        'metadata_sha256': {n: hashlib.sha256(read_bytes(data['backup'] / n)).hexdigest() for n in META},
        'payloads_sha256': data['payloads_sha256'],
    }


def capture_is_attested(data):
    path = data['backup'] / CAPTURE_RECEIPT
    if not path.exists():
        return False
    try:
        receipt = json.loads(read_bytes(path))
        expected = {
            'schema': 1, 'library_version': VERSION,
            'terminal_protocol_returned': True, 'full_requested': True,
            'new_empty_destination': True, 'filtering_or_pruning': False,
            'warning_count': 0, 'identity': data['info']['Target Identifier'],
            'fingerprint': capture_fingerprint(data),
        }
        # This is local acquisition provenance, not a signature or authentication
        # of the device's original bytes. Never use it as a hardware-effect claim.
        return type(receipt) is dict and receipt == expected
    except Exception:
        return False

def candidate_config(cloud):
    require(isinstance(cloud, dict), 'Cloud configuration must be a dictionary.')
    require(cloud.get('IsSupervised') is False, 'Already supervised or unknown baseline: staging refused.')
    source, lock = cloud.get('ConfigurationSource'), cloud.get('IsMDMUnremovable')
    # Source alone does not establish supervision or removal lock. The owner's
    # unsupervised, unlocked test enrollment reports source 2. Preserve all other
    # guards and require an exact backup/live-cloud match before any restore.
    require(type(source) is int and source in (0, 2), 'Unknown configuration source refused.')
    require((type(lock) is int and lock == 0) or lock is False, 'Already locked or unknown baseline refused.')
    result = copy.deepcopy(cloud)
    result['IsSupervised'] = True
    result['ConfigurationSource'] = 2
    result['IsMDMUnremovable'] = 1
    return result

def restore_options_evidence():
    # Observed vendor STANDARD branch only; remove=true is NOT executed here.
    return {'RestoreSystemFiles': False, 'RestoreDontCopyBackup': True,
            'RestorePreserveSettings': True, 'RemoveItemsNotRestored': True}

def inspect_backup(backup, *, audit_only=False):
    backup = Path(backup)
    for component in (backup, *backup.parents):
        require(not component.is_symlink() and not (hasattr(component, 'is_junction') and component.is_junction()), 'Linked backup ancestor refused.')
    backup = backup.resolve()
    require(backup.is_dir(), 'Backup directory missing.')
    if not (backup / 'Info.plist').is_file():
        choices = [p for p in backup.iterdir() if p.is_dir() and (p / 'Info.plist').is_file()]
        require(len(choices) == 1, 'Expected exactly one device backup under this parent.')
        backup = choices[0]
        require(not backup.is_symlink() and not (hasattr(backup, 'is_junction') and backup.is_junction()), 'Linked device backup refused.')
        backup = backup.resolve()
    info = load_plist(backup / 'Info.plist')
    status = load_plist(backup / 'Status.plist')
    manifest = load_plist(backup / 'Manifest.plist')
    require(info.get('Product Version') == '16.7.16', 'Research limited to iOS 16.7.16.')
    require(info.get('Product Type') in ('iPhone10,1', 'iPhone10,4'), 'Research limited to iPhone 8.')
    identity = info.get('Target Identifier')
    require(isinstance(identity, str) and re.fullmatch('[0-9a-fA-F]{40}', identity) is not None, 'Actual iPhone 8 backup identity missing or invalid.')
    require(status.get('SnapshotState') == 'finished' and type(status.get('IsFullBackup')) is bool,
            'Finished snapshot and explicit Boolean backup marker required.')
    require(manifest.get('IsEncrypted') is False, 'Only explicit plaintext backups supported; no passwords requested.')
    lockdown = manifest.get('Lockdown')
    require(isinstance(lockdown, dict) and lockdown.get('UniqueDeviceID') == identity, 'Backup identity missing or inconsistent.')
    with readonly_db(backup / 'Manifest.db') as db:
        require(db.execute('PRAGMA integrity_check').fetchall() == [('ok',)], 'Invalid manifest database.')
        rows = db.execute('SELECT fileID, domain, relativePath, flags, file FROM Files').fetchall()
    require(bool(rows), 'Empty manifest is not a full backup.')
    target, seen, count, digest_count = None, set(), 0, 0
    fingerprints = {}
    for fid, domain, relative, flags, blob in rows:
        require(fid not in seen and file_hash(domain, relative) == fid, 'Duplicate/mismatched manifest ID.')
        seen.add(fid)
        require(type(flags) is int and flags in (1, 2, 4), 'Unknown manifest flags.')
        if flags == 1:
            payload = payload_path(backup, fid)
            require(not (hasattr(payload.parent, 'is_junction') and payload.parent.is_junction()), 'Linked payload shard refused.')
            require(isinstance(blob, bytes), 'Regular file metadata missing.')
            archive, metadata = archive_root(blob)
            require(payload.stat().st_size == metadata['Size'], 'Regular payload size mismatch or unsupported sparse encoding.')
            sha1, sha256 = payload_hashes(payload)
            expected_digest = recorded_digest(archive, metadata)
            if expected_digest is not None:
                require(sha1 == expected_digest, 'Regular payload digest mismatch.')
                digest_count += 1
            fingerprints[fid] = sha256
            count += 1
        if domain == DOMAIN and relative == RELATIVE:
            require(flags == 1 and isinstance(blob, bytes), 'Invalid target manifest record.')
            target = (fid, domain, relative, flags, blob)
    require(target is not None, 'Cloud configuration absent from backup; new MBFile generation not verified.')
    raw = read_bytes(payload_path(backup, FILE_ID))
    cloud = plistlib.loads(raw)
    require(isinstance(cloud, dict), 'Target cloud configuration is not a dictionary.')
    update_archive(target[4], raw, raw)
    data = {'backup': backup, 'info': info, 'status': status, 'manifest': manifest,
            'target': target, 'raw': raw, 'cloud': cloud, 'regular_files': count,
            'recorded_digests_verified': digest_count, 'payloads_sha256': fingerprints}
    data['capture_attested'] = capture_is_attested(data)
    # Audit can describe an existing snapshot, but CANNOT qualify it for apply.
    # Either marker value needs a separately recorded, unfiltered full acquisition
    # into a new directory with terminal return and zero warning count.
    data['restore_precondition_met'] = data['capture_attested']
    require(audit_only or data['restore_precondition_met'],
            'Read-only audit passed, but full acquisition provenance missing. Use capture into a NEW directory; do not edit backup markers.')
    return data

def summary(data):
    def safe_int(value):
        return value if type(value) in (int, bool) else None
    cloud = data['cloud']
    return {'experimental': True, 'device_writes_in_this_command': False,
            'product': 'iPhone 8', 'ios': '16.7.16', 'regular_payloads_present': data['regular_files'],
            'supervised': safe_int(cloud.get('IsSupervised')),
            'unremovable': safe_int(cloud.get('IsMDMUnremovable')),
            'configuration_source': safe_int(cloud.get('ConfigurationSource')),
            'full_marker': data['status']['IsFullBackup'],
            'recorded_digests_verified': data['recorded_digests_verified'],
            'files_without_recorded_digest': data['regular_files'] - data['recorded_digests_verified'],
            'capture_attested': data['capture_attested'],
            'restore_precondition_met': data['restore_precondition_met'],
            'backup_integrity_guaranteed': False}

def private_write(path, data):
    with open(path, 'xb') as stream:
        stream.write(data)
    os.chmod(path, 0o600)  # Not a Windows ACL guarantee: use a private folder.

def stage(backup, output, acknowledge=False):
    require(acknowledge is True, 'Explicit local staging acknowledgment required.')
    data = inspect_backup(backup)
    raw = plistlib.dumps(candidate_config(data['cloud']), fmt=plistlib.FMT_BINARY, sort_keys=False)
    blob = update_archive(data['target'][4], data['raw'], raw)
    output = Path(output).resolve()
    require(output != data['backup'] and data['backup'] not in output.parents and output not in data['backup'].parents, 'Output and source backup must be disjoint.')
    require(not output.exists() and output.parent.is_dir(), 'Use a new output directory in an existing private parent.')
    originals = {name: read_bytes(data['backup'] / name) for name in META}
    originals['cloud-original.plist'] = data['raw']
    output.mkdir(mode=0o700)
    original_dir = output / 'originals-NOT-A-FULL-BACKUP'
    candidate_dir = output / 'candidate-NOT-VALIDATED-FOR-RESTORE'
    original_dir.mkdir(mode=0o700)
    candidate_dir.mkdir(mode=0o700)
    for name, content in originals.items():
        private_write(original_dir / name, content)
        os.chmod(original_dir / name, 0o400)
    for name in ('Info.plist', 'Manifest.plist'):
        private_write(candidate_dir / name, originals[name])
    status = copy.deepcopy(data['status'])
    status['IsFullBackup'] = False
    private_write(candidate_dir / 'Status.plist', plistlib.dumps(status, fmt=plistlib.FMT_BINARY))
    private_write(candidate_dir / 'Manifest.db', originals['Manifest.db'])
    with contextlib.closing(sqlite3.connect(candidate_dir / 'Manifest.db')) as db:
        keep = [FILE_ID]
        for relative in ('', 'Library', 'Library/ConfigurationProfiles'):
            fid = file_hash(DOMAIN, relative)
            row = db.execute('SELECT flags FROM Files WHERE fileID=?', (fid,)).fetchone()
            if row and row[0] == 2:
                keep.append(fid)
        db.execute('DELETE FROM Files WHERE fileID NOT IN (' + ','.join('?' for _ in keep) + ')', keep)
        db.execute('UPDATE Files SET file=? WHERE fileID=?', (blob, FILE_ID))
        db.commit()
    shard = candidate_dir / FILE_ID[:2]
    shard.mkdir(mode=0o700)
    private_write(shard / FILE_ID, raw)
    report = {'notice': NOTICE, 'source_metadata_sha256': {name: hashlib.sha256(content).hexdigest() for name, content in originals.items()},
              'target_file_id': FILE_ID, 'target_flags': 1,
              'observed_vendor_options_NOT_FOR_EXECUTION': restore_options_evidence(),
              'risk': 'Vendor remove=true is NOT used. Conservative apply still risks data loss and may fail to lock MDM.',
              'metadata': 'Actual same-device metadata copied; candidate is partial, not a new full backup.',
              'changed_keys': ['IsSupervised', 'ConfigurationSource', 'IsMDMUnremovable'],
              'apply_supported': 'separately gated experimental native restore', 'mdm_profile_install_supported': False}
    private_write(output / 'EXPERIMENTAL.json', json.dumps(report, indent=2).encode())
    return {'staged_locally': True, 'device_writes': False}

def apply(*args, **kwargs):
    require(not kwargs, 'Use the separate apply command and interactive acknowledgment.')
    from mdm_apply import cli_apply
    return cli_apply(*args)

def main(argv=None):
    parser = argparse.ArgumentParser(description=NOTICE)
    sub = parser.add_subparsers(dest='command')
    view = sub.add_parser('inspect', help='Read local full backup; print only a redacted summary.')
    view.add_argument('backup', type=Path)
    audit = sub.add_parser('audit', help='Read-only full file audit; does not override acquisition/apply gates.')
    audit.add_argument('backup', type=Path)
    capture = sub.add_parser('capture', help='Create a NEW private full backup with recorded acquisition; NEVER restore.')
    capture.add_argument('output', type=Path)
    build = sub.add_parser('stage', help='Write PRIVATE local research artifacts, never a device.')
    build.add_argument('backup', type=Path)
    build.add_argument('output', type=Path)
    build.add_argument('--ack-local-private-staging', action='store_true')
    change = sub.add_parser('apply', help='EXPERIMENTAL conservative restore; interactive risk gate.')
    change.add_argument('backup', type=Path, nargs='?')
    change.add_argument('bundle', type=Path, nargs='?')
    change.add_argument('--confirm-full-backup', action='store_true')
    change.add_argument('--confirm-computer-recovery-ready', action='store_true')
    change.add_argument('--confirm-own-mdm-already-installed', action='store_true')
    change.add_argument('--own-mdm-profile-id')
    args = parser.parse_args(argv)
    try:
        if args.command is None:
            print(NOTICE)
            print('No action taken. Use --help. No device connection was opened.')
        elif args.command == 'inspect':
            print(json.dumps(summary(inspect_backup(args.backup)), indent=2))
        elif args.command == 'audit':
            print(json.dumps(summary(inspect_backup(args.backup, audit_only=True)), indent=2))
        elif args.command == 'capture':
            from mdm_apply import cli_capture
            return cli_capture(args.output)
        elif args.command == 'stage':
            print(json.dumps(stage(args.backup, args.output, args.ack_local_private_staging)))
        elif args.command == 'apply':
            require(args.backup is not None and args.bundle is not None, 'Full backup and staged bundle required.')
            return apply(args)
        return 0
    except Refusal as exc:
        print('REFUSED: ' + str(exc), file=sys.stderr)
        return 2
    except Exception:
        print('FAILED: operation stopped. For apply, inspect the local attempt marker; do not automatically retry.', file=sys.stderr)
        return 3

if __name__ == '__main__':
    sys.exit(main())
