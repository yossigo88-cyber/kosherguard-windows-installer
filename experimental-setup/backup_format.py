"""Narrow backup format validation helpers. No device entry point."""
import contextlib, copy, hashlib, os, plistlib, re, sqlite3, stat
from pathlib import Path
VERSION = '11.70.0'
DOMAIN = 'SysSharedContainerDomain-systemgroup.com.apple.configurationprofiles'
RELATIVE = 'Library/ConfigurationProfiles/CloudConfigurationDetails.plist'
FILE_ID = hashlib.sha1((DOMAIN + '-' + RELATIVE).encode()).hexdigest()
META = ('Info.plist', 'Status.plist', 'Manifest.plist', 'Manifest.db')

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

def private_write(path, data):
    with open(path, 'xb') as stream:
        stream.write(data)
    os.chmod(path, 0o600)
