"""Only capture/selective restore/restart adapters; NO install or erase API."""
import asyncio, contextlib, copy, hashlib, importlib.metadata, os, plistlib, re, stat, sys, time
from pathlib import Path
import backup_format as base
PARENTS = ('', 'Library', 'Library/ConfigurationProfiles')
GUID_RE = re.compile(r'[0-9a-fA-F]{40}')

class Stop(Exception):

    def __init__(self, code):
        self.code = code
        super().__init__(code)

def need(ok, code):
    if not ok:
        raise Stop(code)

def regular(path):
    path = Path(path).absolute()
    for part in (path, *path.parents):
        need(not part.is_symlink() and not (hasattr(part, 'is_junction') and part.is_junction()), 'LINKED_PATH')
    need(path.is_file(), 'LOCAL_FILE_MISSING')
    return path

def identity_check(values, serial):
    need(isinstance(values, dict) and values.get('UniqueDeviceID') == serial, 'DEVICE_IDENTITY_CHANGED')
    need(GUID_RE.fullmatch(serial) is not None, 'DEVICE_IDENTITY_INVALID')
    need(values.get('ProductType') in ('iPhone10,1', 'iPhone10,4') and values.get('ProductVersion') == '16.7.16', 'MODEL_OR_IOS_UNSUPPORTED')

def selected_path(domain, relative):
    return domain == base.DOMAIN and relative in (*PARENTS, base.RELATIVE)

def validate_selective(folder, serial, *, expected_cloud=None):
    folder = Path(folder).absolute()
    for part in (folder, *folder.parents):
        need(not part.is_symlink() and not (hasattr(part, 'is_junction') and part.is_junction()), 'LINKED_PATH')
    info, status, manifest = [base.load_plist(regular(folder / name)) for name in ('Info.plist', 'Status.plist', 'Manifest.plist')]
    need(info.get('Target Identifier') == serial and info.get('Product Type') in ('iPhone10,1', 'iPhone10,4') and info.get('Product Version') == '16.7.16', 'CAPTURE_DEVICE_MISMATCH')
    need(manifest.get('IsEncrypted') is False and isinstance(manifest.get('Lockdown'), dict) and manifest['Lockdown'].get('UniqueDeviceID') == serial, 'CAPTURE_ENCRYPTION_OR_IDENTITY')
    need(status.get('SnapshotState') == 'finished', 'CAPTURE_SNAPSHOT_UNFINISHED')
    with base.readonly_db(regular(folder / 'Manifest.db')) as db:
        need(db.execute('PRAGMA integrity_check').fetchall() == [('ok',)], 'MANIFEST_INTEGRITY')
        rows = db.execute('SELECT fileID,domain,relativePath,flags,file FROM Files').fetchall()
    need(1 <= len(rows) <= 4, 'SELECTIVE_MANIFEST_SCOPE')
    seen, target = set(), None
    for row in rows:
        fid, domain, relative, flags, blob = row
        need(selected_path(domain, relative), 'SELECTIVE_MANIFEST_SCOPE')
        need(fid == base.file_hash(domain, relative) and fid not in seen, 'MANIFEST_FILE_ID')
        seen.add(fid)
        if relative == base.RELATIVE:
            need(type(flags) is int and flags == 1 and isinstance(blob, bytes), 'CLOUD_RECORD_INVALID')
            raw = regular(base.payload_path(folder, fid)).read_bytes()
            # Validates size and any present digest. No exception/repair for mismatches.
            base.update_archive(blob, raw, raw)
            try:
                cloud = plistlib.loads(raw)
            except Exception:
                raise Stop('CLOUD_FILE_INVALID') from None
            need(isinstance(cloud, dict), 'CLOUD_FILE_INVALID')
            target = (row, raw, cloud)
        else:
            need(type(flags) is int and flags == 2 and isinstance(blob, bytes), 'DIRECTORY_RECORD_INVALID')
            archive = plistlib.loads(blob)
            need(isinstance(archive, dict) and archive.get('$archiver') == 'NSKeyedArchiver', 'DIRECTORY_RECORD_INVALID')
            objects = archive.get('$objects')
            ref = archive.get('$top', {}).get('root')
            need(isinstance(objects, list) and isinstance(ref, plistlib.UID) and 0 <= ref.data < len(objects), 'DIRECTORY_RECORD_INVALID')
            metadata = objects[ref.data]
            need(isinstance(metadata, dict) and type(metadata.get('Mode')) is int and stat.S_ISDIR(metadata['Mode']), 'DIRECTORY_RECORD_INVALID')
            cls = metadata.get('$class')
            need(isinstance(cls, plistlib.UID) and 0 <= cls.data < len(objects) and isinstance(objects[cls.data], dict) and objects[cls.data].get('$classname') == 'MBFile', 'DIRECTORY_RECORD_INVALID')
            need(not any(metadata.get(k) for k in ('Target', 'LinkTarget', 'TargetPath', 'EncryptionKey')), 'DIRECTORY_RECORD_INVALID')
    need(target is not None, 'CLOUD_FILE_NOT_CAPTURED')
    if expected_cloud is not None:
        need(target[2] == expected_cloud, 'CLOUD_CAPTURE_OR_STAGING_CHANGED')
    # No unmanifested files or alternate payload locations may be sent to the phone.
    file_set = {p.relative_to(folder).as_posix() for p in folder.rglob('*') if p.is_file()}
    # payload_path resolves its backup root, which expands 8.3 short-name path
    # components on Windows; resolve the folder here too so both sides of the
    # comparison share one path form. Security checks above keep the given form.
    payload = base.payload_path(folder, base.FILE_ID).relative_to(Path(folder).resolve()).as_posix()
    need(file_set == set(base.META) | {payload}, 'SELECTIVE_EXTRA_FILES')
    for p in folder.rglob('*'):
        need(not p.is_symlink() and not (hasattr(p, 'is_junction') and p.is_junction()), 'LINKED_PATH')
        if p.is_dir():
            need(p.relative_to(folder).as_posix() == base.FILE_ID[:2], 'SELECTIVE_EXTRA_FILES')
    return {'info': info, 'status': status, 'manifest': manifest, 'rows': rows, 'target': target}

def make_restore(capture, root, serial, cloud):
    source = validate_selective(capture, serial)
    need(not root.exists(), 'NEW_PRIVATE_FOLDER_REQUIRED')
    root.mkdir(mode=0o700)
    target = root / serial
    target.mkdir(mode=0o700)
    for name in base.META:
        base.private_write(target / name, regular(Path(capture) / name).read_bytes())
    status = copy.deepcopy(source['status'])
    status['IsFullBackup'] = False
    (target / 'Status.plist').write_bytes(plistlib.dumps(status, fmt=plistlib.FMT_BINARY))
    row, raw, _ = source['target']
    changed = plistlib.dumps(cloud, fmt=plistlib.FMT_BINARY, sort_keys=False)
    archive = base.update_archive(row[4], raw, changed)
    with contextlib.closing(__import__('sqlite3').connect(target / 'Manifest.db')) as db:
        db.execute('UPDATE Files SET file=? WHERE fileID=?', (archive, base.FILE_ID))
        db.commit()
    shard = target / base.FILE_ID[:2]
    shard.mkdir(mode=0o700)
    base.private_write(shard / base.FILE_ID, changed)
    validate_selective(target, serial, expected_cloud=cloud)
    return target

def fingerprint(folder):
    return {p.relative_to(folder).as_posix(): hashlib.sha256(regular(p).read_bytes()).hexdigest()
            for p in sorted(Path(folder).rglob('*')) if p.is_file()}

class Native:

    def __init__(self):
        need(sys.platform == 'win32', 'WINDOWS_REQUIRED')
        try:
            version = importlib.metadata.version('pymobiledevice3')
        except importlib.metadata.PackageNotFoundError:
            raise Stop('EXACT_DEPENDENCY_REQUIRED') from None
        need(version == base.VERSION, 'EXACT_DEPENDENCY_REQUIRED')
        from pymobiledevice3 import usbmux
        from pymobiledevice3.lockdown import create_using_usbmux
        from pymobiledevice3.services.mobile_config import MobileConfigService
        from pymobiledevice3.services.mobilebackup2 import Mobilebackup2Service, BackupSelectionRule
        from pymobiledevice3.services.diagnostics import DiagnosticsService
        self.mux, self.factory = (usbmux, create_using_usbmux)
        self.mc, self.mb, self.diag, self.rule = (MobileConfigService, Mobilebackup2Service, DiagnosticsService, BackupSelectionRule)
        from restore_audit import audited_service_class
        self.audited_mb = audited_service_class(Mobilebackup2Service)

    async def usb(self, serial=None, allow_absent=False):
        listed = await asyncio.wait_for(self.mux.list_devices(usbmux_address='127.0.0.1:27015'), 10)
        devices = [d for d in listed if d.connection_type == 'USB']
        if allow_absent and (not devices):
            return None
        need(len(devices) == 1, 'EXACTLY_ONE_USB_REQUIRED')
        actual = devices[0].serial
        need(isinstance(actual, str) and GUID_RE.fullmatch(actual) is not None, 'DEVICE_IDENTITY_INVALID')
        need(serial is None or actual == serial, 'DEVICE_IDENTITY_CHANGED')
        return actual

    async def connect(self, serial):
        await self.usb(serial)
        return await asyncio.wait_for(self.factory(serial=serial, connection_type='USB', autopair=False, pair_timeout=0, usbmux_address='127.0.0.1:27015'), 15)

    async def state(self, device):
        values = await device.get_value()
        async with self.mc(device) as mc:
            cloud = await mc.get_cloud_configuration()
            profiles = await mc.get_profile_list()
        return (values, cloud, profiles)

    async def capture(self, device, root):
        rules = tuple((self.rule(base.DOMAIN, p) for p in (*PARENTS, base.RELATIVE)))
        predicate = self.mb.selection_filter_callback(rules)
        async with self.mb(device) as mb:
            encrypted = await device.get_value('com.apple.mobile.backup', 'WillEncrypt')
            need(encrypted is False, 'BACKUP_ENCRYPTION_ENABLED_OR_UNKNOWN')
            await mb.backup(full=True, backup_directory=root, filter_callback=predicate, patch_manifest=True, unback=False, password='')

    async def _audited_restore(self, device, root, policy):
        # Guards upstream's silent no-op return as well as terminal errors.
        async with self.audited_mb(device) as mb:
            receipt = await mb.audited_restore(root, device.udid, policy=policy)
        # Reached only after service cleanup also returns successfully.
        return receipt

    async def restore(self, device, root):
        from restore_audit import PRESERVE_LEGACY_SCOPE
        return await self._audited_restore(device, root, PRESERVE_LEGACY_SCOPE)

    async def restore_setup_stage(self, device, root):
        # Explicit experimental path only, never broaden the legacy restore default.
        # settings=True means RestorePreserveSettings=True in pinned 11.70.0.
        from restore_audit import EXPERIMENTAL_SETUP_SYSTEM_FILES
        return await self._audited_restore(device, root, EXPERIMENTAL_SETUP_SYSTEM_FILES)

    async def restart(self, device):
        async with self.diag(device) as diag:
            await diag.restart()

    async def observe_reboot(self, serial, ready):
        deadline, disappeared, initial = (time.monotonic() + 300, False, True)
        try:
            while time.monotonic() < deadline:
                actual = await self.usb(serial, allow_absent=True)
                if initial:
                    need(actual == serial, 'DEVICE_MISSING_BEFORE_RESTART')
                    initial = False
                    ready.set()
                if actual is None:
                    disappeared = True
                elif disappeared:
                    try:
                        device = await self.connect(serial)
                    except Stop:
                        raise
                    except Exception:
                        await asyncio.sleep(1)
                        continue
                    try:
                        if device.paired is True:
                            values = await device.get_value()
                            identity_check(values, serial)
                            return
                    finally:
                        await device.close()
                await asyncio.sleep(0.25)
            raise Stop('REBOOT_NOT_VERIFIED')
        finally:
            ready.set()
