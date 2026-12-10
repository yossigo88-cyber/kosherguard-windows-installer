"""Disposable-phone experiment: selective restore -> supervisor auth -> USB MDM.

NOT a proven Tech Lockdown reproduction. Not tested on an iPhone or Windows here.
Existing mdm_apply/mdm_reconstruct full-backup gates are deliberately unchanged.
This separate destructive experiment uses a fresh SELECTIVE acquisition, NOT a
full recovery backup, and validates every file it will actually restore.
Import/default invocation never opens a device connection.
"""
import argparse
import asyncio
import contextlib
import copy
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.metadata
import json
import logging
import os
from pathlib import Path
import plistlib
import re
import stat
import sys
import time
from urllib.parse import urlsplit
import uuid
import warnings

import mdm_reconstruct as base

BUILD = 'disposable-usb-experiment-1'
ACK = 'I ACCEPT TOTAL DATA LOSS ON THIS DISPOSABLE PHONE'
NOTICE = '''EXPERIMENTAL - HARDWARE AND WINDOWS EXECUTION UNTESTED
This is a separate disposable-phone experiment, NOT a qualified full-backup restore.
It attempts: fresh selective capture, supervision/certificate restore, restart,
supervisor authentication, nonremovable-requested OWN MDM installation, restart,
and readback. Native USB trust and setup/unlock prompts may still need your taps.
It may fail, erase data, leave partial supervision/management, or require a
computer recovery restore. There is NO automatic erase, rollback or write retry.
Only iPhone 8 / iOS 16.7.16 is eligible. Already managed/supervised phones are refused.
UNPLUG THE ORIGINAL TECH LOCKDOWN PHONE. Attach ONLY the disposable test phone.
No Apple Account, Activation Lock or enrollment authentication bypass is attempted.
No browser enrollment or MDM preinstallation is required. USB is the control path;
the phone still needs working Wi-Fi/cellular internet for SCEP, MDM and APNs.
A local unsigned owner MDM .mobileconfig is required; HTTPS/SCEP must work on phone.
Signed/encrypted profiles and embedded private-key/PKCS12 payloads are refused.
Keep the input profile and private acquisition folder PRIVATE; do not upload them.
The generated supervisor PRIVATE key stays in memory and is lost when this run ends.
This build cannot later reuse that supervisor identity. The MDM or a computer restore
will be needed for subsequent management/removal. It does not disable host pairing.
A successful protocol response/flag readback is NOT proof of active server enrollment
or on-device nonremovability: check those separately when prompted at the end.
Filtered acquisition may still transfer/drain whole-device data; it is not a fast
single-file request. Restore may delete /iTunesRestore/RestoreApplications.plist.
This build uses remove=False, unlike the vendor's observed standard branch.
No dependency downloads or installations are performed by this package.
'''
PARENTS = ('', 'Library', 'Library/ConfigurationProfiles')
PROFILE_TYPES = {'com.apple.mdm', 'com.apple.security.scep',
                 'com.apple.security.root', 'com.apple.security.pem',
                 'com.apple.security.pkcs1'}
GUID_RE = re.compile(r'[0-9a-fA-F]{40}')


class Stop(Exception):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


class NativeFailure(Exception):
    def __init__(self, codes):
        self.codes = [n for n in codes if type(n) is int and -(2 ** 31) <= n < 2 ** 31][:8]
        super().__init__('DEVICE_PROFILE_REQUEST_REJECTED')


def need(ok, code):
    if not ok:
        raise Stop(code)


def regular(path):
    path = Path(path).absolute()
    for part in (path, *path.parents):
        need(not part.is_symlink() and not (hasattr(part, 'is_junction') and part.is_junction()), 'LINKED_PATH')
    need(path.is_file(), 'LOCAL_FILE_MISSING')
    return path


def private_folder(path):
    path = Path(path).absolute()
    for part in (path, *path.parents):
        need(not part.is_symlink() and not (hasattr(part, 'is_junction') and part.is_junction()), 'LINKED_PATH')
    need(not path.exists() and path.parent.is_dir(), 'NEW_PRIVATE_FOLDER_REQUIRED')
    path.mkdir(mode=0o700)
    return path


def unsigned_profile(raw):
    need(isinstance(raw, bytes) and len(raw) <= 2 * 1024 * 1024, 'PROFILE_SIZE')
    try:
        p = plistlib.loads(raw)
    except Exception:
        raise Stop('UNSIGNED_PLIST_PROFILE_REQUIRED') from None
    need(isinstance(p, dict) and p.get('PayloadType') == 'Configuration', 'PROFILE_NOT_CONFIGURATION')
    need(type(p.get('PayloadVersion')) is int and p['PayloadVersion'] == 1, 'PROFILE_VERSION')
    for key in ('PayloadIdentifier', 'PayloadUUID'):
        need(isinstance(p.get(key), str) and 0 < len(p[key]) <= 256 and not any(ord(c) < 32 for c in p[key]), 'PROFILE_IDENTIFIER')
    try:
        uuid.UUID(p['PayloadUUID'])
    except Exception:
        raise Stop('PROFILE_UUID') from None
    content = p.get('PayloadContent')
    need(isinstance(content, list) and 1 <= len(content) <= 16, 'PROFILE_CONTENT')
    ids, uuids, mdms = set(), set(), []
    urls = []
    for item in content:
        need(isinstance(item, dict) and item.get('PayloadType') in PROFILE_TYPES, 'PROFILE_PAYLOAD_NOT_SUPPORTED')
        for key, seen in (('PayloadIdentifier', ids), ('PayloadUUID', uuids)):
            value = item.get(key)
            need(isinstance(value, str) and 0 < len(value) <= 256 and value not in seen and all(ord(c) >= 32 for c in value), 'PAYLOAD_IDENTIFIER')
            seen.add(value)
        try:
            uuid.UUID(item['PayloadUUID'])
        except Exception:
            raise Stop('PAYLOAD_UUID') from None
        need(type(item.get('PayloadVersion')) is int and item['PayloadVersion'] == 1, 'PAYLOAD_VERSION')
        if item['PayloadType'] == 'com.apple.mdm':
            mdms.append(item)
            need(type(item.get('AccessRights')) is int and 0 < item['AccessRights'] <= 8191, 'MDM_ACCESS_RIGHTS')
            need(isinstance(item.get('Topic'), str) and bool(item['Topic']) and all(32 < ord(c) < 127 for c in item['Topic']), 'MDM_TOPIC')
            for name in ('SignMessage', 'CheckOutWhenRemoved', 'UseDevelopmentAPNS'):
                if name in item:
                    need(type(item[name]) is bool, 'MDM_BOOLEAN_FIELD')
            need(isinstance(item.get('IdentityCertificateUUID'), str), 'MDM_IDENTITY_REFERENCE')
            urls.extend([item.get('ServerURL'), item.get('CheckInURL', item.get('ServerURL'))])
        if item['PayloadType'] == 'com.apple.security.scep':
            scep = item.get('PayloadContent')
            need(isinstance(scep, dict), 'SCEP_CONFIGURATION')
            need(scep.get('Key Type', 'RSA') in ('RSA', 'EC'), 'SCEP_KEY_CONFIGURATION')
            if 'Keysize' in scep:
                need(type(scep['Keysize']) is int and scep['Keysize'] in (256, 384, 521, 1024, 2048, 4096), 'SCEP_KEY_CONFIGURATION')
            if 'Challenge' in scep:
                need(isinstance(scep['Challenge'], str), 'SCEP_CONFIGURATION')
            if 'Subject' in scep:
                need(isinstance(scep['Subject'], list) and bool(scep['Subject']), 'SCEP_CONFIGURATION')
                for rdn in scep['Subject']:
                    need(isinstance(rdn, list) and bool(rdn), 'SCEP_CONFIGURATION')
                    for pair in rdn:
                        need(isinstance(pair, list) and len(pair) == 2 and all(isinstance(v, str) and bool(v) for v in pair), 'SCEP_CONFIGURATION')
            urls.append(scep.get('URL'))
    need(len(mdms) == 1, 'EXACTLY_ONE_MDM_REQUIRED')
    identity = mdms[0]['IdentityCertificateUUID']
    need(any(x.get('PayloadUUID') == identity and x.get('PayloadType') == 'com.apple.security.scep' for x in content), 'SCEP_IDENTITY_REQUIRED')
    hosts = set()
    for value in urls:
        need(isinstance(value, str), 'ENROLLMENT_HTTPS_REQUIRED')
        try:
            u = urlsplit(value)
            port = u.port
        except Exception:
            raise Stop('ENROLLMENT_HTTPS_REQUIRED') from None
        need(u.scheme == 'https' and bool(u.hostname) and not u.username and not u.password and not u.fragment and (port is None or 1 <= port <= 65535), 'ENROLLMENT_HTTPS_REQUIRED')
        need(all(ord(c) >= 32 for c in value), 'ENROLLMENT_HTTPS_REQUIRED')
        hosts.add(u.hostname)
    # The owner selects an UNSIGNED profile; only the outer removal policy changes.
    # All inner payloads, identities, SCEP challenges and URLs remain untouched.
    p = copy.deepcopy(p)
    need(not any(k in p for k in ('RemovalDate', 'DurationUntilRemoval', 'PayloadExpirationDate')), 'PROFILE_AUTOMATIC_REMOVAL_REFUSED')
    p['PayloadRemovalDisallowed'] = True
    p['PayloadScope'] = 'System'
    return p, plistlib.dumps(p, fmt=plistlib.FMT_XML, sort_keys=False), sorted(hosts)


def empty_profiles(response):
    need(isinstance(response, dict) and response.get('Status') == 'Acknowledged', 'PROFILE_LIST_UNKNOWN')
    if isinstance(response.get('ProfileMetadata'), dict):
        need(not response['ProfileMetadata'], 'EXISTING_PROFILES_REFUSED')
        if 'OrderedIdentifiers' in response:
            need(response['OrderedIdentifiers'] == [], 'PROFILE_LIST_CONFLICT')
    else:
        need(response.get('OrderedIdentifiers') == [], 'PROFILE_LIST_UNKNOWN')


def identity_check(values, serial):
    need(isinstance(values, dict) and values.get('UniqueDeviceID') == serial, 'DEVICE_IDENTITY_CHANGED')
    need(GUID_RE.fullmatch(serial) is not None, 'DEVICE_IDENTITY_INVALID')
    need(values.get('ProductType') in ('iPhone10,1', 'iPhone10,4') and values.get('ProductVersion') == '16.7.16', 'MODEL_OR_IOS_UNSUPPORTED')


def baseline(values, cloud, profiles, serial):
    identity_check(values, serial)
    need(values.get('ActivationState') == 'Activated', 'ACTIVATE_AND_FINISH_SETUP_FIRST')
    need(values.get('PasswordProtected') is False, 'UNLOCK_OR_PASSCODE_STATE_UNKNOWN')
    empty_profiles(profiles)
    if cloud is None:
        need(values.get('IsSupervised') is False, 'SUPERVISION_BASELINE_UNKNOWN')
    else:
        need(isinstance(cloud, dict) and cloud.get('IsSupervised') is False, 'ALREADY_SUPERVISED_OR_UNKNOWN')
        if 'IsSupervised' in values:
            need(values['IsSupervised'] is False, 'SUPERVISION_CONFLICT')
        need(cloud.get('IsMDMUnremovable') is False or type(cloud.get('IsMDMUnremovable')) is int and cloud['IsMDMUnremovable'] == 0, 'EXISTING_REMOVAL_LOCK_OR_UNKNOWN')
        need(not cloud.get('SupervisorHostCertificates'), 'EXISTING_SUPERVISOR_IDENTITY')


def bootstrap_cloud(original, public_der, organization):
    need(isinstance(original, dict), 'CLOUD_FILE_INVALID')
    need(original.get('IsSupervised') is False, 'CAPTURE_BASELINE_NOT_UNSUPERVISED')
    lock = original.get('IsMDMUnremovable')
    need(lock is False or type(lock) is int and lock == 0, 'CAPTURE_BASELINE_LOCKED_OR_UNKNOWN')
    need(type(original.get('ConfigurationSource')) is int and original['ConfigurationSource'] in (0, 2), 'CAPTURE_SOURCE_UNSUPPORTED')
    need(not original.get('SupervisorHostCertificates'), 'EXISTING_SUPERVISOR_IDENTITY')
    need(isinstance(public_der, bytes) and bool(public_der), 'SUPERVISOR_PUBLIC_CERTIFICATE')
    need(isinstance(organization, str) and 1 <= len(organization) <= 80 and all(ord(c) >= 32 for c in organization), 'ORGANIZATION_REQUIRED')
    c = copy.deepcopy(original)
    c.update({'IsSupervised': True, 'ConfigurationSource': 2, 'IsMDMUnremovable': 1,
              'AllowPairing': True, 'IsMandatory': True, 'IsMultiUser': False,
              'OrganizationName': organization, 'OrganizationMagic': str(uuid.uuid4()),
              'SupervisorHostCertificates': [public_der],
              'ConfigurationWasApplied': True, 'CloudConfigurationUIComplete': True})
    # This intentionally differs from the vendor's incomplete-setup template:
    # supervise an already activated disposable device, then install over USB.
    # No claim is made that iOS accepts these fields or grants that authority.
    return c


def selected_path(domain, relative):
    return domain == base.DOMAIN and relative in (*PARENTS, base.RELATIVE)


def validate_selective(folder, serial, *, expected_cloud=None):
    folder = Path(folder).resolve()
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
    payload = base.payload_path(folder, base.FILE_ID).relative_to(folder).as_posix()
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


def readback(values, cloud, profiles, serial, expected, profile):
    identity_check(values, serial)
    need(isinstance(cloud, dict) and cloud.get('IsSupervised') is True, 'SUPERVISION_NOT_REPORTED')
    need(cloud.get('SupervisorHostCertificates') == expected['SupervisorHostCertificates'], 'SUPERVISOR_CERTIFICATE_NOT_REPORTED')
    if 'IsSupervised' in values:
        need(values['IsSupervised'] is True, 'SUPERVISION_CONFLICT')
    need(cloud.get('IsMDMUnremovable') is True or type(cloud.get('IsMDMUnremovable')) is int and cloud['IsMDMUnremovable'] == 1, 'REMOVAL_LOCK_NOT_REPORTED')
    need(isinstance(profiles, dict) and profiles.get('Status') == 'Acknowledged' and isinstance(profiles.get('ProfileMetadata'), dict), 'PROFILE_LIST_UNKNOWN')
    metadata = profiles['ProfileMetadata'].get(profile['PayloadIdentifier'])
    need(isinstance(metadata, dict) and metadata.get('PayloadUUID') == profile['PayloadUUID'], 'EXPECTED_PROFILE_NOT_REPORTED')
    return {'reported_supervision': True, 'reported_cloud_removal_lock': True,
            'expected_profile_uuid_reported': True, 'supervisor_authentication_passed': True,
            'server_enrollment_verified': False, 'on_device_nonremovability_verified': False}


class Supervisor:
    """Fresh per-run private identity; never serialized to disk or diagnostics."""
    def __init__(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.hazmat.primitives.serialization import Encoding
        from cryptography.x509.oid import NameOID
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Disposable USB Supervision Experiment')])
        now = datetime.now(timezone.utc)
        self.cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                     .public_key(self.key.public_key()).serial_number(x509.random_serial_number())
                     .not_valid_before(now - timedelta(minutes=10)).not_valid_after(now + timedelta(days=30))
                     .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                     .sign(self.key, hashes.SHA256()))
        self.public_der = self.cert.public_bytes(Encoding.DER)

    def sign(self, challenge):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.serialization import Encoding
        from cryptography.hazmat.primitives.serialization.pkcs7 import PKCS7Options, PKCS7SignatureBuilder
        need(isinstance(challenge, bytes) and 0 < len(challenge) <= 1024 * 1024, 'SUPERVISOR_CHALLENGE_INVALID')
        return (PKCS7SignatureBuilder().set_data(challenge).add_signer(self.cert, self.key, hashes.SHA256())
                .sign(Encoding.DER, [PKCS7Options.Binary]))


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
        self.mux, self.factory = usbmux, create_using_usbmux
        self.mc, self.mb, self.diag, self.rule = MobileConfigService, Mobilebackup2Service, DiagnosticsService, BackupSelectionRule

    async def usb(self, serial=None, allow_absent=False):
        listed = await asyncio.wait_for(self.mux.list_devices(usbmux_address='127.0.0.1:27015'), 10)
        devices = [d for d in listed if d.connection_type == 'USB']
        if allow_absent and not devices:
            return None
        need(len(devices) == 1, 'EXACTLY_ONE_USB_REQUIRED')
        actual = devices[0].serial
        need(isinstance(actual, str) and GUID_RE.fullmatch(actual) is not None, 'DEVICE_IDENTITY_INVALID')
        need(serial is None or actual == serial, 'DEVICE_IDENTITY_CHANGED')
        return actual

    async def connect(self, serial):
        await self.usb(serial)
        return await asyncio.wait_for(self.factory(serial=serial, connection_type='USB', autopair=False,
                                      pair_timeout=0, usbmux_address='127.0.0.1:27015'), 15)

    async def trust(self, device):
        if device.paired is not True:
            await asyncio.wait_for(device.pair(timeout=90), 100)
            need(await device.validate_pairing() is True, 'PAIRING_NOT_ESTABLISHED')

    async def state(self, device):
        values = await device.get_value()
        async with self.mc(device) as mc:
            cloud = await mc.get_cloud_configuration()
            profiles = await mc.get_profile_list()
        return values, cloud, profiles

    async def capture(self, device, root):
        # All retained files are explicit and validated; NOT a full recovery backup.
        rules = tuple(self.rule(base.DOMAIN, p) for p in (*PARENTS, base.RELATIVE))
        predicate = self.mb.selection_filter_callback(rules)
        async with self.mb(device) as mb:
            # Do not rely on get_will_encrypt(), which turns read errors into False.
            encrypted = await device.get_value('com.apple.mobile.backup', 'WillEncrypt')
            need(encrypted is False, 'BACKUP_ENCRYPTION_ENABLED_OR_UNKNOWN')
            await mb.backup(full=True, backup_directory=root, filter_callback=predicate,
                            patch_manifest=True, unback=False, password='')

    async def restore(self, device, root):
        async with self.mb(device) as mb:
            await mb.restore(backup_directory=root, source=device.udid, system=False,
                             reboot=False, copy=False, settings=True, remove=False,
                             skip_apps=True, password='')

    async def restart(self, device):
        async with self.diag(device) as diag:
            await diag.restart()

    @staticmethod
    async def request(mc, request):
        # Narrow adapter: retain only numeric device codes. Never stringify a raw
        # response or let a third-party ProfileError embed its private contents.
        response = await mc.service.send_recv_plist(request)
        need(isinstance(response, dict), 'DEVICE_PROFILE_RESPONSE_INVALID')
        if response.get('Status') != 'Acknowledged':
            chain = response.get('ErrorChain')
            codes = [x.get('ErrorCode') for x in chain if isinstance(x, dict)] if isinstance(chain, list) else []
            raise NativeFailure(codes)
        return response

    async def authorize(self, mc, supervisor):
        # Mirrors pinned MobileConfigService.escalate without writing a PEM keybag.
        answer = await self.request(mc, {'RequestType': 'Escalate', 'SupervisorCertificate': supervisor.public_der})
        need(isinstance(answer, dict), 'SUPERVISOR_CHALLENGE_INVALID')
        signed = supervisor.sign(answer.get('Challenge'))
        await self.request(mc, {'RequestType': 'EscalateResponse', 'SignedRequest': signed})
        await self.request(mc, {'RequestType': 'ProceedWithKeybagMigration'})


    async def verify_authority(self, device, supervisor):
        async with self.mc(device) as mc:
            await self.authorize(mc, supervisor)

    async def observe_reboot(self, serial, ready):
        deadline, disappeared, initial = time.monotonic() + 300, False, True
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
                    # Only reads/reconnection are retried; never a device write.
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

    async def restart_and_wait(self, device, serial):
        # Arm observation BEFORE dispatch, so an early disconnect is not missed.
        ready = asyncio.Event()
        observer = asyncio.create_task(self.observe_reboot(serial, ready))
        try:
            await asyncio.wait_for(ready.wait(), 15)
            if observer.done():
                await observer
            await asyncio.wait_for(self.restart(device), 30)
            await observer
        finally:
            if not observer.done():
                observer.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await observer


REMEDY = {
    'preflight': 'Check the disposable phone model/iOS, unlock/activation, local unsigned SCEP+MDM profile and exact dependency. No supervision restore has been attempted at this stage.',
    'trust': 'Unlock the disposable phone and accept its native Trust prompt. Pairing may have changed; no supervision restore has been attempted.',
    'baseline': 'Only a clean, unsupervised, unprofiled disposable phone is eligible. Do not clear or attach the original vendor-managed phone.',
    'capture': 'Selective acquisition did not finish cleanly. Keep private source evidence; do not modify its metadata or reuse an old failed full backup.',
    'validate_capture': 'The exact cloud file/metadata was missing, inconsistent, linked or outside scope. No restore invoked. Do not waive size/digest checks.',
    'stage': 'Could not build an internally consistent same-device selective restore. No restore invoked; repair local staging, not the phone.',
    'restore': 'Restore may have partially run. Do not rerun the installer or assume rollback. Inspect phone state; computer recovery may be required. The selective folder is NOT a full recovery backup.',
    'restart_after_restore': 'Restore returned, but restart/readback was not established. Do not repeat restore; inspect the current phone state first.',
    'supervision_readback': 'The restored configuration did not yield all required supervision/certificate flags. Fix the bootstrap mechanism; enrollment was not attempted.',
    'supervisor_authenticate': 'The phone did not authorize the freshly generated supervision identity. The restore/flags did not establish usable supervisor authority; MDM installation was not invoked. Inspect the current phone state before changing the bootstrap.',
    'install_mdm': 'Supervised profile installation failed/was uncertain. No automatic retry. Inspect state; possible causes include rejected supervision identity, unsupported profile, or SCEP/MDM enrollment refusal.',
    'verify_install': 'Installation returned, but the expected profile and flags were not all read back. Do not declare active enrollment or repeat installation without checking.',
    'restart_after_install': 'The installed state has not been verified across restart. Do not reinstall; inspect phone and server state first.',
    'verify_persistence': 'The expected supervision/profile/authorization did not all survive the verified restart. Keep the report and inspect the device before another write.',
}


class Report:
    def __init__(self, folder):
        self.path = folder / 'RESULT-REDACTED.json'
        self.data = {'build': BUILD, 'hardware_tested_by_builder': False,
                     'stage': 'preflight', 'completed_stages': [], 'status': 'RUNNING',
                     'trust_invoked': False, 'restore_invoked': False, 'mdm_install_invoked': False,
                     'selective_capture_is_full_recovery_backup': False,
                     'automatic_write_retry': False}
        self.save()

    def save(self):
        # Only fixed labels/booleans/numeric codes; no device IDs, URLs or profiles.
        raw = json.dumps(self.data, indent=2).encode()
        temporary = self.path.with_suffix('.tmp')
        with open(temporary, 'wb') as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, self.path)

    def stage(self, value, ui):
        self.data['stage'] = value
        self.save()
        ui('Stage: ' + value)

    def completed(self):
        self.data['completed_stages'].append(self.data['stage'])
        self.save()

    def failed(self, exc):
        if isinstance(exc, Stop):
            code = exc.code
        elif isinstance(exc, NativeFailure):
            code = 'DEVICE_PROFILE_REQUEST_REJECTED'
        elif isinstance(exc, base.Refusal):
            code = 'STRICT_METADATA_VALIDATION_REFUSED'
        elif isinstance(exc, (TimeoutError, asyncio.TimeoutError)):
            code = 'TIMEOUT'
        elif isinstance(exc, (KeyboardInterrupt, asyncio.CancelledError)):
            code = 'INTERRUPTED'
        else:
            allowed = {'ProfileError', 'CloudConfigurationAlreadyPresentError', 'ConnectionTerminatedError',
                       'InvalidBackupError', 'NotEnoughDiskSpaceError', 'NotPairedError', 'PasswordRequiredError',
                       'UserDeniedPairingError', 'PairingDialogResponsePendingError', 'StartServiceError',
                       'LockdownError', 'PyMobileDevice3Exception', 'OSError', 'PermissionError', 'ImportError',
                       'ModuleNotFoundError'}
            name = type(exc).__name__
            code = name if name in allowed else 'UNCLASSIFIED_FAILURE'
        self.data.update(status='STOPPED', reason=code,
                         phone_may_have_changed=self.data['trust_invoked'] or self.data['restore_invoked'] or self.data['mdm_install_invoked'],
                         next_step=REMEDY.get(self.data['stage'], REMEDY['preflight']))
        # No parsing of arbitrary exception strings, which can contain secrets.
        self.data['native_error_codes_available'] = isinstance(exc, NativeFailure) and bool(exc.codes)
        if isinstance(exc, NativeFailure):
            self.data['native_error_codes'] = exc.codes
        self.save()










def exclusive_marker(path):
    # Never overwrite a consumed marker or treat an interrupted write as reusable.
    with Path(path).open('xb') as stream:
        stream.write(b'{"attempted":true,"automatic_retry":false}\n')
        stream.flush()
        os.fsync(stream.fileno())


async def bootstrap(runtime, serial, supervisor, organization, folder, guard, report, restore_consent, ui=lambda _:None):
    actual = await runtime.usb()
    need(actual == serial, "DEVICE_IDENTITY_CHANGED")
    async with await runtime.connect(serial) as device:
        values = await device.get_value()
        identity_check(values, serial)
        need(device.paired is True, 'DEVICE_NOT_ALREADY_PAIRED')
        report.stage('baseline', ui)
        values, cloud, profiles = await asyncio.wait_for(runtime.state(device), 40)
        baseline(values, cloud, profiles, serial)
        report.completed()
        report.stage('capture', ui)
        exclusive_marker(guard / 'SUPERVISION-CAPTURE-ATTEMPT.json')
        acquisition = folder / 'PRIVATE-SELECTIVE-NOT-RECOVERY'
        acquisition.mkdir(mode=0o700)
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            await asyncio.wait_for(runtime.capture(device, acquisition), 1200)
        need(not caught, 'CAPTURE_WARNINGS_NO_RESTORE')
        report.completed()
        report.stage('validate_capture', ui)
        source = validate_selective(acquisition / serial, serial, expected_cloud=cloud)
        # Re-read before composing the candidate; capture progress isn't a verdict.
        v2, c2, p2 = await asyncio.wait_for(runtime.state(device), 40)
        baseline(v2, c2, p2, serial)
        need(c2 == cloud and (cloud is None or source['target'][2] == cloud), 'CLOUD_CHANGED_SINCE_CAPTURE')
        # If MCInstall explicitly has no cloud configuration, the baseline still
        # required explicit lockdown IsSupervised=False. The native captured
        # file must independently pass bootstrap_cloud's unsupervised/unlocked
        # checks; its absent state is never invented or treated as False.
        report.completed()
        report.stage('stage', ui)
        expected = bootstrap_cloud(source['target'][2], supervisor.public_der, organization)
        restore_root = folder / 'PRIVATE-RESTORE-CANDIDATE'
        staged = make_restore(acquisition / serial, restore_root, serial, expected)
        hashes = fingerprint(staged)
        report.completed()
        # No crash, user interruption or new process can silently repeat a restore.
        marker = guard / 'FULL-FLOW-WRITE-ATTEMPT.json'
        need(not marker.exists(), 'PREVIOUS_WRITE_ATTEMPT_EXISTS')
        await runtime.usb(serial)
        v3, c3, p3 = await asyncio.wait_for(runtime.state(device), 40)
        baseline(v3, c3, p3, serial)
        need(c3 == cloud, 'CLOUD_CHANGED_BEFORE_RESTORE')
        validate_selective(staged, serial, expected_cloud=expected)
        need(fingerprint(staged) == hashes, 'CANDIDATE_CHANGED')
        need(await restore_consent() is True, 'RESTORE_CONSENT_DECLINED')
        exclusive_marker(marker)
        report.stage('restore', ui)
        report.data['restore_invoked'] = True
        report.save()
        with warnings.catch_warnings(record=True) as restore_warnings:
            warnings.simplefilter('always')
            await asyncio.wait_for(runtime.restore(device, restore_root), 600)
        need(not restore_warnings, 'RESTORE_WARNINGS_EFFECT_UNCERTAIN')
        report.completed()
        report.stage('restart_after_restore', ui)
        await runtime.usb(serial)
        identity_check(await device.get_value(), serial)
        await runtime.restart_and_wait(device, serial)
    report.completed()
    async with await runtime.connect(serial) as device:
        report.stage('supervision_readback', ui)
        v4, c4, p4 = await asyncio.wait_for(runtime.state(device), 40)
        identity_check(v4, serial)
        need(isinstance(c4, dict) and c4.get('IsSupervised') is True and c4.get('SupervisorHostCertificates') == expected['SupervisorHostCertificates'], 'SUPERVISION_BOOTSTRAP_NOT_ACCEPTED')
        if 'IsSupervised' in v4:
            need(v4['IsSupervised'] is True, 'SUPERVISION_CONFLICT')
        empty_profiles(p4)
        report.completed()
        report.stage('supervisor_authenticate', ui)
        await asyncio.wait_for(runtime.verify_authority(device, supervisor), 40)
        report.completed()
        return expected
