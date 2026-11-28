"""Experimental LAB: No-erase iPhone supervision for iOS 16.7.16 (clean-room).

Strictly isolated from Build 24's normal setup flow and MDM implementation.
Never calls device erase. Explicitly distinguishes two technical cases:

  - Case 1 (case1_unsupervised): Supervising an UNSUPERVISED iPhone (target:
    iPhone 8, iOS 16.7.16) without erasing user data.
  - Case 2 (case2_replace_existing): Attempting to REPLACE existing supervision
    (e.g., Tech Lockdown) with KosherGuard supervision without erasing user data.

Clean-room implementation built from public Apple MobileBackup2 / Manifest.mbdb
v5.0 / KeyBag TLV specifications and Build 24's existing usb_engine primitives.
Hardware validation on a real iPhone 8 (iOS 16.7.16) is REQUIRED before claiming
either case works on physical devices.
"""
from __future__ import annotations

import asyncio
import hashlib
import inspect
import json
import os
import plistlib
import re
import shutil
import struct
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Callable
from uuid import uuid4

import usb_engine as usb

LAB_VERSION = 'ios16-no-erase-lab-3'
TARGET_IOS_VERSION = '16.7.16'
TARGET_IOS_TUPLE = (16, 7, 16)
ALLOWED_IPHONE8_MODELS = ('iPhone10,1', 'iPhone10,4')
ALLOWED_IPHONE8_MODEL_NAMES = {
    'iPhone10,1': 'iPhone 8 (Global)',
    'iPhone10,4': 'iPhone 8 (GSM)',
}
TARGET_DEVICE_NOTE = 'iPhone 8 (iPhone10,1 / iPhone10,4), iOS 16.7.16'

# Case identifiers
CASE_1_UNSUPERVISED = 'case1_unsupervised'
CASE_2_REPLACE_EXISTING = 'case2_replace_existing'
CASE_ALREADY_KG = 'already_kosherguard_this_pc'
CASE_UNKNOWN = 'unknown_supervision'

# Separate confirmation phrases (never shared with ERASE)
PHRASE_CASE_1 = 'LAB CASE 1'
PHRASE_CASE_2 = 'LAB CASE 2'
PHRASE_RESTORE_SAFETY = 'RESTORE SAFETY BACKUP'

# Public Apple MobileBackup2 domain & paths
CONFIG_PROFILES_DOMAIN = 'SysSharedContainerDomain-systemgroup.com.apple.configurationprofiles'
CLOUD_CONFIG_RELPATH = 'Library/ConfigurationProfiles/CloudConfigurationDetails.plist'
MANAGED_PREFS_DOMAIN = 'ManagedPreferencesDomain'
PURPLEBUDDY_RELPATH = 'mobile/com.apple.purplebuddy.plist'

# Apple Manifest.mbdb binary header (public iTunes Backup v2.4 / mbdb v5.0 wire spec)
MBDB_MAGIC = b'mbdb\x05\x00'
MBDB_NULL = 0xFFFF
MODE_DIR = 0o040755
MODE_FILE = 0o100644
DEFAULT_UID = 501
DEFAULT_GID = 501
PROTECTION_CLASS_AFTER_FIRST_UNLOCK = 4

# Battery thresholds
MIN_BATTERY_UNPLUGGED = 50
MIN_BATTERY_CHARGING = 20

# Reconnect & pairing timing
LAB_RECONNECT_TIMEOUT = 300
LAB_RECONNECT_POLL = 3


class LabError(usb.SetupError):
    """Error raised by the experimental no-erase supervision LAB."""


def lab_state_path() -> Path:
    """Separate state file so Build 24's setup-state.json is never modified."""
    return usb.log_path().parent / 'lab-no-erase-state.json'


def save_lab_state(data: dict) -> None:
    p = lab_state_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    payload = dict(data)
    payload['updated_at'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    p.write_text(json.dumps(payload, indent=2, default=str), encoding='utf-8')


def load_lab_state() -> dict:
    p = lab_state_path()
    if not p.exists():
        return {}
    try:
        return json.loads(p.read_text(encoding='utf-8'))
    except Exception:
        return {}


# ---------------------------------------------------------------------------
# 1. iOS version compatibility gate (specifically targeting iOS 16.7.16)
# ---------------------------------------------------------------------------

def parse_ios_version(version_str: str | None) -> tuple[int, ...] | None:
    if not version_str or not isinstance(version_str, str):
        return None
    m = re.fullmatch(r'\s*(\d+)(?:\.(\d+))?(?:\.(\d+))?\s*', version_str)
    if not m:
        return None
    parts = [int(x) for x in m.groups() if x is not None]
    return tuple(parts)


def check_ios_version(version_str: str | None) -> dict:
    """Strictly evaluate iOS version: live mode ONLY permits exact iOS 16.7.16."""
    parsed = parse_ios_version(version_str)
    if not parsed:
        return {
            'ok': False,
            'tier': 'unreadable',
            'version': version_str if isinstance(version_str, str) else '',
            'parsed': None,
            'message': (
                f'Could not read iOS version ({version_str!r}). '
                f'Live mode requires exact iOS {TARGET_IOS_VERSION} ({TARGET_DEVICE_NOTE}) and refuses all other versions.'
            ),
        }
    clean = version_str.strip()
    major = parsed[0]
    if clean == TARGET_IOS_VERSION and parsed == TARGET_IOS_TUPLE:
        return {
            'ok': True,
            'tier': 'target_ios16_7_16',
            'version': clean,
            'parsed': parsed,
            'message': (
                f'iOS {clean} matches the exact experimental target ({TARGET_DEVICE_NOTE}). '
                'Partial MobileBackup2 RestoreSystemFiles=True method applies; '
                'physical hardware verification is still required.'
            ),
        }
    if major >= 27:
        return {
            'ok': False,
            'tier': 'ios27_unsupported',
            'version': clean,
            'parsed': parsed,
            'message': (
                f'iOS {clean} is REFUSED: this Experimental LAB permits ONLY exact iOS {TARGET_IOS_VERSION} '
                f'({TARGET_DEVICE_NOTE}). Starting in iOS 27, Apple also no longer restores supervision '
                'flags from backup CloudConfigurationDetails.plist.'
            ),
        }
    if major < 15:
        return {
            'ok': False,
            'tier': 'too_old',
            'version': clean,
            'parsed': parsed,
            'message': (
                f'iOS {clean} is REFUSED: this Experimental LAB targets ONLY exact iOS {TARGET_IOS_VERSION} '
                f'({TARGET_DEVICE_NOTE}). Live mode refuses every other iOS version.'
            ),
        }
    return {
        'ok': False,
        'tier': 'unsupported_ios_version',
        'version': clean,
        'parsed': parsed,
        'message': (
            f'iOS {clean} is REFUSED: this Experimental LAB targets ONLY exact iOS {TARGET_IOS_VERSION} '
            f'({TARGET_DEVICE_NOTE}). Live mode refuses every other iOS version (including iOS 15, '
            'other iOS 16 releases, and iOS 17–26).'
        ),
    }


def check_device_model(model_identifier: str | None) -> dict:
    """Strictly validate device ProductType: live mode permits ONLY iPhone 8 (iPhone10,1 / iPhone10,4)."""
    if not isinstance(model_identifier, str) or not model_identifier.strip():
        return {
            'ok': False,
            'tier': 'unreadable',
            'model_id': '',
            'model_name': None,
            'allowed_models': list(ALLOWED_IPHONE8_MODELS),
            'message': (
                f'Could not read device hardware model identifier ({model_identifier!r}). '
                f'Live mode permits ONLY iPhone 8 ({", ".join(ALLOWED_IPHONE8_MODELS)}) and refuses all other models.'
            ),
        }
    clean = model_identifier.strip()
    if clean in ALLOWED_IPHONE8_MODELS:
        mname = ALLOWED_IPHONE8_MODEL_NAMES[clean]
        return {
            'ok': True,
            'tier': 'target_iphone8',
            'model_id': clean,
            'model_name': mname,
            'allowed_models': list(ALLOWED_IPHONE8_MODELS),
            'message': (
                f'Device model {clean} ({mname}) matches the allowed iPhone 8 '
                f'hardware identifiers ({", ".join(ALLOWED_IPHONE8_MODELS)}).'
            ),
        }
    return {
        'ok': False,
        'tier': 'unsupported_device_model',
        'model_id': clean,
        'model_name': None,
        'allowed_models': list(ALLOWED_IPHONE8_MODELS),
        'message': (
            f'Device model {clean!r} is REFUSED: this Experimental LAB permits ONLY iPhone 8 '
            f'hardware identifiers ({", ".join(ALLOWED_IPHONE8_MODELS)}). '
            'Live mode refuses every other model (including iPhone 8 Plus, iPhone X, other iPhones, iPads, and display-only names).'
        ),
    }


def extract_device_model_identifier(info: dict | None, dev: Any = None) -> tuple[str | None, str]:
    """Extract hardware ProductType identifier from USB info and/or live lockdown all_values.

    Returns (model_id, mismatch_error). Prefers explicit hardware ProductType fields
    (lockdown all_values['ProductType'], info['hw']['product'], info['ProductType'],
    info['product_type']) over display-only info['model'], and fails closed if USB
    lockdown and info disagree.
    """
    info_pt: str | None = None
    display_fallback: str | None = None
    if isinstance(info, dict):
        hw = info.get('hw')
        if isinstance(hw, dict):
            raw_hw = hw.get('product')
            if isinstance(raw_hw, str) and raw_hw.strip():
                info_pt = raw_hw.strip()
        if info_pt is None:
            for key in ('ProductType', 'product_type'):
                raw = info.get(key)
                if isinstance(raw, str) and raw.strip():
                    info_pt = raw.strip()
                    break
        raw_model = info.get('model')
        if isinstance(raw_model, str) and raw_model.strip():
            display_fallback = raw_model.strip()

    dev_pt: str | None = None
    if dev is not None:
        client = getattr(dev, 'client', None)
        all_vals = getattr(client, 'all_values', None) if client is not None else None
        if isinstance(all_vals, dict):
            raw_av = all_vals.get('ProductType')
            if isinstance(raw_av, str) and raw_av.strip():
                dev_pt = raw_av.strip()
        if dev_pt is None:
            dev_hw = getattr(dev, 'hw', None)
            if isinstance(dev_hw, dict):
                raw_dhw = dev_hw.get('product')
                if isinstance(raw_dhw, str) and raw_dhw.strip():
                    dev_pt = raw_dhw.strip()

    if dev_pt and info_pt and dev_pt != info_pt:
        return (
            dev_pt,
            f'Device model identifier mismatch: USB lockdown reports {dev_pt!r} while device info reports {info_pt!r}.',
        )
    if dev_pt:
        return dev_pt, ''
    if info_pt:
        return info_pt, ''
    return display_fallback, ''


def check_device_model_from_info(info: dict | None, dev: Any = None) -> dict:
    """Validate connected device model from USB info dict and optional live device handle."""
    model_id, mismatch = extract_device_model_identifier(info, dev=dev)
    if mismatch:
        return {
            'ok': False,
            'tier': 'model_mismatch',
            'model_id': model_id or '',
            'model_name': None,
            'allowed_models': list(ALLOWED_IPHONE8_MODELS),
            'message': f'Device model check REFUSED: {mismatch}',
        }
    return check_device_model(model_id)


# ---------------------------------------------------------------------------
# 2. Clean-room Apple Manifest.mbdb (v5.0) binary writer & round-trip parser
# ---------------------------------------------------------------------------

@dataclass
class MbdbEntry:
    domain: str
    path: str
    mode: int
    data_hash: bytes | None = None
    file_len: int = 0
    uid: int = DEFAULT_UID
    gid: int = DEFAULT_GID
    mtime: int = 0
    atime: int = 0
    ctime: int = 0
    inode: int = 0
    flag: int = 0
    link_target: bytes | None = None
    encryption_key: bytes | None = None
    properties: tuple[tuple[bytes, bytes], ...] = ()

    @property
    def is_dir(self) -> bool:
        return (self.mode & 0o170000) == 0o040000

    @property
    def file_id(self) -> str:
        return hashlib.sha1(f'{self.domain}-{self.path}'.encode('utf-8')).hexdigest()


def _pack_mbdb_bytes(buf: bytearray, raw: bytes | None) -> None:
    if raw is None:
        buf.extend(struct.pack('>H', MBDB_NULL))
    else:
        if len(raw) >= MBDB_NULL:
            raise LabError(f'MBDB field exceeds uint16 max ({len(raw)} bytes)')
        buf.extend(struct.pack('>H', len(raw)))
        buf.extend(raw)


def _pack_mbdb_str(buf: bytearray, text: str | None) -> None:
    _pack_mbdb_bytes(buf, None if text is None else text.encode('utf-8'))


def encode_mbdb(entries: list[MbdbEntry]) -> bytes:
    """Encode a list of MbdbEntry records into Apple's Manifest.mbdb binary format."""
    out = bytearray(MBDB_MAGIC)
    for e in entries:
        _pack_mbdb_str(out, e.domain)
        _pack_mbdb_str(out, e.path)
        _pack_mbdb_bytes(out, e.link_target)
        _pack_mbdb_bytes(out, e.data_hash)
        _pack_mbdb_bytes(out, e.encryption_key)
        out.extend(struct.pack(
            '>HQIIIIIQBB',
            e.mode,
            e.inode,
            e.uid,
            e.gid,
            e.mtime,
            e.atime,
            e.ctime,
            e.file_len,
            e.flag,
            len(e.properties),
        ))
        for k, v in e.properties:
            _pack_mbdb_bytes(out, k)
            _pack_mbdb_bytes(out, v)
    return bytes(out)


def _unpack_mbdb_bytes(data: bytes, offset: int) -> tuple[bytes | None, int]:
    if offset + 2 > len(data):
        raise LabError('Truncated Manifest.mbdb length prefix')
    (length,) = struct.unpack_from('>H', data, offset)
    offset += 2
    if length == MBDB_NULL:
        return None, offset
    if offset + length > len(data):
        raise LabError('Truncated Manifest.mbdb field payload')
    return data[offset:offset + length], offset + length


def parse_mbdb(data: bytes) -> list[MbdbEntry]:
    """Parse Apple's Manifest.mbdb binary format for self-verification and tests."""
    if len(data) < len(MBDB_MAGIC) or data[:len(MBDB_MAGIC)] != MBDB_MAGIC:
        raise LabError('Invalid Manifest.mbdb header (expected mbdb\x05\x00)')
    offset = len(MBDB_MAGIC)
    entries: list[MbdbEntry] = []
    while offset < len(data):
        dom_b, offset = _unpack_mbdb_bytes(data, offset)
        path_b, offset = _unpack_mbdb_bytes(data, offset)
        link_b, offset = _unpack_mbdb_bytes(data, offset)
        hash_b, offset = _unpack_mbdb_bytes(data, offset)
        key_b, offset = _unpack_mbdb_bytes(data, offset)
        fixed_fmt = '>HQIIIIIQBB'
        fixed_sz = struct.calcsize(fixed_fmt)
        if offset + fixed_sz > len(data):
            raise LabError('Truncated Manifest.mbdb metadata block')
        mode, inode, uid, gid, mtime, atime, ctime, file_len, flag, nprops = struct.unpack_from(
            fixed_fmt, data, offset
        )
        offset += fixed_sz
        props = []
        for _ in range(nprops):
            pk, offset = _unpack_mbdb_bytes(data, offset)
            pv, offset = _unpack_mbdb_bytes(data, offset)
            props.append((pk or b'', pv or b''))
        entries.append(MbdbEntry(
            domain='' if dom_b is None else dom_b.decode('utf-8'),
            path='' if path_b is None else path_b.decode('utf-8'),
            mode=mode,
            data_hash=hash_b,
            file_len=file_len,
            uid=uid,
            gid=gid,
            mtime=mtime,
            atime=atime,
            ctime=ctime,
            inode=inode,
            flag=flag,
            link_target=link_b,
            encryption_key=key_b,
            properties=tuple(props),
        ))
    return entries


# ---------------------------------------------------------------------------
# 3. Clean-room Apple KeyBag TLV helpers (prefer real device keybag)
# ---------------------------------------------------------------------------

def _tlv(tag: bytes, val: bytes | int) -> bytes:
    if len(tag) != 4:
        raise ValueError('KeyBag TLV tag must be 4 bytes')
    if isinstance(val, int):
        payload = struct.pack('>I', val)
    else:
        payload = val
    return tag + struct.pack('>I', len(payload)) + payload


def build_minimal_keybag(seed_uuid: bytes | None = None) -> bytes:
    """Build a minimal syntactically valid unencrypted Apple BackupKeyBag (TLV).

    Used only as fallback when no unencrypted BackupKeyBag was extracted from
    the device's own verified safety backup.
    """
    bag_uuid = seed_uuid if (seed_uuid and len(seed_uuid) == 16) else uuid4().bytes
    parts = [
        _tlv(b'VERS', 3),
        _tlv(b'TYPE', 1),  # 1 = Backup KeyBag
        _tlv(b'UUID', bag_uuid),
        _tlv(b'HMCK', b'\x00' * 40),
        _tlv(b'WRAP', 0),
        _tlv(b'SALT', b'\x00' * 20),
        _tlv(b'ITER', 10000),
    ]
    # Standard protection classes 1..11 (unwrapped)
    for cls_id in range(1, 12):
        parts.extend([
            _tlv(b'UUID', hashlib.sha256(bag_uuid + bytes([cls_id])).digest()[:16]),
            _tlv(b'CLAS', cls_id),
            _tlv(b'WRAP', 0),
            _tlv(b'KTYP', 0),
            _tlv(b'WPKY', b'\x00' * 32),
        ])
    return b''.join(parts)


def validate_keybag_tlv(raw: bytes) -> bool:
    """Verify raw bytes parse cleanly as an Apple KeyBag TLV stream with VERS & TYPE."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) < 24:
        return False
    offset = 0
    tags = set()
    while offset < len(raw):
        if offset + 8 > len(raw):
            return False
        tag = bytes(raw[offset:offset + 4])
        (size,) = struct.unpack_from('>I', raw, offset + 4)
        offset += 8
        if offset + size > len(raw):
            return False
        tags.add(tag)
        offset += size
    return b'VERS' in tags and b'TYPE' in tags and b'UUID' in tags


def extract_backup_keybag(safety_backup_dir: str | Path | None, udid: str | None = None) -> bytes | None:
    """Extract the target iPhone's real unencrypted BackupKeyBag from that same phone's verified safety backup."""
    if not safety_backup_dir:
        return None
    try:
        base = Path(safety_backup_dir)
        if udid:
            udid_str = str(udid).strip()
            dd = base / udid_str
            if not dd.is_dir():
                usb.log(f'lab: safety backup folder for target UDID {udid_str} not found under {base}')
                return None
        else:
            dd = usb._device_dir(base, None)
        manifest = usb._read_manifest_plist(dd)
        if manifest.get('IsEncrypted') is not False:
            return None
        lockdown = manifest.get('Lockdown')
        if udid and isinstance(lockdown, dict):
            manifest_udid = lockdown.get('UniqueDeviceID')
            if manifest_udid and str(manifest_udid) != str(udid).strip():
                usb.log(f'lab: safety backup Manifest.plist UDID mismatch ({manifest_udid!r} != {udid!r})')
                return None
        kb = manifest.get('BackupKeyBag')
        if isinstance(kb, (bytes, bytearray)) and validate_keybag_tlv(bytes(kb)):
            return bytes(kb)
    except Exception as exc:
        usb.log('lab: could not extract BackupKeyBag from safety backup: ' + usb.describe_error(exc))
    return None


# ---------------------------------------------------------------------------
# 4. Partial supervision seed builder & strict self-verifier
# ---------------------------------------------------------------------------

def build_cloud_config_payload(organization: str, keybag_file: str | Path, magic: str | None = None) -> dict:
    """Build CloudConfigurationDetails.plist dict for no-erase iOS 16 supervision."""
    cfg = usb.cloud_configuration(organization, keybag_file, show_restore=False, magic=magic)
    # Explicitly assert mandatory flags so Setup Assistant never hangs
    cfg['IsSupervised'] = True
    cfg['AllowPairing'] = True
    cfg['CloudConfigurationUIComplete'] = True
    cfg['ConfigurationWasApplied'] = True
    cfg['PostSetupProfileWasInstalled'] = True
    cfg['OrganizationName'] = organization
    return cfg


def build_purplebuddy_payload() -> dict:
    """Build ManagedPreferencesDomain/mobile/com.apple.purplebuddy.plist skip flags."""
    return {
        'SetupDone': True,
        'SetupFinishedAllSteps': True,
    }


def _directory_chain(relpath: str) -> list[str]:
    """Return sorted parent directory paths including root '' for Manifest.mbdb."""
    dirs = ['']
    parts = [p for p in relpath.split('/') if p]
    for i in range(1, len(parts)):
        dirs.append('/'.join(parts[:i]))
    return dirs


def build_supervision_seed(
    seed_root: str | Path,
    udid: str,
    keybag_file: str | Path,
    organization: str = usb.ORG,
    include_purplebuddy: bool = True,
    device_keybag: bytes | None = None,
    magic: str | None = None,
    allow_synthetic_keybag: bool = True,
) -> dict:
    """Create a minimal synthetic MobileBackup2 (v2.4 / Manifest.mbdb) supervision seed.

    Contains ONLY:
      1. SysSharedContainerDomain-systemgroup.com.apple.configurationprofiles
         -> Library/ConfigurationProfiles/CloudConfigurationDetails.plist
      2. (Optional, default True) ManagedPreferencesDomain
         -> mobile/com.apple.purplebuddy.plist
      3. Manifest.mbdb, Status.plist (IsFullBackup=False, Version=2.4),
         Manifest.plist (IsEncrypted=False, SystemDomainsVersion=20.0, Version=9.1),
         Info.plist ({} - intentionally no Applications key).
    """
    if not udid or not str(udid).strip():
        raise LabError('UDID is required to build the partial supervision seed.')
    seed_root = Path(seed_root)
    dd = seed_root / str(udid)
    if dd.exists():
        shutil.rmtree(dd)
    dd.mkdir(parents=True, exist_ok=True)

    now_ts = int(time.time())
    cloud_cfg = build_cloud_config_payload(organization, keybag_file, magic=magic)
    cloud_bytes = plistlib.dumps(cloud_cfg, fmt=plistlib.FMT_XML)

    files_to_write: list[tuple[str, str, bytes]] = [
        (CONFIG_PROFILES_DOMAIN, CLOUD_CONFIG_RELPATH, cloud_bytes),
    ]
    if include_purplebuddy:
        pb_bytes = plistlib.dumps(build_purplebuddy_payload(), fmt=plistlib.FMT_XML)
        files_to_write.append((MANAGED_PREFS_DOMAIN, PURPLEBUDDY_RELPATH, pb_bytes))

    entries: list[MbdbEntry] = []
    seen_dirs: set[tuple[str, str]] = set()
    written_files: list[dict] = []

    for domain, relpath, content in files_to_write:
        for dpath in _directory_chain(relpath):
            if (domain, dpath) not in seen_dirs:
                seen_dirs.add((domain, dpath))
                entries.append(MbdbEntry(
                    domain=domain,
                    path=dpath,
                    mode=MODE_DIR,
                    data_hash=None,
                    file_len=0,
                    mtime=now_ts,
                    atime=now_ts,
                    ctime=now_ts,
                    flag=0,
                ))
        sha1_raw = hashlib.sha1(content).digest()
        entry = MbdbEntry(
            domain=domain,
            path=relpath,
            mode=MODE_FILE,
            data_hash=sha1_raw,
            file_len=len(content),
            mtime=now_ts,
            atime=now_ts,
            ctime=now_ts,
            flag=PROTECTION_CLASS_AFTER_FIRST_UNLOCK,
        )
        entries.append(entry)
        (dd / entry.file_id).write_bytes(content)
        written_files.append({
            'domain': domain,
            'path': relpath,
            'file_id': entry.file_id,
            'size': len(content),
            'sha1': sha1_raw.hex(),
        })

    mbdb_raw = encode_mbdb(entries)
    (dd / 'Manifest.mbdb').write_bytes(mbdb_raw)

    has_valid_dev_kb = bool(device_keybag and validate_keybag_tlv(device_keybag))
    if has_valid_dev_kb:
        kb_bytes = bytes(device_keybag)
        kb_source = 'device_safety_backup'
    elif allow_synthetic_keybag:
        kb_bytes = build_minimal_keybag()
        kb_source = 'minimal_tlv_fallback'
    else:
        raise LabError(
            'Could not extract and validate the real unencrypted BackupKeyBag from this iPhone\'s '
            'safety backup. Live mode refuses minimal_tlv_fallback; stopping before sending any restore.'
        )

    status_plist = {
        'BackupState': 'new',
        'Date': datetime(1970, 1, 1),
        'IsFullBackup': False,
        'SnapshotState': 'finished',
        'UUID': str(uuid4()).upper(),
        'Version': '2.4',
    }
    manifest_plist = {
        'BackupKeyBag': kb_bytes,
        'IsEncrypted': False,
        'Lockdown': {},
        'SystemDomainsVersion': '20.0',
        'Version': '9.1',
    }
    info_plist: dict[str, Any] = {}

    (dd / 'Status.plist').write_bytes(plistlib.dumps(status_plist, fmt=plistlib.FMT_BINARY))
    (dd / 'Manifest.plist').write_bytes(plistlib.dumps(manifest_plist, fmt=plistlib.FMT_BINARY))
    (dd / 'Info.plist').write_bytes(plistlib.dumps(info_plist, fmt=plistlib.FMT_XML))

    return {
        'seed_root': str(seed_root),
        'device_dir': str(dd),
        'udid': str(udid),
        'organization': organization,
        'include_purplebuddy': include_purplebuddy,
        'keybag_source': kb_source,
        'entries': len(entries),
        'files': written_files,
        'cloud_config_summary': usb.summarize_cloud(cloud_cfg),
    }


def verify_seed_backup(
    seed_root: str | Path,
    udid: str,
    keybag_file: str | Path,
    expected_org: str = usb.ORG,
) -> dict:
    """Strictly verify the generated partial backup seed BEFORE sending it to any iPhone."""
    dd = Path(seed_root) / str(udid)
    for name in ('Status.plist', 'Manifest.plist', 'Info.plist', 'Manifest.mbdb'):
        f = dd / name
        if not f.is_file() or f.stat().st_size == 0:
            raise LabError(f'Seed verification failed: {name} is missing or empty.')

    status = plistlib.loads((dd / 'Status.plist').read_bytes())
    if status.get('SnapshotState') != 'finished':
        raise LabError(f"Seed verification failed: Status.plist SnapshotState={status.get('SnapshotState')!r}")
    if status.get('IsFullBackup') is not False:
        raise LabError('Seed verification failed: IsFullBackup must be False for partial restore.')
    if str(status.get('Version')) != '2.4':
        raise LabError(f"Seed verification failed: unexpected Status.plist Version={status.get('Version')!r}")

    manifest = plistlib.loads((dd / 'Manifest.plist').read_bytes())
    if manifest.get('IsEncrypted') is not False:
        raise LabError('Seed verification failed: partial seed must be unencrypted.')
    if not validate_keybag_tlv(manifest.get('BackupKeyBag', b'')):
        raise LabError('Seed verification failed: Manifest.plist BackupKeyBag failed TLV check.')

    info = plistlib.loads((dd / 'Info.plist').read_bytes())
    if 'Applications' in info:
        raise LabError('Seed verification failed: Info.plist must NOT contain Applications key.')

    entries = parse_mbdb((dd / 'Manifest.mbdb').read_bytes())
    file_entries = [e for e in entries if not e.is_dir]
    if not file_entries:
        raise LabError('Seed verification failed: Manifest.mbdb contains no files.')

    cloud_found = False
    purplebuddy_found = False
    for e in file_entries:
        disk_file = dd / e.file_id
        if not disk_file.is_file():
            raise LabError(f'Seed verification failed: missing payload file {e.file_id} for {e.domain}/{e.path}')
        raw = disk_file.read_bytes()
        if len(raw) != e.file_len:
            raise LabError(f'Seed verification failed: size mismatch for {e.path}')
        if hashlib.sha1(raw).digest() != e.data_hash:
            raise LabError(f'Seed verification failed: SHA-1 mismatch for {e.path}')
        if e.domain == CONFIG_PROFILES_DOMAIN and e.path == CLOUD_CONFIG_RELPATH:
            cfg = plistlib.loads(raw)
            if cfg.get('IsSupervised') is not True:
                raise LabError('Seed verification failed: CloudConfigurationDetails IsSupervised is not True.')
            if cfg.get('OrganizationName') != expected_org:
                raise LabError(f"Seed verification failed: OrganizationName={cfg.get('OrganizationName')!r}")
            if cfg.get('CloudConfigurationUIComplete') is not True:
                raise LabError('Seed verification failed: CloudConfigurationUIComplete must be True.')
            if cfg.get('AllowPairing') is not True:
                raise LabError('Seed verification failed: AllowPairing must be True.')
            if usb._cert_matches(cfg, keybag_file) is not True:
                raise LabError('Seed verification failed: SupervisorHostCertificates does not match PC identity.')
            cloud_found = True
        if e.domain == MANAGED_PREFS_DOMAIN and e.path == PURPLEBUDDY_RELPATH:
            pb = plistlib.loads(raw)
            if pb.get('SetupDone') is True and pb.get('SetupFinishedAllSteps') is True:
                purplebuddy_found = True

    if not cloud_found:
        raise LabError('Seed verification failed: CloudConfigurationDetails.plist missing from Manifest.mbdb.')

    return {
        'verified': True,
        'entries': len(entries),
        'files': len(file_entries),
        'cloud_config_verified': cloud_found,
        'purplebuddy_verified': purplebuddy_found,
        'cert_verified': True,
    }


# ---------------------------------------------------------------------------
# 5. Profile & cloud-config inspection (distinguishing Case 1 vs Case 2)
# ---------------------------------------------------------------------------

_HEX_FP_RE = re.compile(r'^[0-9a-fA-F]{16,64}$')


def _is_valid_fingerprint(fp: Any) -> bool:
    return isinstance(fp, str) and bool(_HEX_FP_RE.fullmatch(fp.strip()))


def _extract_validated_cert_fingerprints(raw_certs: Any) -> tuple[bool, list[str], str]:
    """Strictly validate SupervisorHostCertificates entries as parseable DER X.509 certificates.

    Returns (ok, sha256_fingerprints, error_reason). Rejects missing, non-list, empty,
    non-bytes, empty-bytes, or unparseable certificate data.
    """
    if not isinstance(raw_certs, list) or len(raw_certs) == 0:
        return False, [], 'SupervisorHostCertificates is missing, not a list, or empty.'
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding

    fps: list[str] = []
    for idx, item in enumerate(raw_certs):
        if not isinstance(item, (bytes, bytearray, memoryview)):
            return (
                False,
                [],
                f'SupervisorHostCertificates[{idx}] is not raw certificate bytes ({type(item).__name__}).',
            )
        raw_bytes = bytes(item)
        if not raw_bytes:
            return False, [], f'SupervisorHostCertificates[{idx}] is empty.'
        try:
            cert = x509.load_der_x509_certificate(raw_bytes)
            der_bytes = cert.public_bytes(Encoding.DER)
        except Exception as exc:
            return (
                False,
                [],
                f'SupervisorHostCertificates[{idx}] is not a valid DER X.509 certificate ({type(exc).__name__}).',
            )
        fp = hashlib.sha256(der_bytes).hexdigest()
        if fp not in fps:
            fps.append(fp)
    if not fps:
        return False, [], 'SupervisorHostCertificates yielded no valid certificate fingerprints.'
    return True, fps, ''


def _cert_fingerprints(cfg: dict | None) -> list[str]:
    if not isinstance(cfg, dict):
        return []
    ok, fps, _ = _extract_validated_cert_fingerprints(cfg.get('SupervisorHostCertificates'))
    return fps if ok else []


def validate_cloud_configuration(
    cloud_cfg: Any,
    error: str = '',
    require_supervised: bool = False,
) -> tuple[bool, str]:
    """Verify get_cloud_configuration() returned usable cloud-configuration data.

    For Case 2 (require_supervised=True) — and whenever IsSupervised is True — strictly requires:
      - IsSupervised is strictly boolean True
      - OrganizationName is present, a string, and non-empty after strip()
      - SupervisorHostCertificates is a non-empty list of valid parseable DER X.509 certificates
    """
    if error:
        return False, f'get_cloud_configuration() failed: {error}'
    if cloud_cfg is None:
        return False, 'get_cloud_configuration() returned None (missing cloud configuration data).'
    if not isinstance(cloud_cfg, dict):
        return False, f'get_cloud_configuration() returned unusable non-dict ({type(cloud_cfg).__name__}).'
    if not cloud_cfg:
        return False, 'get_cloud_configuration() returned an empty dictionary.'
    is_sup = cloud_cfg.get('IsSupervised')
    if not isinstance(is_sup, bool):
        return False, f'get_cloud_configuration() IsSupervised must be a boolean (got {type(is_sup).__name__}).'
    if require_supervised and is_sup is not True:
        return False, f'get_cloud_configuration() IsSupervised must be strictly True for Case 2 (got {is_sup!r}).'
    if require_supervised or is_sup is True:
        org = cloud_cfg.get('OrganizationName')
        if not isinstance(org, str) or not org.strip():
            return False, 'get_cloud_configuration() OrganizationName is missing, non-string, or empty.'
        certs_ok, _, certs_err = _extract_validated_cert_fingerprints(cloud_cfg.get('SupervisorHostCertificates'))
        if not certs_ok:
            return False, f'get_cloud_configuration() {certs_err}'
    return True, ''


def validate_case2_before_cloud(
    before_cloud: Any,
    require_valid_flag: bool = True,
) -> tuple[bool, str, str | None, list[str]]:
    """Verify recorded Case 2 pre-write supervision metadata (org + valid cert fingerprints)."""
    if not isinstance(before_cloud, dict):
        return False, 'Missing before_cloud supervision metadata dictionary.', None, []
    if require_valid_flag and before_cloud.get('valid') is not True:
        reason = before_cloud.get('error') or 'before_cloud.valid is not True'
        return False, f'Invalid before_cloud metadata ({reason}).', None, []
    if not require_valid_flag and 'valid' in before_cloud and before_cloud.get('valid') is not True:
        reason = before_cloud.get('error') or 'before_cloud.valid is not True'
        return False, f'Invalid before_cloud metadata ({reason}).', None, []
    if before_cloud.get('IsSupervised') is not True:
        return False, 'before_cloud IsSupervised must be strictly True for Case 2.', None, []
    org = before_cloud.get('OrganizationName')
    if not isinstance(org, str) or not org.strip():
        return False, 'before_cloud OrganizationName is missing or empty for Case 2.', None, []
    prev_org = before_cloud.get('previous_org')
    if prev_org is not None and (not isinstance(prev_org, str) or prev_org.strip() != org.strip()):
        return False, 'before_cloud previous_org does not match OrganizationName.', None, []

    raw_prev_fps = before_cloud.get('previous_cert_fingerprints')
    raw_cert_fps = before_cloud.get('cert_fingerprints')
    if raw_prev_fps is not None:
        if not isinstance(raw_prev_fps, list) or not raw_prev_fps or not all(_is_valid_fingerprint(x) for x in raw_prev_fps):
            return False, 'before_cloud previous_cert_fingerprints is empty or contains invalid fingerprints.', None, []
        fps = [x.strip().lower() for x in raw_prev_fps]
        if raw_cert_fps is not None:
            if not isinstance(raw_cert_fps, list) or [str(x).strip().lower() for x in raw_cert_fps] != fps:
                return False, 'before_cloud cert_fingerprints does not match previous_cert_fingerprints.', None, []
    else:
        if not isinstance(raw_cert_fps, list) or not raw_cert_fps or not all(_is_valid_fingerprint(x) for x in raw_cert_fps):
            return False, 'before_cloud cert_fingerprints is missing, empty, or contains invalid fingerprints.', None, []
        fps = [x.strip().lower() for x in raw_cert_fps]

    return True, '', org.strip(), fps


def _invalid_profile_summary(reason: str) -> dict:
    return {
        'valid': False,
        'error': reason,
        'count': None,
        'profiles': [],
        'non_kg_profiles': [],
        'mdm_profiles': [],
        'non_kg_mdm_profiles': [],
        'locked_profiles': [],
        'blocks_host_pairing': False,
        'forces_encrypted_backup': False,
        'tech_lockdown_detected': False,
    }


def inspect_installed_profiles(profile_list: Any, error: str = '') -> dict:
    """Analyze MobileConfigService.get_profile_list() output; fail closed on missing/unusable data."""
    if error:
        return _invalid_profile_summary(f'get_profile_list() failed: {error}')
    if profile_list is None:
        return _invalid_profile_summary('get_profile_list() returned None (failed or unavailable).')
    if not isinstance(profile_list, dict):
        return _invalid_profile_summary(f'get_profile_list() returned unusable non-dict ({type(profile_list).__name__}).')
    if 'Status' in profile_list and profile_list.get('Status') != 'Acknowledged':
        return _invalid_profile_summary(
            f"get_profile_list() returned non-Acknowledged status ({profile_list.get('Status')!r})."
        )
    has_meta_key = 'ProfileMetadata' in profile_list
    has_ordered_key = 'OrderedIdentifiers' in profile_list
    if not has_meta_key and not has_ordered_key:
        return _invalid_profile_summary(
            'get_profile_list() returned unusable data (missing both ProfileMetadata and OrderedIdentifiers).'
        )
    raw_meta = profile_list.get('ProfileMetadata') if has_meta_key else {}
    raw_ordered = profile_list.get('OrderedIdentifiers') if has_ordered_key else None
    if not isinstance(raw_meta, dict):
        return _invalid_profile_summary('get_profile_list() ProfileMetadata is not a dictionary.')
    if raw_ordered is not None and not isinstance(raw_ordered, list):
        return _invalid_profile_summary('get_profile_list() OrderedIdentifiers is not a list.')

    ordered: list[str] = []
    if raw_ordered is not None:
        for ident in raw_ordered:
            if not isinstance(ident, str) or not ident:
                return _invalid_profile_summary('get_profile_list() OrderedIdentifiers contains an invalid identifier.')
            if ident not in raw_meta:
                return _invalid_profile_summary(
                    f'get_profile_list() is incomplete: identifier {ident!r} is missing from ProfileMetadata.'
                )
            ordered.append(ident)
    for ident in raw_meta.keys():
        if ident not in ordered:
            ordered.append(ident)

    profiles = []
    non_kg_profiles = []
    mdm_profiles = []
    non_kg_mdm_profiles = []
    locked_profiles = []
    blocks_host_pairing = False
    forces_encrypted_backup = False
    tech_lockdown_detected = False

    for ident in ordered:
        m = raw_meta.get(ident)
        if not isinstance(m, dict):
            return _invalid_profile_summary(
                f'get_profile_list() metadata for {ident!r} is not a dictionary.'
            )
        display = str(m.get('PayloadDisplayName') or '')
        org = str(m.get('PayloadOrganization') or '')
        removal_disallowed = bool(m.get('PayloadRemovalDisallowed', False))
        has_removal_passcode = bool(m.get('HasRemovalPasscode', False))
        raw_payloads = m.get('PayloadContent')
        if raw_payloads is not None and not isinstance(raw_payloads, list):
            return _invalid_profile_summary(
                f'get_profile_list() PayloadContent for {ident!r} is not a list.'
            )
        payloads = raw_payloads or []
        has_mdm = str(m.get('PayloadType') or '').strip().lower() == 'com.apple.mdm'
        for item in payloads:
            if not isinstance(item, dict):
                return _invalid_profile_summary(
                    f'get_profile_list() PayloadContent entry in {ident!r} is not a dictionary.'
                )
            ptype = str(item.get('PayloadType') or '').strip().lower()
            if ptype == 'com.apple.mdm':
                has_mdm = True
            if item.get('allowHostPairing') is False:
                blocks_host_pairing = True
            if item.get('forceEncryptedBackup') is True:
                forces_encrypted_backup = True
        hay = f'{ident} {display} {org}'.lower()
        is_kg = 'kosherguard' in hay
        is_tl = ('techlockdown' in hay) or ('tech lockdown' in hay)
        if is_tl:
            tech_lockdown_detected = True
        entry = {
            'identifier': ident,
            'display_name': display,
            'organization': org,
            'removal_disallowed': removal_disallowed,
            'has_removal_passcode': has_removal_passcode,
            'has_mdm': has_mdm,
            'is_kosherguard': is_kg,
            'is_tech_lockdown': is_tl,
        }
        profiles.append(entry)
        if not is_kg:
            non_kg_profiles.append(entry)
        if has_mdm:
            mdm_profiles.append(entry)
            if not is_kg:
                non_kg_mdm_profiles.append(entry)
        if removal_disallowed or has_removal_passcode:
            locked_profiles.append(entry)

    return {
        'valid': True,
        'error': '',
        'count': len(profiles),
        'profiles': profiles,
        'non_kg_profiles': non_kg_profiles,
        'mdm_profiles': mdm_profiles,
        'non_kg_mdm_profiles': non_kg_mdm_profiles,
        'locked_profiles': locked_profiles,
        'blocks_host_pairing': blocks_host_pairing,
        'forces_encrypted_backup': forces_encrypted_backup,
        'tech_lockdown_detected': tech_lockdown_detected,
    }


def classify_case(
    supervised: bool | None,
    cloud_cfg: dict | None,
    cert_matches_pc: bool | None,
    profile_summary: dict | None = None,
) -> dict:
    """Explicitly classify the connected device into Case 1, Case 2, Already-KG, or Unknown."""
    if supervised is None:
        return {
            'case': CASE_UNKNOWN,
            'title': 'Unknown supervision status (BLOCKED)',
            'existing_org': None,
            'confirm_phrase': None,
            'summary': 'Could not confirm whether this iPhone is supervised. LAB refuses to proceed.',
        }
    if supervised is False:
        return {
            'case': CASE_1_UNSUPERVISED,
            'title': 'Case 1: Supervise UNSUPERVISED iPhone (no erase)',
            'existing_org': None,
            'confirm_phrase': PHRASE_CASE_1,
            'summary': (
                'Phone is currently UNSUPERVISED. Case 1 writes KosherGuard '
                'CloudConfigurationDetails.plist (with this PC supervision cert) via '
                'partial MobileBackup2 restore without erasing user data.'
            ),
        }
    existing_org = (cloud_cfg or {}).get('OrganizationName') if isinstance(cloud_cfg, dict) else None
    if existing_org == usb.ORG and cert_matches_pc is True:
        return {
            'case': CASE_ALREADY_KG,
            'title': 'Already supervised by KosherGuard on THIS PC',
            'existing_org': existing_org,
            'confirm_phrase': PHRASE_CASE_2,
            'summary': (
                'This iPhone is already supervised by KosherGuard and already trusts '
                'this PC supervision certificate. No replacement is needed.'
            ),
        }
    org_label = existing_org or 'Unknown existing organization'
    tl_hint = (
        ' (Tech Lockdown detected)'
        if (
            (existing_org and 'tech' in str(existing_org).lower() and 'lockdown' in str(existing_org).lower())
            or bool((profile_summary or {}).get('tech_lockdown_detected'))
        )
        else ''
    )
    return {
        'case': CASE_2_REPLACE_EXISTING,
        'title': f'Case 2: Replace EXISTING supervision ({org_label}{tl_hint}) with KosherGuard (no erase)',
        'existing_org': existing_org,
        'confirm_phrase': PHRASE_CASE_2,
        'summary': (
            f'Phone is ALREADY supervised by "{org_label}"{tl_hint}. Case 2 attempts to '
            'overwrite CloudConfigurationDetails.plist (OrganizationName + SupervisorHostCertificates) '
            'without erasing. Existing Tech Lockdown/third-party .mobileconfig or MDM profiles are '
            'NOT automatically removed by this step.'
        ),
    }


def evaluate_preflight(
    info: dict,
    pf: dict,
    cloud_cfg: Any,
    profile_list: Any,
    find_my_enabled: bool | None,
    battery_pct: int | None,
    battery_charging: bool | None,
    cert_matches_pc: bool | None,
    cloud_cfg_error: str = '',
    profile_list_error: str = '',
    device_model_check: dict | None = None,
) -> dict:
    """Pure preflight analyzer returning structured blockers, warnings, and Case 1 vs Case 2 plan."""
    version_check = check_ios_version(info.get('ios'))
    model_check = device_model_check if device_model_check is not None else check_device_model_from_info(info)
    prof_summary = inspect_installed_profiles(profile_list, error=profile_list_error)
    is_supervised_device = info.get('supervised') is True
    cloud_valid, cloud_invalid_reason = validate_cloud_configuration(
        cloud_cfg, error=cloud_cfg_error, require_supervised=is_supervised_device
    )
    case_info = classify_case(info.get('supervised'), cloud_cfg if cloud_valid else None, cert_matches_pc, prof_summary)

    blockers: list[str] = []
    warnings: list[str] = []

    if case_info['case'] == CASE_UNKNOWN:
        blockers.append('Supervision status could not be confirmed. Stop and inspect the phone first.')

    if not model_check['ok']:
        blockers.append(model_check['message'])

    if not version_check['ok']:
        blockers.append(version_check['message'])

    if find_my_enabled is True:
        blockers.append(
            'Find My iPhone is ON. Turn it OFF (Settings > [Your Name] > Find My > Find My iPhone) '
            'before running no-erase supervision — iOS MobileBackup2 blocks restores while Find My is enabled.'
        )
    elif find_my_enabled is None:
        warnings.append(
            'Could not read Find My iPhone status over USB; you must manually confirm Find My iPhone is OFF.'
        )

    if pf.get('encrypted') is True:
        extra = (
            ' An installed profile appears to enforce encrypted backups (forceEncryptedBackup=True); '
            'remove that profile first.'
            if prof_summary['forces_encrypted_backup']
            else ' Turn off "Encrypt local backup" in Apple Devices / iTunes before proceeding.'
        )
        blockers.append('Local backup encryption (WillEncrypt) is ON.' + extra)
    elif prof_summary['forces_encrypted_backup']:
        blockers.append(
            'An installed restriction profile sets forceEncryptedBackup=True, which blocks unencrypted partial restores.'
        )

    if battery_pct is not None:
        min_req = MIN_BATTERY_CHARGING if battery_charging else MIN_BATTERY_UNPLUGGED
        if battery_pct < min_req:
            blockers.append(
                f'Battery is too low ({battery_pct}%, charging={bool(battery_charging)}). '
                f'Need at least {MIN_BATTERY_UNPLUGGED}% (or {MIN_BATTERY_CHARGING}% while charging).'
            )
    else:
        warnings.append('Could not read battery level; ensure the iPhone is above 50% and stays plugged in.')

    if pf.get('space') == 'block':
        blockers.append(pf.get('space_msg') or 'Not enough free PC disk space for a full verified safety backup.')
    elif pf.get('space') == 'unknown':
        warnings.append(pf.get('space_msg') or 'Could not verify exact iPhone used storage; ensure ample PC disk space.')

    # Case 2 (and any already-supervised device) strict fail-closed & MDM checks
    if case_info['case'] in (CASE_2_REPLACE_EXISTING, CASE_ALREADY_KG):
        if not cloud_valid:
            blockers.append(
                f'Case 2 BLOCKED (fail closed): Could not read usable cloud configuration from '
                f'get_cloud_configuration() ({cloud_invalid_reason}). Refusing live mode until '
                'existing supervision metadata can be verified.'
            )
        elif cloud_cfg.get('IsSupervised') is not True:
            blockers.append(
                'Case 2 BLOCKED (fail closed): Device reports supervised over lockdown, but '
                'get_cloud_configuration() returned IsSupervised != True. Refusing live mode.'
            )
        if not prof_summary['valid']:
            blockers.append(
                f'Case 2 BLOCKED (fail closed): Could not read usable installed profile list from '
                f'get_profile_list() ({prof_summary["error"]}). Failed profile scans are NEVER '
                'interpreted as zero installed profiles; refusing live mode.'
            )

        cfg_source = cloud_cfg.get('ConfigurationSource') if cloud_valid else None
        if cfg_source == 1:
            blockers.append(
                'Case 2 BLOCKED: Device reports ConfigurationSource=1 (Apple Business Manager / ADE / DEP). '
                'Partial backup supervision replacement is not supported on ADE/DEP devices.'
            )
        if cloud_valid and cloud_cfg.get('AllowPairing') is False:
            blockers.append(
                'Case 2 BLOCKED: Existing supervision sets AllowPairing=False. Because MobileBackup2 '
                'restore resets pairing, re-pairing this PC afterward could be blocked.'
            )
        if prof_summary['valid'] and prof_summary['blocks_host_pairing']:
            blockers.append(
                'Case 2 BLOCKED: An installed restriction profile sets allowHostPairing=False, which '
                'can block USB re-pairing after restore.'
            )
        if prof_summary['valid'] and prof_summary['non_kg_mdm_profiles']:
            names = ', '.join(
                f"{p['display_name'] or p['identifier']}" + (f" ({p['organization']})" if p['organization'] else '')
                for p in prof_summary['non_kg_mdm_profiles']
            )
            blockers.append(
                f'Case 2 BLOCKED: A non-KosherGuard MDM payload is still installed ({names}). '
                'iOS only allows one MDM payload per device, and this LAB does NOT silently remove profiles. '
                'The old MDM must be removed through its existing management provider first, then re-run preflight.'
            )
        if prof_summary['valid'] and prof_summary['non_kg_profiles']:
            non_mdm_other = [p for p in prof_summary['non_kg_profiles'] if not p['has_mdm']]
            if non_mdm_other:
                names = ', '.join(p['display_name'] or p['identifier'] for p in non_mdm_other)
                warnings.append(
                    f'Case 2 warning: {len(non_mdm_other)} non-KosherGuard non-MDM profile(s) '
                    f'installed ({names}). Overwriting CloudConfigurationDetails.plist will NOT remove them.'
                )
        if case_info['case'] == CASE_2_REPLACE_EXISTING:
            warnings.append(
                'Case 2 is UNVERIFIED on physical iOS 16.7.16 hardware: iOS may refuse, ignore, or '
                'partially apply overwriting an already-supervised CloudConfigurationDetails.plist.'
            )
    elif case_info['case'] == CASE_1_UNSUPERVISED:
        if not prof_summary['valid']:
            warnings.append(
                f'Profile scan was unreadable ({prof_summary["error"]}); NOT assuming zero installed profiles.'
            )
        if cloud_cfg_error:
            warnings.append(f'Could not read cloud configuration ({cloud_cfg_error}).')
        warnings.append(
            'Case 1 is UNVERIFIED on physical iOS 16.7.16 hardware until tested on a real iPhone 8. '
            'A full verified local safety backup with a real extracted device BackupKeyBag is mandatory before writing the partial seed.'
        )

    recorded_org = (
        cloud_cfg.get('OrganizationName').strip()
        if (cloud_valid and isinstance(cloud_cfg.get('OrganizationName'), str) and cloud_cfg.get('OrganizationName').strip())
        else None
    )
    recorded_fps = _cert_fingerprints(cloud_cfg) if cloud_valid else []
    before_cloud = {
        'valid': cloud_valid,
        'error': cloud_invalid_reason,
        'IsSupervised': cloud_cfg.get('IsSupervised') if cloud_valid else None,
        'OrganizationName': recorded_org,
        'previous_org': recorded_org if (cloud_valid and is_supervised_device) else None,
        'ConfigurationSource': cloud_cfg.get('ConfigurationSource') if cloud_valid else None,
        'AllowPairing': cloud_cfg.get('AllowPairing') if cloud_valid else None,
        'IsMDMUnremovable': cloud_cfg.get('IsMDMUnremovable') if cloud_valid else None,
        'cert_fingerprints': list(recorded_fps),
        'previous_cert_fingerprints': list(recorded_fps) if (cloud_valid and is_supervised_device) else [],
        'cert_matches_this_pc': cert_matches_pc if cloud_valid else None,
    }

    return {
        'can_proceed': len(blockers) == 0,
        'case': case_info['case'],
        'case_info': case_info,
        'device_model': model_check,
        'ios': version_check,
        'find_my_enabled': find_my_enabled,
        'encrypted': bool(pf.get('encrypted', False)),
        'battery_pct': battery_pct,
        'battery_charging': battery_charging,
        'space': pf.get('space'),
        'space_msg': pf.get('space_msg', ''),
        'existing_backups': pf.get('backups', []),
        'before_cloud': before_cloud,
        'profiles': prof_summary,
        'blockers': blockers,
        'warnings': warnings,
    }


async def run_lab_preflight(dev, info: dict) -> dict:
    """Read-only USB preflight for the Experimental No-Erase LAB (zero device writes)."""
    from pymobiledevice3.services.mobile_config import MobileConfigService

    pf = info.get('pf') or await dev.preflight()
    find_my: bool | None = None
    try:
        v = await dev.client.get_value(domain='com.apple.fmip', key='IsAssociated')
        if isinstance(v, bool):
            find_my = v
    except Exception as exc:
        usb.log('lab preflight: fmip IsAssociated not readable: ' + usb.describe_error(exc))

    battery_pct: int | None = None
    battery_charging: bool | None = None
    try:
        batt = await dev.client.get_value(domain='com.apple.mobile.battery')
        if isinstance(batt, dict):
            cap = batt.get('BatteryCurrentCapacity')
            if isinstance(cap, (int, float)):
                battery_pct = int(cap)
            if 'ExternalConnected' in batt or 'BatteryIsCharging' in batt:
                battery_charging = bool(batt.get('BatteryIsCharging') or batt.get('ExternalConnected'))
    except Exception as exc:
        usb.log('lab preflight: battery not readable: ' + usb.describe_error(exc))

    cloud_cfg = None
    profile_list = None
    cloud_cfg_error = ''
    profile_list_error = ''
    try:
        async with MobileConfigService(dev.client) as mc:
            try:
                cloud_cfg = await mc.get_cloud_configuration()
            except Exception as exc:
                cloud_cfg_error = usb._redact(usb.describe_error(exc))
                usb.log('lab preflight: get_cloud_configuration failed: ' + cloud_cfg_error)
            try:
                profile_list = await mc.get_profile_list()
            except Exception as exc:
                profile_list_error = usb._redact(usb.describe_error(exc))
                usb.log('lab preflight: get_profile_list failed: ' + profile_list_error)
    except Exception as exc:
        svc_err = 'MobileConfigService unavailable: ' + usb._redact(usb.describe_error(exc))
        cloud_cfg_error = svc_err
        profile_list_error = svc_err
        usb.log('lab preflight: ' + svc_err)

    cert_matches: bool | None = None
    id_path = usb.identity_path()
    if isinstance(cloud_cfg, dict) and id_path.exists():
        cert_matches = usb._cert_matches(cloud_cfg, id_path)

    model_check = check_device_model_from_info(info, dev=dev)
    return evaluate_preflight(
        info=info,
        pf=pf,
        cloud_cfg=cloud_cfg,
        profile_list=profile_list,
        find_my_enabled=find_my,
        battery_pct=battery_pct,
        battery_charging=battery_charging,
        cert_matches_pc=cert_matches,
        cloud_cfg_error=cloud_cfg_error,
        profile_list_error=profile_list_error,
        device_model_check=model_check,
    )


# ---------------------------------------------------------------------------
# 6. Safe MobileBackup2 partial restore + restart + post-restore verification
# ---------------------------------------------------------------------------

def partial_restore_options(udid: str) -> dict:
    """Explicit MobileBackup2 options for non-destructive iOS 16 partial supervision restore."""
    return {
        'system': True,      # RestoreSystemFiles = True (writes SysSharedContainerDomain)
        'reboot': False,     # RestoreShouldReboot = False (clean DL completion, then explicit restart)
        'copy': False,       # RestoreDontCopyBackup = True
        'settings': True,    # RestorePreserveSettings = True (preserve device settings)
        'remove': False,     # RemoveItemsNotRestored = False (NEVER remove existing user data/apps)
        'password': '',      # Unencrypted synthetic seed
        'source': str(udid),
        'skip_apps': True,   # Never queue App Store app reinstalls
    }


async def apply_partial_seed(dev, seed_root: str | Path, udid: str, progress: Callable) -> dict:
    """Send ONLY the verified synthetic supervision seed over MobileBackup2, then restart."""
    from pymobiledevice3.services.mobilebackup2 import Mobilebackup2Service
    from pymobiledevice3.services.diagnostics import DiagnosticsService
    from pymobiledevice3.usbmux import wait_for_device_detach

    opts = partial_restore_options(udid)
    usb.log(f'lab: applying partial supervision seed udid={udid} opts={opts}')
    progress('Applying partial supervision seed (no erase, keeping apps & data)...', 0)

    async with Mobilebackup2Service(dev.client) as mb:
        sig = inspect.signature(mb.restore)
        call_kwargs = dict(opts)
        call_kwargs['backup_directory'] = str(seed_root)
        call_kwargs['progress_callback'] = usb._pct_reporter(progress, 'Applying partial supervision seed...')
        if 'skip_apps' not in sig.parameters:
            call_kwargs.pop('skip_apps', None)
        await mb.restore(**call_kwargs)

    progress('Partial seed accepted. Restarting the iPhone cleanly...')
    restarted = False
    try:
        async with DiagnosticsService(dev.client) as diag:
            await diag.restart()
        restarted = True
    except Exception as exc:
        usb.log('lab: DiagnosticsService.restart failed (manual reboot may be needed): ' + usb.describe_error(exc))

    await dev.close()
    if restarted:
        progress(
            'iPhone is restarting. On iPhone 8: press Home to upgrade if prompted, enter passcode, '
            'and tap "Trust This Computer?" once.'
        )
        try:
            await wait_for_device_detach(dev.serial, timeout=90)
        except Exception:
            pass
        await asyncio.sleep(usb.RESTORE_SETTLE)
    else:
        progress(
            'Partial seed sent, but automatic restart did not run. Please restart the iPhone manually, '
            'unlock it, and tap "Trust This Computer?" once.'
        )

    await dev.reconnect_verified(progress, timeout=LAB_RECONNECT_TIMEOUT)
    return {'restored': True, 'restarted': restarted, 'options': opts}


async def verify_post_restore(
    dev,
    key_path: str | Path,
    case: str,
    before_cloud: dict | None,
    expected_org: str = usb.ORG,
) -> dict:
    """Strictly verify supervision outcome after partial restore & restart.

    For Case 2 (replacing existing supervision), requires ALL FOUR proofs:
      1. IsSupervised == True
      2. OrganizationName == 'KosherGuard' (replaced previous org)
      3. This PC's KosherGuard cert is present AND previous cert fingerprints are gone
      4. Live MobileConfigService.escalate(kosherguard_key) succeeds
    """
    from pymobiledevice3.services.mobile_config import MobileConfigService

    lockdown_supervised = await dev._is_supervised()
    after_cfg = None
    after_profiles = None
    after_profiles_error = ''
    escalate_ok = False
    escalate_error = ''

    async with MobileConfigService(dev.client) as mc:
        try:
            after_cfg = await mc.get_cloud_configuration()
        except Exception as exc:
            usb.log('lab verify: get_cloud_configuration failed: ' + usb.describe_error(exc))
        try:
            after_profiles = await mc.get_profile_list()
        except Exception as exc:
            after_profiles_error = usb._redact(usb.describe_error(exc))
            usb.log('lab verify: get_profile_list failed: ' + after_profiles_error)
        try:
            await mc.escalate(key_path)
            escalate_ok = True
        except Exception as exc:
            escalate_error = usb._redact(usb.describe_error(exc))
            usb.log('lab verify: escalate failed: ' + escalate_error)

    after_is_sup = isinstance(after_cfg, dict) and after_cfg.get('IsSupervised') is True
    after_org = after_cfg.get('OrganizationName') if isinstance(after_cfg, dict) else None
    cert_matches = usb._cert_matches(after_cfg, key_path) if isinstance(after_cfg, dict) else False
    after_certs_ok, after_fps, after_certs_err = (
        _extract_validated_cert_fingerprints(after_cfg.get('SupervisorHostCertificates'))
        if isinstance(after_cfg, dict)
        else (False, [], 'Missing post-restore cloud configuration.')
    )
    prof_summary = inspect_installed_profiles(after_profiles, error=after_profiles_error)

    org_is_kg = after_org == expected_org
    checks = {
        'lockdown_supervised': bool(lockdown_supervised),
        'cloud_is_supervised': bool(after_is_sup),
        'organization_is_kosherguard': bool(org_is_kg),
        'cert_matches_this_pc': bool(cert_matches),
        'escalate_accepted': bool(escalate_ok),
        'escalate_error': escalate_error,
    }

    if case == CASE_2_REPLACE_EXISTING:
        bc_ok, bc_err, before_org, before_fps = validate_case2_before_cloud(before_cloud, require_valid_flag=False)
        previous_org_recorded = bool(before_org)
        previous_certs_recorded = bool(bc_ok and before_fps)
        lingering_old_certs: list[str] = []
        previous_certs_error = ''
        if not previous_certs_recorded:
            old_certs_removed = False
            previous_certs_error = (
                'Cannot verify old certificates were removed because no valid original '
                f'SupervisorHostCertificates fingerprints were recorded before restore ({bc_err}).'
            )
        elif not after_certs_ok:
            old_certs_removed = False
            previous_certs_error = f'Post-restore SupervisorHostCertificates invalid/unreadable ({after_certs_err}).'
        else:
            if not (before_cloud or {}).get('cert_matches_this_pc'):
                lingering_old_certs = [fp for fp in before_fps if fp in after_fps]
            old_certs_removed = len(lingering_old_certs) == 0

        checks['previous_org'] = before_org
        checks['previous_org_recorded'] = previous_org_recorded
        checks['previous_certs_recorded'] = previous_certs_recorded
        checks['previous_cert_fingerprints'] = list(before_fps)
        checks['previous_org_replaced'] = bool(
            previous_org_recorded
            and org_is_kg
            and (before_org != expected_org or not (before_cloud or {}).get('cert_matches_this_pc'))
        )
        checks['previous_certs_removed'] = bool(old_certs_removed)
        checks['lingering_old_certs'] = lingering_old_certs
        if previous_certs_error:
            checks['previous_certs_error'] = previous_certs_error

        all_ok = (
            after_is_sup
            and org_is_kg
            and bool(cert_matches)
            and escalate_ok
            and previous_org_recorded
            and previous_certs_recorded
            and after_certs_ok
            and old_certs_removed
        )
        if all_ok:
            verdict = 'verified_replaced'
        elif after_is_sup and (org_is_kg or bool(cert_matches)):
            verdict = 'partial_or_unconfirmed'
        else:
            verdict = 'not_applied'
    else:
        all_ok = after_is_sup and org_is_kg and bool(cert_matches) and escalate_ok
        if all_ok:
            verdict = 'verified_supervised'
        elif after_is_sup or bool(lockdown_supervised):
            verdict = 'partial_or_unconfirmed'
        else:
            verdict = 'not_applied'

    return {
        'verdict': verdict,
        'verified': all_ok,
        'checks': checks,
        'after_cloud': {
            'IsSupervised': after_cfg.get('IsSupervised') if isinstance(after_cfg, dict) else None,
            'OrganizationName': after_org,
            'ConfigurationSource': after_cfg.get('ConfigurationSource') if isinstance(after_cfg, dict) else None,
            'AllowPairing': after_cfg.get('AllowPairing') if isinstance(after_cfg, dict) else None,
            'cert_fingerprints': after_fps,
            'cert_matches_this_pc': bool(cert_matches),
        },
        'remaining_profiles': prof_summary,
    }


# ---------------------------------------------------------------------------
# 7. Recovery procedures & safety-backup verification
# ---------------------------------------------------------------------------

def build_recovery_guide(state: dict | None = None, error_text: str = '') -> list[str]:
    """Return concrete, phase-aware recovery steps for the user."""
    st = state or {}
    phase = st.get('phase') or 'idle'
    case = st.get('case') or ''
    bdir = st.get('safety_backup_dir') or '(not created yet)'
    steps = [
        f'Safety backup location: {bdir}',
        'NEVER tap "Erase and Start Over" on the iPhone if a setup or partial-restore screen appears.',
    ]
    if phase in ('idle', 'preflight_ok', 'backing_up', 'backup_verified', 'seed_ready'):
        steps.append('No changes were sent to the iPhone before stopping. Your phone data is untouched.')
    if '208' in error_text or 'find my' in error_text.lower():
        steps.append('Error 208 / Find My: Turn OFF Find My iPhone in Settings > [Your Name] > Find My, then retry.')
    if '207' in error_text or 'encrypt' in error_text.lower():
        steps.append('Encrypted backup: Turn OFF "Encrypt local backup" in Apple Devices / iTunes (or remove the profile enforcing it).')
    if phase in ('restoring_seed', 'restarting', 'waiting_reconnect', 'verifying', 'failed'):
        steps.extend([
            'If iPhone 8 shows "Press Home to Upgrade": press Home, enter passcode, and wait for Home screen.',
            'If iPhone shows "Restore Completed" or Setup screens: tap Continue (do NOT restore from iCloud and do NOT erase).',
            'If PC cannot reconnect: unplug/replug USB, unlock the iPhone, and tap "Trust This Computer?" once.',
            'If anything on the phone looks wrong, use "Recovery: Restore Full Safety Backup" in this LAB screen with your verified backup above.',
        ])
    if case == CASE_2_REPLACE_EXISTING:
        steps.append(
            'Case 2 note: If iOS ignored the supervision overwrite or Tech Lockdown profiles remain locked, '
            'disconnect/remove profiles in Tech Lockdown first, or use Build 24 normal setup if you decide to erase.'
        )
    steps.append('When completely done (whether LAB succeeded or stopped), turn Find My iPhone back ON in Settings.')
    return steps


def verify_saved_safety_backup(backup_dir: str | Path, udid: str | None = None, password: str = '') -> dict:
    """Re-verify an existing local safety backup (every file & Manifest.db)."""
    return usb.verify_backup(Path(backup_dir), udid=udid, password=password)


async def restore_safety_backup_recovery(
    dev,
    info: dict,
    backup_dir: str | Path,
    confirm_phrase: str,
    progress: Callable,
    password: str = '',
) -> dict:
    """Guarded recovery procedure: re-verify safety backup, then restore it to the same iPhone."""
    if (confirm_phrase or '').strip() != PHRASE_RESTORE_SAFETY:
        raise LabError(f'Type {PHRASE_RESTORE_SAFETY!r} exactly to start safety backup recovery. Nothing changed.')
    fresh = await dev.find()
    if fresh.get('serial') != info.get('serial'):
        raise LabError('Connected iPhone changed. Safety backup recovery cancelled.')
    progress('Verifying saved safety backup before recovery restore...')
    verified = await asyncio.to_thread(usb.verify_backup, Path(backup_dir), info.get('serial'), password)
    stats = await dev.restore_from_pc(backup_dir, progress, password=password)
    return {
        'lab_recovery': True,
        'backup_dir': str(backup_dir),
        'verified': verified,
        'restore_stats': stats,
        'notes': [
            f'Safety backup verified ({verified["files"]} files, {usb.human(verified["size"])}) and restored.',
            'Turn Find My iPhone back ON once the phone finishes restarting.',
        ],
    }


# ---------------------------------------------------------------------------
# 8. Main Experimental LAB runner (Dry-Run + Live Case 1 / Case 2)
# ---------------------------------------------------------------------------

async def run_no_erase_lab(
    dev,
    info: dict,
    opts: dict,
    progress: Callable,
    step_cb: Callable | None = None,
    preflight_override: dict | None = None,
    apply_seed_fn: Callable | None = None,
    verify_post_fn: Callable | None = None,
) -> dict:
    """Run the Experimental No-Erase Supervision LAB (Case 1 or Case 2).

    opts:
      - dry_run (bool): If True, runs preflight + builds & verifies synthetic seed on disk
                        with ZERO writes to the iPhone and ZERO backup/restore calls.
      - consent_checked (bool): Required when dry_run=False.
      - find_my_manual_confirmed (bool): Required if Find My could not be read over USB.
      - confirm_phrase (str): Must equal 'LAB CASE 1' (Case 1) or 'LAB CASE 2' (Case 2).
      - include_purplebuddy (bool, default True): Include com.apple.purplebuddy.plist.
      - reuse_backup_dir (str | None): Optional verified safety backup dir to re-verify & reuse.
      - backup_password (str): Optional password only if reusing/verifying an encrypted backup.
      - allow_already_kg (bool): If True, permits re-running on already-KosherGuard phone.
    """
    dry_run = bool(opts.get('dry_run', False))
    include_pb = bool(opts.get('include_purplebuddy', True))
    udid = info.get('serial') or (info.get('pf') or {}).get('udid') or ''
    if not udid:
        raise LabError('Missing device UDID/serial. Reconnect the iPhone and check again.')

    progress('Running Experimental LAB preflight checks (read-only)...')
    if step_cb:
        step_cb(0)
    pf_report = preflight_override if preflight_override is not None else await run_lab_preflight(dev, info)
    case = pf_report['case']
    case_info = pf_report['case_info']

    if dry_run:
        progress('Dry-run: building and self-verifying partial supervision seed on this PC (phone untouched)...')
        key_path = usb.get_identity()
        with tempfile.TemporaryDirectory(prefix='kg-lab-dryrun-') as td:
            seed_meta = build_supervision_seed(
                td, udid, key_path,
                organization=usb.ORG,
                include_purplebuddy=include_pb,
            )
            seed_check = verify_seed_backup(td, udid, key_path, expected_org=usb.ORG)
        return {
            'no_erase_lab': True,
            'dry_run': True,
            'case': case,
            'case_title': case_info['title'],
            'can_proceed': pf_report['can_proceed'],
            'preflight': pf_report,
            'seed_meta': seed_meta,
            'seed_check': seed_check,
            'restore_options': partial_restore_options(udid),
            'hardware_verified': False,
            'notes': [
                f'DRY RUN ONLY — zero changes were made to any iPhone.',
                f'Detected case: {case_info["title"]}',
                f'Device model check: {pf_report["device_model"]["message"]}',
                f'iOS check: {pf_report["ios"]["message"]}',
                f'Preflight ready: {"YES" if pf_report["can_proceed"] else "NO (blockers found)"}',
                f'Synthetic seed self-verified (dry-run only; keybag_source={seed_meta["keybag_source"]} — live mode requires real device_safety_backup KeyBag): {seed_check["files"]} file(s), CloudConfigurationDetails OK, PC cert matched, purplebuddy={seed_check["purplebuddy_verified"]}.',
                'Physical iPhone 8 (iOS 16.7.16) hardware test is still REQUIRED before claiming live success.',
            ],
            'recovery_guide': build_recovery_guide({'phase': 'idle', 'case': case}),
        }

    # --- LIVE MODE GATES ---
    if case == CASE_ALREADY_KG and not opts.get('allow_already_kg'):
        raise LabError('This iPhone is already supervised by KosherGuard on this PC. Nothing was changed.')

    # Direct strict iPhone 8 device model & exact iOS 16.7.16 gates (even if a caller passed tampered preflight_override)
    live_model_check = check_device_model_from_info(info, dev=dev)
    if not live_model_check['ok']:
        raise LabError(live_model_check['message'])
    pf_model = pf_report.get('device_model')
    if (
        not isinstance(pf_model, dict)
        or pf_model.get('ok') is not True
        or pf_model.get('model_id') not in ALLOWED_IPHONE8_MODELS
        or pf_model.get('model_id') != live_model_check['model_id']
    ):
        raise LabError(
            'Preflight device model verification is missing, invalid, or does not match connected '
            f'iPhone 8 hardware identifier ({live_model_check["model_id"]!r}). Re-run preflight; nothing was changed.'
        )

    live_ios_check = check_ios_version(info.get('ios'))
    if not live_ios_check['ok']:
        raise LabError(live_ios_check['message'])
    pf_ios = pf_report.get('ios')
    if not isinstance(pf_ios, dict) or pf_ios.get('ok') is not True or pf_ios.get('version') != TARGET_IOS_VERSION:
        raise LabError(
            f'Preflight iOS verification is missing or does not confirm exact iOS {TARGET_IOS_VERSION}. '
            'Re-run preflight; nothing was changed.'
        )

    # Guard against tampered preflight switching Case 2 supervised device to Case 1 (or vice versa)
    if info.get('supervised') is True and case == CASE_1_UNSUPERVISED:
        raise LabError(
            'Preflight mismatch: device reports supervised=True, which cannot run as Case 1 (unsupervised). '
            'Re-run preflight; nothing was changed.'
        )
    if info.get('supervised') is False and case in (CASE_2_REPLACE_EXISTING, CASE_ALREADY_KG):
        raise LabError(
            'Preflight mismatch: device reports supervised=False, which cannot run as Case 2. '
            'Re-run preflight; nothing was changed.'
        )

    if pf_report.get('can_proceed') is not True:
        raise LabError('Preflight blocked Experimental LAB:\n- ' + '\n- '.join(pf_report.get('blockers') or ['Preflight not ready.']))

    # Direct fail-closed & MDM belt-and-suspenders for Case 2 in live mode (even on tampered preflight_override)
    orig_org: str | None = None
    orig_fps: list[str] = []
    if case in (CASE_2_REPLACE_EXISTING, CASE_ALREADY_KG):
        bc = pf_report.get('before_cloud')
        bc_ok, bc_err, orig_org, orig_fps = validate_case2_before_cloud(bc, require_valid_flag=True)
        if not bc_ok:
            raise LabError(
                f'Case 2 BLOCKED (fail closed): Valid supervised cloud configuration with non-empty OrganizationName '
                f'and valid SupervisorHostCertificates fingerprints is required before backup or restore ({bc_err}). '
                'Nothing was changed.'
            )
        if bc.get('ConfigurationSource') == 1:
            raise LabError(
                'Case 2 BLOCKED: Device reports ConfigurationSource=1 (ADE/DEP). Nothing was changed.'
            )
        if bc.get('AllowPairing') is False:
            raise LabError(
                'Case 2 BLOCKED: Existing supervision sets AllowPairing=False. Nothing was changed.'
            )
        profs = pf_report.get('profiles') or {}
        if profs.get('valid') is not True:
            raise LabError(
                'Case 2 BLOCKED (fail closed): Valid profile list data from get_profile_list() '
                'is required in live mode (never assuming zero installed profiles). Nothing was changed.'
            )
        if profs.get('non_kg_mdm_profiles'):
            names = ', '.join(p.get('display_name') or p.get('identifier', '') for p in profs['non_kg_mdm_profiles'])
            raise LabError(
                f'Case 2 BLOCKED: Non-KosherGuard MDM payload still installed ({names}). '
                'Remove the old MDM through its existing management provider first. Nothing was changed.'
            )
        if profs.get('blocks_host_pairing'):
            raise LabError(
                'Case 2 BLOCKED: Installed restriction profile sets allowHostPairing=False. Nothing was changed.'
            )
        if profs.get('forces_encrypted_backup'):
            raise LabError(
                'Case 2 BLOCKED: Installed restriction profile sets forceEncryptedBackup=True. Nothing was changed.'
            )

    if pf_report.get('find_my_enabled') is True:
        raise LabError('Find My iPhone is ON. Turn it OFF before running live LAB. Nothing was changed.')
    if pf_report.get('find_my_enabled') is None and not opts.get('find_my_manual_confirmed'):
        raise LabError('Find My iPhone could not be read automatically. Tick the confirmation box that Find My is OFF.')

    expected_phrase = case_info['confirm_phrase']
    if not opts.get('consent_checked') or (opts.get('confirm_phrase') or '').strip() != expected_phrase:
        raise LabError(
            f'Tick the Experimental LAB consent box and type {expected_phrase!r} exactly. Nothing was changed.'
        )

    # Confirm same physical iPhone 8 (iPhone10,1 / iPhone10,4) and exact iOS 16.7.16 right before backup
    fresh = await dev.find()
    if fresh.get('serial') != udid:
        raise LabError('The connected iPhone changed before backup started. Nothing was changed.')
    fresh_model = check_device_model_from_info(fresh, dev=dev)
    if not fresh_model['ok']:
        raise LabError(fresh_model['message'])
    if fresh_model['model_id'] != live_model_check['model_id']:
        raise LabError(
            f'Connected device model changed ({live_model_check["model_id"]!r} -> {fresh_model["model_id"]!r}). '
            'Nothing was changed.'
        )
    fresh_ios = check_ios_version(fresh.get('ios'))
    if not fresh_ios['ok']:
        raise LabError(fresh_ios['message'])
    if fresh.get('supervised') is True and case == CASE_1_UNSUPERVISED:
        raise LabError('Connected iPhone is supervised, which does not match Case 1 (unsupervised). Nothing was changed.')

    # Persist original organization & certificate fingerprints BEFORE any backup or restore write
    recorded_before_cloud = dict(pf_report['before_cloud'])
    if case in (CASE_2_REPLACE_EXISTING, CASE_ALREADY_KG):
        recorded_before_cloud['OrganizationName'] = orig_org
        recorded_before_cloud['previous_org'] = orig_org
        recorded_before_cloud['cert_fingerprints'] = list(orig_fps)
        recorded_before_cloud['previous_cert_fingerprints'] = list(orig_fps)

    state: dict[str, Any] = {
        'lab_version': LAB_VERSION,
        'udid': udid,
        'ios': info.get('ios'),
        'model': info.get('model'),
        'device_model_id': live_model_check['model_id'],
        'case': case,
        'phase': 'preflight_ok',
        'before_cloud': recorded_before_cloud,
        'original_organization': orig_org,
        'previous_cert_fingerprints': list(orig_fps),
        'before_profiles': pf_report['profiles']['non_kg_profiles'],
        'safety_backup_dir': None,
        'error': '',
    }
    save_lab_state(state)

    # Step 1: Mandatory verified full safety backup
    if step_cb:
        step_cb(1)
    reuse_dir = opts.get('reuse_backup_dir')
    backup_pw = opts.get('backup_password', '')
    if reuse_dir:
        progress('Re-verifying selected local safety backup (every file)...')
        backup_info = await asyncio.to_thread(usb.verify_backup, Path(reuse_dir), udid, backup_pw)
        safety_backup_dir = str(reuse_dir)
    else:
        state['phase'] = 'backing_up'
        save_lab_state(state)
        backup_info = await dev.backup_to_pc(progress, password=backup_pw)
        safety_backup_dir = str(backup_info.get('folder') or backup_info.get('backup_dir') or backup_info.get('dir') or '')
        if not safety_backup_dir:
            raise LabError('Safety backup did not return a backup directory path. Stopping before any write.')

    state['safety_backup_dir'] = safety_backup_dir
    state['phase'] = 'backup_verified'
    save_lab_state(state)

    # Step 2: Load KosherGuard PC supervision identity & require REAL device KeyBag from safety backup
    if step_cb:
        step_cb(2)
    key_path = usb.get_identity()
    state['key_path'] = str(key_path)
    dev_kb = extract_backup_keybag(safety_backup_dir, udid)
    if not (dev_kb and validate_keybag_tlv(dev_kb)):
        state['phase'] = 'failed'
        state['error'] = (
            'Could not extract and validate the real unencrypted BackupKeyBag from this iPhone\'s '
            'verified safety backup. Live mode refuses minimal_tlv_fallback.'
        )
        save_lab_state(state)
        raise LabError(
            'Could not extract and validate the real unencrypted BackupKeyBag from this iPhone\'s '
            'verified safety backup. Live mode requires the real device KeyBag and refuses '
            'minimal_tlv_fallback. Stopping before sending any restore; nothing was changed on the iPhone.'
        )

    seed_parent = Path(tempfile.mkdtemp(prefix='kg-lab-seed-'))
    try:
        progress('Building and self-verifying partial supervision seed (using real device KeyBag)...')
        seed_meta = build_supervision_seed(
            seed_parent, udid, key_path,
            organization=usb.ORG,
            include_purplebuddy=include_pb,
            device_keybag=dev_kb,
            allow_synthetic_keybag=False,
        )
        if seed_meta.get('keybag_source') != 'device_safety_backup':
            raise LabError(
                f"Live mode requires seed_meta['keybag_source'] == 'device_safety_backup' "
                f"(got {seed_meta.get('keybag_source')!r}). Refusing minimal_tlv_fallback and stopping before restore."
            )
        seed_check = verify_seed_backup(seed_parent, udid, key_path, expected_org=usb.ORG)
        state['phase'] = 'seed_ready'
        state['seed_keybag_source'] = seed_meta['keybag_source']
        save_lab_state(state)

        # Re-confirm same physical iPhone 8 & exact iOS 16.7.16 immediately before partial restore
        fresh2 = await dev.find()
        if fresh2.get('serial') != udid:
            raise LabError('The connected iPhone changed after backup. Partial restore cancelled; nothing was changed.')
        fresh2_model = check_device_model_from_info(fresh2, dev=dev)
        if not fresh2_model['ok'] or fresh2_model['model_id'] != live_model_check['model_id']:
            raise LabError(
                'Connected device model is not the verified iPhone 8 after backup '
                f'({fresh2_model["message"]}). Partial restore cancelled; nothing was changed.'
            )
        fresh2_ios = check_ios_version(fresh2.get('ios'))
        if not fresh2_ios['ok']:
            raise LabError(f'iOS version check failed after backup ({fresh2_ios["message"]}). Partial restore cancelled.')

        # Step 3: Apply partial seed (NO ERASE) & restart
        if step_cb:
            step_cb(3)
        state['phase'] = 'restoring_seed'
        save_lab_state(state)
        apply_fn = apply_seed_fn or apply_partial_seed
        restore_res = await apply_fn(dev, seed_parent, udid, progress)

        # Step 4: Post-restore strict verification
        if step_cb:
            step_cb(4)
        state['phase'] = 'verifying'
        save_lab_state(state)
        verify_fn = verify_post_fn or verify_post_restore
        post = await verify_fn(dev, key_path, case, recorded_before_cloud, usb.ORG)

        state['phase'] = 'completed' if post['verified'] else 'unconfirmed'
        state['verdict'] = post['verdict']
        state['after_cloud'] = post['after_cloud']
        save_lab_state(state)

        notes = [
            f'Case executed: {case_info["title"]}',
            f'Verdict: {post["verdict"]} (verified={post["verified"]})',
            f'Safety backup verified & retained: {safety_backup_dir}',
            f'Before: IsSupervised={pf_report["before_cloud"]["IsSupervised"]!r}, Org={pf_report["before_cloud"]["OrganizationName"]!r}',
            f'After:  IsSupervised={post["after_cloud"]["IsSupervised"]!r}, Org={post["after_cloud"]["OrganizationName"]!r}, PC cert match={post["checks"]["cert_matches_this_pc"]}, Escalate={post["checks"]["escalate_accepted"]}',
        ]
        if case == CASE_2_REPLACE_EXISTING:
            notes.append(
                f'Case 2 checks: previous_org_replaced={post["checks"].get("previous_org_replaced")}, '
                f'previous_certs_removed={post["checks"].get("previous_certs_removed")}'
            )
            if not post['remaining_profiles'].get('valid'):
                notes.append(
                    'Remaining profiles: UNREADABLE (' + str(post['remaining_profiles'].get('error') or 'scan failed') + ') — NOT assumed to be none.'
                )
            else:
                rem = post['remaining_profiles']['non_kg_profiles']
                if rem:
                    notes.append(
                        'Remaining non-KosherGuard profiles (NOT removed by supervision overwrite): '
                        + ', '.join(p['display_name'] or p['identifier'] for p in rem)
                    )
                else:
                    notes.append('Remaining non-KosherGuard profiles: none.')
        if post['checks'].get('escalate_error'):
            notes.append('Escalate error: ' + post['checks']['escalate_error'])
        notes.append('Reminder: Turn Find My iPhone back ON in Settings once done.')

        return {
            'no_erase_lab': True,
            'dry_run': False,
            'case': case,
            'case_title': case_info['title'],
            'verdict': post['verdict'],
            'verified': post['verified'],
            'safety_backup_dir': safety_backup_dir,
            'backup_info': backup_info,
            'seed_meta': seed_meta,
            'seed_check': seed_check,
            'restore_result': restore_res,
            'preflight': pf_report,
            'post_verify': post,
            'key_path': str(key_path),
            'notes': notes,
            'recovery_guide': build_recovery_guide(state),
        }
    except Exception as exc:
        state['phase'] = 'failed'
        state['error'] = usb._redact(usb.describe_error(exc))
        save_lab_state(state)
        usb.log('lab: run_no_erase_lab failed: ' + state['error'], exc)
        raise
    finally:
        shutil.rmtree(seed_parent, ignore_errors=True)


def self_test() -> dict:
    """Offline self-test (no USB, no network) verifying MBDB, KeyBag, and seed verification."""
    from pymobiledevice3.ca import create_keybag_file

    with tempfile.TemporaryDirectory(prefix='kg-lab-selftest-') as td:
        tpath = Path(td)
        key_file = tpath / 'test-supervision.pem'
        create_keybag_file(key_file, usb.ORG)
        kb = build_minimal_keybag()
        if not validate_keybag_tlv(kb):
            raise LabError('Self-test failed: minimal KeyBag TLV invalid')
        seed_root = tpath / 'seed'
        build_supervision_seed(seed_root, '00008020-TESTUDID0001', key_file, device_keybag=kb)
        v = verify_seed_backup(seed_root, '00008020-TESTUDID0001', key_file)
        from cryptography import x509
        from cryptography.hazmat.primitives.serialization import Encoding

        ios16_exact = check_ios_version('16.7.16')
        ios16_other = check_ios_version('16.7.15')
        ios15 = check_ios_version('15.8.3')
        ios18 = check_ios_version('18.5')
        ios27 = check_ios_version('27.0')
        m_global = check_device_model('iPhone10,1')
        m_gsm = check_device_model('iPhone10,4')
        m_plus = check_device_model('iPhone10,2')
        m_x = check_device_model('iPhone10,3')
        m_disp = check_device_model('iPhone 8')
        m_empty = check_device_model('')

        der_cert = x509.load_pem_x509_certificate(key_file.read_bytes()).public_bytes(Encoding.DER)
        c2_ok, _ = validate_cloud_configuration(
            {'IsSupervised': True, 'OrganizationName': 'Tech Lockdown', 'SupervisorHostCertificates': [der_cert]},
            require_supervised=True,
        )
        c2_bad_cert, _ = validate_cloud_configuration(
            {'IsSupervised': True, 'OrganizationName': 'Tech Lockdown', 'SupervisorHostCertificates': [b'not-a-cert']},
            require_supervised=True,
        )
        c2_no_org, _ = validate_cloud_configuration(
            {'IsSupervised': True, 'OrganizationName': '   ', 'SupervisorHostCertificates': [der_cert]},
            require_supervised=True,
        )
        if not (
            v['verified']
            and ios16_exact['ok']
            and not ios16_other['ok']
            and not ios15['ok']
            and not ios18['ok']
            and not ios27['ok']
            and m_global['ok']
            and m_gsm['ok']
            and not m_plus['ok']
            and not m_x['ok']
            and not m_disp['ok']
            and not m_empty['ok']
            and c2_ok
            and not c2_bad_cert
            and not c2_no_org
        ):
            raise LabError('Self-test failed: strict iPhone 8 / iOS 16.7.16 / Case 2 cloud-config gate mismatch')
        return {
            'passed': True,
            'seed_verified': True,
            'ios16_supported': True,
            'exact_ios16_7_16_only': True,
            'iphone8_model_only': True,
            'case2_cloud_validation_strict': True,
            'ios27_blocked': True,
        }
