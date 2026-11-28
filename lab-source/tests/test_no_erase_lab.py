import ast
import hashlib
import plistlib
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import no_erase_lab as lab
import usb_engine as usb


def _make_keybag_pem(tmp_dir: Path, cn: str = 'KosherGuard') -> Path:
    from pymobiledevice3.ca import create_keybag_file
    p = tmp_dir / f'{cn.lower().replace(" ", "_")}.pem'
    create_keybag_file(p, cn)
    return p


_DER_CERT_CACHE: dict[str, bytes] = {}


def _make_der_cert(cn: str = 'Tech Lockdown') -> bytes:
    if cn not in _DER_CERT_CACHE:
        from cryptography import x509
        from cryptography.hazmat.primitives.serialization import Encoding
        with tempfile.TemporaryDirectory() as td:
            pem_path = _make_keybag_pem(Path(td), cn=cn)
            _DER_CERT_CACHE[cn] = x509.load_pem_x509_certificate(pem_path.read_bytes()).public_bytes(Encoding.DER)
    return _DER_CERT_CACHE[cn]


def _make_verified_backup_fixture(root: Path, udid: str, encrypted: bool = False, keybag: bytes | None = None) -> Path:
    dd = root / udid
    dd.mkdir(parents=True, exist_ok=True)
    kb = keybag if keybag is not None else lab.build_minimal_keybag()
    (dd / 'Info.plist').write_bytes(plistlib.dumps({'Device Name': 'Test iPhone 8'}))
    (dd / 'Manifest.plist').write_bytes(plistlib.dumps({'IsEncrypted': encrypted, 'BackupKeyBag': kb}))
    (dd / 'Status.plist').write_bytes(plistlib.dumps({'SnapshotState': 'finished', 'Date': '2026-11-28'}))
    c = sqlite3.connect(dd / 'Manifest.db')
    c.execute('CREATE TABLE Files(fileID TEXT, domain TEXT, relativePath TEXT, flags INT)')
    rows = [('aa001', 'HomeDomain', 'Library/file.txt', 1)]
    c.executemany('INSERT INTO Files VALUES(?,?,?,?)', rows)
    c.commit()
    c.close()
    (dd / 'aa').mkdir(exist_ok=True)
    (dd / 'aa' / 'aa001').write_text('hello-backup', encoding='utf-8')
    return root


class MockLabDevice:
    def __init__(
        self,
        serial='00008020-TESTIPHONE8',
        supervised=False,
        backup_root: Path | None = None,
        product_type='iPhone10,1',
        ios='16.7.16',
        on_backup=None,
    ):
        self.serial = serial
        self.supervised = supervised
        self.backup_root = backup_root
        self.product_type = product_type
        self.ios = ios
        self.on_backup = on_backup
        self.ops = []
        self.restore_calls = []

    async def find(self):
        self.ops.append('find')
        hw = {'product': self.product_type, 'serial': 'SN-IPHONE8', 'udid': self.serial, 'build': '20H360'} if self.product_type is not None else {}
        return {
            'serial': self.serial,
            'model': 'iPhone 8',
            'ios': self.ios,
            'name': 'Test iPhone 8',
            'supervised': self.supervised,
            'hw': hw,
        }

    async def backup_to_pc(self, progress, password=''):
        self.ops.append('backup')
        if self.on_backup is not None:
            self.on_backup()
        if self.backup_root is None:
            raise usb.BackupError('Mock backup failure')
        return usb.verify_backup(self.backup_root, self.serial, password)

    async def restore_from_pc(self, backup_dir, progress, password=''):
        self.ops.append('restore_safety_backup')
        self.restore_calls.append(str(backup_dir))
        return {'kept': 1, 'removed': 0}

    async def erase_and_reconnect(self, *a, **kw):
        self.ops.append('ERASE_FORBIDDEN')
        raise AssertionError('No-erase LAB must NEVER call erase!')


class VersionCompatibilityTests(unittest.IsolatedAsyncioTestCase):
    def test_exact_ios_16_7_16_is_only_allowed_version(self):
        r = lab.check_ios_version('16.7.16')
        self.assertTrue(r['ok'])
        self.assertEqual(r['tier'], 'target_ios16_7_16')
        self.assertEqual(r['parsed'], (16, 7, 16))
        r_ws = lab.check_ios_version('  16.7.16  ')
        self.assertTrue(r_ws['ok'])

    def test_other_ios16_and_ios15_refused(self):
        for v in ('16.0', '16.7', '16.7.15', '16.7.17', '16.7.16.1', '16.7.16-beta', '15.0', '15.8.3'):
            r = lab.check_ios_version(v)
            self.assertFalse(r['ok'], f'Expected {v!r} to be refused')

    def test_ios_17_to_26_refused(self):
        for v in ('17.0', '17.2.1', '18.5', '26.1'):
            r = lab.check_ios_version(v)
            self.assertFalse(r['ok'], f'Expected {v!r} to be refused')
            self.assertEqual(r['tier'], 'unsupported_ios_version')

    def test_ios_27_plus_hard_blocked(self):
        for v in ('27.0', '27.1.2', '28.0'):
            r = lab.check_ios_version(v)
            self.assertFalse(r['ok'])
            self.assertEqual(r['tier'], 'ios27_unsupported')

    def test_too_old_or_unreadable_hard_blocked(self):
        self.assertFalse(lab.check_ios_version('14.8.1')['ok'])
        self.assertFalse(lab.check_ios_version('')['ok'])
        self.assertFalse(lab.check_ios_version(None)['ok'])
        self.assertFalse(lab.check_ios_version('invalid')['ok'])

    async def test_live_mode_refuses_every_non_16_7_16_version(self):
        empty_profs = {'OrderedIdentifiers': [], 'ProfileMetadata': {}}
        pf_ok = {'encrypted': False, 'space': 'ok', 'space_msg': '30 GB free', 'backups': []}
        for bad_ios in ('15.8.3', '16.7.15', '16.7.17', '17.2.1', '18.5', '26.1', '27.0'):
            info = {'serial': '00008020-VERGATE', 'model': 'iPhone 8', 'ios': bad_ios, 'name': 'Test', 'supervised': False, 'hw': {'product': 'iPhone10,1'}}
            pf = lab.evaluate_preflight(info, pf_ok, {}, empty_profs, False, 90, True, False)
            self.assertFalse(pf['can_proceed'], f'Preflight must block iOS {bad_ios}')
            dev = MockLabDevice(serial=info['serial'], supervised=False)
            with self.assertRaises(lab.LabError):
                await lab.run_no_erase_lab(
                    dev, info,
                    {'dry_run': False, 'consent_checked': True, 'confirm_phrase': lab.PHRASE_CASE_1},
                    lambda *a: None, preflight_override=pf,
                )
            # Even if preflight_override were tampered to can_proceed=True, live mode still refuses
            tampered_pf = dict(pf, can_proceed=True, blockers=[])
            with self.assertRaises(lab.LabError):
                await lab.run_no_erase_lab(
                    dev, info,
                    {'dry_run': False, 'consent_checked': True, 'confirm_phrase': lab.PHRASE_CASE_1},
                    lambda *a: None, preflight_override=tampered_pf,
                )
            self.assertEqual(dev.ops, [], f'No USB ops allowed when refusing iOS {bad_ios}')


class DeviceModelGateTests(unittest.IsolatedAsyncioTestCase):
    def _base_pf_ok(self):
        return {'encrypted': False, 'space': 'ok', 'space_msg': '30 GB free', 'backups': []}

    def _empty_profs(self):
        return {'Status': 'Acknowledged', 'OrderedIdentifiers': [], 'ProfileMetadata': {}}

    def test_valid_iphone8_model_identifiers_accepted(self):
        for valid_id in ('iPhone10,1', 'iPhone10,4', '  iPhone10,1  ', ' iPhone10,4 '):
            r = lab.check_device_model(valid_id)
            self.assertTrue(r['ok'], f'Expected valid iPhone 8 id {valid_id!r}')
            self.assertEqual(r['tier'], 'target_iphone8')
            self.assertIn(r['model_id'], lab.ALLOWED_IPHONE8_MODELS)

        # Accepted via hw.product (Build 24 RealDevice.connect shape), ProductType, model, and lockdown all_values
        info_hw = {'serial': 'U1', 'model': 'iPhone 8', 'ios': '16.7.16', 'supervised': False, 'hw': {'product': 'iPhone10,1'}}
        self.assertTrue(lab.check_device_model_from_info(info_hw)['ok'])
        info_pt = {'serial': 'U2', 'model': 'iPhone 8', 'ProductType': 'iPhone10,4', 'ios': '16.7.16', 'supervised': False}
        self.assertTrue(lab.check_device_model_from_info(info_pt)['ok'])
        info_direct = {'serial': 'U3', 'model': 'iPhone10,4', 'ios': '16.7.16', 'supervised': False}
        self.assertTrue(lab.check_device_model_from_info(info_direct)['ok'])

        class FakeDevWithLockdown:
            class client:
                all_values = {'ProductType': 'iPhone10,4'}
        self.assertTrue(lab.check_device_model_from_info({'serial': 'U4', 'model': 'iPhone 8', 'ios': '16.7.16'}, dev=FakeDevWithLockdown())['ok'])

    def test_invalid_and_missing_model_identifiers_hard_blocked(self):
        bad_models = (
            'iPhone10,2',   # iPhone 8 Plus (Global)
            'iPhone10,5',   # iPhone 8 Plus (GSM)
            'iPhone10,3',   # iPhone X (Global)
            'iPhone10,6',   # iPhone X (GSM)
            'iPhone9,1',    # iPhone 7
            'iPhone9,3',    # iPhone 7
            'iPhone12,8',   # iPhone SE (2nd gen)
            'iPhone14,7',   # iPhone 14
            'iPad7,5',      # iPad
            'iPhone 8',     # Display-only string without ProductType
            'iphone10,1',   # Wrong case
            '',
            '   ',
            None,
        )
        for bad in bad_models:
            r = lab.check_device_model(bad)
            self.assertFalse(r['ok'], f'Expected model {bad!r} to be refused')
            info = {'serial': '00008020-BADMODEL', 'model': bad if isinstance(bad, str) else 'iPhone', 'ios': '16.7.16', 'supervised': False, 'hw': {'product': bad or ''}}
            pf = lab.evaluate_preflight(info, self._base_pf_ok(), {}, self._empty_profs(), False, 90, True, False)
            self.assertFalse(pf['can_proceed'], f'Preflight must block model {bad!r}')
            self.assertFalse(pf['device_model']['ok'])

        # Display-only 'iPhone 8' with no hw.product or ProductType must also fail closed
        disp_only = {'serial': '00008020-DISPONLY', 'model': 'iPhone 8', 'ios': '16.7.16', 'supervised': False}
        pf_disp = lab.evaluate_preflight(disp_only, self._base_pf_ok(), {}, self._empty_profs(), False, 90, True, False)
        self.assertFalse(pf_disp['can_proceed'])
        self.assertFalse(pf_disp['device_model']['ok'])

    def test_lockdown_vs_info_model_mismatch_hard_blocked(self):
        class FakeDevMismatch:
            class client:
                all_values = {'ProductType': 'iPhone10,2'}
        info_claimed_8 = {'serial': 'U-MIS', 'model': 'iPhone 8', 'ios': '16.7.16', 'supervised': False, 'hw': {'product': 'iPhone10,1'}}
        chk = lab.check_device_model_from_info(info_claimed_8, dev=FakeDevMismatch())
        self.assertFalse(chk['ok'])
        self.assertEqual(chk['tier'], 'model_mismatch')

    async def test_live_mode_refuses_invalid_models_and_tampered_preflight(self):
        # 1. Invalid model in info even when preflight_override is tampered to can_proceed=True and fake iPhone10,1
        for bad_pt in ('iPhone10,2', 'iPhone10,3', 'iPhone10,5', 'iPhone10,6', 'iPhone9,1', 'iPhone12,8', 'iPad7,5', ''):
            info = {'serial': '00008020-MODELGATE', 'model': 'iPhone 8', 'ios': '16.7.16', 'name': 'Test', 'supervised': False, 'hw': {'product': bad_pt}}
            pf = lab.evaluate_preflight(info, self._base_pf_ok(), {}, self._empty_profs(), False, 90, True, False)
            self.assertFalse(pf['can_proceed'])
            tampered_pf = dict(
                pf,
                can_proceed=True,
                blockers=[],
                device_model={'ok': True, 'tier': 'target_iphone8', 'model_id': 'iPhone10,1', 'message': 'fake'},
            )
            dev = MockLabDevice(serial=info['serial'], supervised=False, product_type=bad_pt or 'iPhone10,2')
            with self.assertRaises(lab.LabError):
                await lab.run_no_erase_lab(
                    dev, info,
                    {'dry_run': False, 'consent_checked': True, 'confirm_phrase': lab.PHRASE_CASE_1},
                    lambda *a: None, preflight_override=tampered_pf,
                )
            self.assertEqual(dev.ops, [], f'No USB ops allowed for refused model {bad_pt!r}')

        # 2. Tampered preflight_override with missing device_model block even on valid info -> refused
        valid_info = {'serial': '00008020-VALID8', 'model': 'iPhone 8', 'ios': '16.7.16', 'name': 'Test', 'supervised': False, 'hw': {'product': 'iPhone10,1'}}
        valid_pf = lab.evaluate_preflight(valid_info, self._base_pf_ok(), {}, self._empty_profs(), False, 90, True, False)
        tampered_no_model = dict(valid_pf)
        tampered_no_model.pop('device_model', None)
        dev_ok = MockLabDevice(serial=valid_info['serial'], supervised=False, product_type='iPhone10,1')
        with self.assertRaises(lab.LabError):
            await lab.run_no_erase_lab(
                dev_ok, valid_info,
                {'dry_run': False, 'consent_checked': True, 'confirm_phrase': lab.PHRASE_CASE_1},
                lambda *a: None, preflight_override=tampered_no_model,
            )
        self.assertEqual(dev_ok.ops, [])

        # 3. info claims iPhone10,1, but fresh dev.find() right before backup reports iPhone10,2 -> refused before backup!
        dev_wrong_fresh = MockLabDevice(serial=valid_info['serial'], supervised=False, product_type='iPhone10,2')
        with self.assertRaises(lab.LabError):
            await lab.run_no_erase_lab(
                dev_wrong_fresh, valid_info,
                {'dry_run': False, 'consent_checked': True, 'confirm_phrase': lab.PHRASE_CASE_1},
                lambda *a: None, preflight_override=valid_pf,
            )
        self.assertEqual(dev_wrong_fresh.ops, ['find'])

        # 4. Model changes between backup (fresh=iPhone10,1) and partial restore (fresh2=iPhone10,3) -> restore cancelled!
        with tempfile.TemporaryDirectory() as td:
            t = Path(td)
            key = _make_keybag_pem(t)
            broot = _make_verified_backup_fixture(t / 'backups', valid_info['serial'])
            dev_swap = MockLabDevice(serial=valid_info['serial'], supervised=False, backup_root=broot, product_type='iPhone10,1')
            calls = {'n': 0}

            async def swap_model_on_second_find():
                calls['n'] += 1
                dev_swap.ops.append('find')
                pt = 'iPhone10,1' if calls['n'] == 1 else 'iPhone10,3'
                return {'serial': valid_info['serial'], 'model': 'iPhone 8', 'ios': '16.7.16', 'name': 'Test', 'supervised': False, 'hw': {'product': pt}}

            dev_swap.find = swap_model_on_second_find

            async def forbidden_apply(*a, **kw):
                raise AssertionError('apply_seed must NOT be called when model changed!')

            with patch.object(usb, 'get_identity', return_value=key), patch.object(lab, 'lab_state_path', return_value=t / 's.json'):
                with self.assertRaises(lab.LabError):
                    await lab.run_no_erase_lab(
                        dev_swap, valid_info,
                        {'dry_run': False, 'consent_checked': True, 'confirm_phrase': lab.PHRASE_CASE_1},
                        lambda *a: None, preflight_override=valid_pf, apply_seed_fn=forbidden_apply,
                    )


class MbdbAndKeybagTests(unittest.TestCase):
    def test_mbdb_round_trip(self):
        payload = b'sample-plist-data'
        entries = [
            lab.MbdbEntry(domain=lab.CONFIG_PROFILES_DOMAIN, path='', mode=lab.MODE_DIR),
            lab.MbdbEntry(domain=lab.CONFIG_PROFILES_DOMAIN, path='Library', mode=lab.MODE_DIR),
            lab.MbdbEntry(
                domain=lab.CONFIG_PROFILES_DOMAIN,
                path=lab.CLOUD_CONFIG_RELPATH,
                mode=lab.MODE_FILE,
                data_hash=hashlib.sha1(payload).digest(),
                file_len=len(payload),
                flag=lab.PROTECTION_CLASS_AFTER_FIRST_UNLOCK,
            ),
        ]
        raw = lab.encode_mbdb(entries)
        self.assertTrue(raw.startswith(lab.MBDB_MAGIC))
        parsed = lab.parse_mbdb(raw)
        self.assertEqual(len(parsed), 3)
        self.assertTrue(parsed[0].is_dir)
        self.assertFalse(parsed[2].is_dir)
        self.assertEqual(parsed[2].path, lab.CLOUD_CONFIG_RELPATH)
        self.assertEqual(parsed[2].data_hash, hashlib.sha1(payload).digest())
        self.assertEqual(parsed[2].file_len, len(payload))
        self.assertEqual(parsed[2].flag, lab.PROTECTION_CLASS_AFTER_FIRST_UNLOCK)

    def test_mbdb_rejects_bad_magic_or_truncation(self):
        with self.assertRaises(lab.LabError):
            lab.parse_mbdb(b'bad!')
        raw = lab.encode_mbdb([lab.MbdbEntry(domain='HomeDomain', path='', mode=lab.MODE_DIR)])
        with self.assertRaises(lab.LabError):
            lab.parse_mbdb(raw[:-5])

    def test_keybag_tlv_and_extraction(self):
        kb = lab.build_minimal_keybag()
        self.assertTrue(lab.validate_keybag_tlv(kb))
        self.assertFalse(lab.validate_keybag_tlv(b'short'))
        self.assertFalse(lab.validate_keybag_tlv(b'XXXX\x00\x00\x00\x99'))
        with tempfile.TemporaryDirectory() as td:
            root = _make_verified_backup_fixture(Path(td) / 'plain', 'UDID1', encrypted=False, keybag=kb)
            self.assertEqual(lab.extract_backup_keybag(root, 'UDID1'), kb)
            enc_root = _make_verified_backup_fixture(Path(td) / 'enc', 'UDID2', encrypted=True, keybag=kb)
            self.assertIsNone(lab.extract_backup_keybag(enc_root, 'UDID2'))
            # Different UDID must NEVER reuse UDID1's KeyBag
            self.assertIsNone(lab.extract_backup_keybag(root, 'DIFFERENT-UDID'))
            # Invalid/missing KeyBag bytes rejected
            bad_root = _make_verified_backup_fixture(Path(td) / 'bad', 'UDID3', encrypted=False, keybag=b'not-a-tlv')
            self.assertIsNone(lab.extract_backup_keybag(bad_root, 'UDID3'))


class SeedBuilderTests(unittest.TestCase):
    def test_build_and_verify_seed_with_purplebuddy(self):
        with tempfile.TemporaryDirectory() as td:
            t = Path(td)
            key = _make_keybag_pem(t)
            seed_root = t / 'seed'
            udid = '00008020-SEEDTEST01'
            meta = lab.build_supervision_seed(seed_root, udid, key, include_purplebuddy=True)
            self.assertEqual(len(meta['files']), 2)
            res = lab.verify_seed_backup(seed_root, udid, key)
            self.assertTrue(res['verified'])
            self.assertTrue(res['cloud_config_verified'])
            self.assertTrue(res['purplebuddy_verified'])
            self.assertTrue(res['cert_verified'])
            # Confirm Info.plist has no Applications key
            info = plistlib.loads((seed_root / udid / 'Info.plist').read_bytes())
            self.assertNotIn('Applications', info)

    def test_verify_seed_detects_tampering_and_wrong_cert(self):
        with tempfile.TemporaryDirectory() as td:
            t = Path(td)
            key1 = _make_keybag_pem(t, 'KosherGuard')
            key2 = _make_keybag_pem(t, 'OtherOrg')
            seed_root = t / 'seed'
            udid = '00008020-SEEDTEST02'
            meta = lab.build_supervision_seed(seed_root, udid, key1)
            # Wrong cert rejected
            with self.assertRaises(lab.LabError):
                lab.verify_seed_backup(seed_root, udid, key2)
            # Tampered payload SHA-1 rejected
            fid = meta['files'][0]['file_id']
            (seed_root / udid / fid).write_bytes(b'corrupted')
            with self.assertRaises(lab.LabError):
                lab.verify_seed_backup(seed_root, udid, key1)

    def test_build_seed_refuses_synthetic_keybag_when_disallowed(self):
        with tempfile.TemporaryDirectory() as td:
            t = Path(td)
            key = _make_keybag_pem(t)
            with self.assertRaises(lab.LabError):
                lab.build_supervision_seed(t / 's1', 'UDID-NO-SYN', key, device_keybag=None, allow_synthetic_keybag=False)
            with self.assertRaises(lab.LabError):
                lab.build_supervision_seed(t / 's2', 'UDID-BAD-KB', key, device_keybag=b'corrupt', allow_synthetic_keybag=False)
            # Offline/dry-run default still permits synthetic KeyBag
            meta = lab.build_supervision_seed(t / 's3', 'UDID-DRY', key, device_keybag=None, allow_synthetic_keybag=True)
            self.assertEqual(meta['keybag_source'], 'minimal_tlv_fallback')


class Case1UnsupervisedTests(unittest.IsolatedAsyncioTestCase):
    def _case1_info(self):
        return {'serial': '00008020-CASE1PHONE', 'model': 'iPhone 8', 'ios': '16.7.16', 'name': 'Spare iPhone 8', 'supervised': False, 'hw': {'product': 'iPhone10,1'}}

    def _case1_pf(self, **overrides):
        base = {'encrypted': False, 'space': 'ok', 'space_msg': '30 GB free', 'backups': []}
        base.update(overrides)
        return base

    def test_case1_preflight_pass_and_hard_blockers(self):
        info = self._case1_info()
        ok = lab.evaluate_preflight(info, self._case1_pf(), {}, {}, False, 80, False, False)
        self.assertTrue(ok['can_proceed'])
        self.assertEqual(ok['case'], lab.CASE_1_UNSUPERVISED)
        self.assertEqual(ok['case_info']['confirm_phrase'], lab.PHRASE_CASE_1)

        # Find My ON -> hard block
        fm_on = lab.evaluate_preflight(info, self._case1_pf(), {}, {}, True, 80, False, False)
        self.assertFalse(fm_on['can_proceed'])
        self.assertTrue(any('Find My' in b for b in fm_on['blockers']))

        # Encrypted backup ON -> hard block
        enc = lab.evaluate_preflight(info, self._case1_pf(encrypted=True), {}, {}, False, 80, False, False)
        self.assertFalse(enc['can_proceed'])
        self.assertTrue(any('WillEncrypt' in b for b in enc['blockers']))

        # Low battery unplugged (<50%) -> hard block; charging at 25% -> allowed
        low_b = lab.evaluate_preflight(info, self._case1_pf(), {}, {}, False, 35, False, False)
        self.assertFalse(low_b['can_proceed'])
        chg_b = lab.evaluate_preflight(info, self._case1_pf(), {}, {}, False, 25, True, False)
        self.assertTrue(chg_b['can_proceed'])

        # Disk space block -> hard block
        no_sp = lab.evaluate_preflight(info, self._case1_pf(space='block', space_msg='Not enough disk space'), {}, {}, False, 80, False, False)
        self.assertFalse(no_sp['can_proceed'])

        # Unknown supervision -> hard block
        unk_info = dict(info, supervised=None)
        unk = lab.evaluate_preflight(unk_info, self._case1_pf(), {}, {}, False, 80, False, False)
        self.assertFalse(unk['can_proceed'])
        self.assertEqual(unk['case'], lab.CASE_UNKNOWN)

    async def test_case1_dry_run_touches_nothing(self):
        with tempfile.TemporaryDirectory() as td:
            t = Path(td)
            key = _make_keybag_pem(t)
            dev = MockLabDevice(serial='00008020-CASE1PHONE', supervised=False)
            pf = lab.evaluate_preflight(self._case1_info(), self._case1_pf(), {}, {}, False, 80, True, False)
            with patch.object(usb, 'get_identity', return_value=key):
                res = await lab.run_no_erase_lab(dev, self._case1_info(), {'dry_run': True}, lambda *a: None, preflight_override=pf)
            self.assertTrue(res['dry_run'])
            self.assertEqual(res['case'], lab.CASE_1_UNSUPERVISED)
            self.assertTrue(res['seed_check']['verified'])
            self.assertFalse(res['hardware_verified'])
            self.assertEqual(dev.ops, [])

    async def test_case1_consent_phrase_enforced(self):
        info = self._case1_info()
        dev = MockLabDevice(serial=info['serial'], supervised=False)
        pf = lab.evaluate_preflight(info, self._case1_pf(), {}, {}, False, 80, True, False)
        for bad_opts in (
            {'dry_run': False, 'consent_checked': False, 'confirm_phrase': 'LAB CASE 1'},
            {'dry_run': False, 'consent_checked': True, 'confirm_phrase': 'ERASE'},
            {'dry_run': False, 'consent_checked': True, 'confirm_phrase': 'LAB CASE 2'},
        ):
            with self.assertRaises(lab.LabError):
                await lab.run_no_erase_lab(dev, info, bad_opts, lambda *a: None, preflight_override=pf)
        self.assertEqual(dev.ops, [])

    async def test_case1_mock_live_success_and_options(self):
        with tempfile.TemporaryDirectory() as td:
            t = Path(td)
            key = _make_keybag_pem(t)
            info = self._case1_info()
            broot = _make_verified_backup_fixture(t / 'backup', info['serial'])
            dev = MockLabDevice(serial=info['serial'], supervised=False, backup_root=broot)
            pf = lab.evaluate_preflight(info, self._case1_pf(), {}, {}, False, 80, True, False)
            seen_seed = {}

            async def fake_apply(d, seed_root, udid, prog):
                seen_seed['verified'] = lab.verify_seed_backup(seed_root, udid, key)['verified']
                seen_seed['opts'] = lab.partial_restore_options(udid)
                d.ops.append('apply_partial_seed')
                return {'restored': True, 'restarted': True, 'options': seen_seed['opts']}

            async def fake_verify(d, kp, case, before_cloud, org):
                d.ops.append('verify_post')
                return {
                    'verdict': 'verified_supervised',
                    'verified': True,
                    'checks': {
                        'lockdown_supervised': True, 'cloud_is_supervised': True,
                        'organization_is_kosherguard': True, 'cert_matches_this_pc': True,
                        'escalate_accepted': True, 'escalate_error': '',
                    },
                    'after_cloud': {'IsSupervised': True, 'OrganizationName': 'KosherGuard', 'ConfigurationSource': 2, 'AllowPairing': True, 'cert_fingerprints': ['aabb'], 'cert_matches_this_pc': True},
                    'remaining_profiles': lab.inspect_installed_profiles({}),
                }

            state_file = t / 'lab-state.json'
            with patch.object(usb, 'get_identity', return_value=key), patch.object(lab, 'lab_state_path', return_value=state_file):
                res = await lab.run_no_erase_lab(
                    dev, info,
                    {'dry_run': False, 'consent_checked': True, 'confirm_phrase': lab.PHRASE_CASE_1},
                    lambda *a: None,
                    preflight_override=pf,
                    apply_seed_fn=fake_apply,
                    verify_post_fn=fake_verify,
                )
            self.assertTrue(res['verified'])
            self.assertEqual(res['verdict'], 'verified_supervised')
            self.assertTrue(seen_seed['verified'])
            self.assertEqual(seen_seed['opts']['system'], True)
            self.assertEqual(seen_seed['opts']['reboot'], False)
            self.assertEqual(seen_seed['opts']['copy'], False)
            self.assertEqual(seen_seed['opts']['settings'], True)
            self.assertEqual(seen_seed['opts']['remove'], False)
            self.assertEqual(seen_seed['opts']['skip_apps'], True)
            self.assertEqual(dev.ops, ['find', 'backup', 'find', 'apply_partial_seed', 'verify_post'])
            self.assertEqual(res['seed_meta']['keybag_source'], 'device_safety_backup')
            self.assertTrue(state_file.exists())

    async def test_case1_backup_failure_and_device_swap_block_restore(self):
        with tempfile.TemporaryDirectory() as td:
            t = Path(td)
            key = _make_keybag_pem(t)
            info = self._case1_info()
            pf = lab.evaluate_preflight(info, self._case1_pf(), {}, {}, False, 80, True, False)
            # Backup failure -> stops before apply
            dev_fail = MockLabDevice(serial=info['serial'], supervised=False, backup_root=None)
            with patch.object(usb, 'get_identity', return_value=key), patch.object(lab, 'lab_state_path', return_value=t / 's1.json'):
                with self.assertRaises(usb.BackupError):
                    await lab.run_no_erase_lab(
                        dev_fail, info,
                        {'dry_run': False, 'consent_checked': True, 'confirm_phrase': lab.PHRASE_CASE_1},
                        lambda *a: None, preflight_override=pf,
                    )
            self.assertEqual(dev_fail.ops, ['find', 'backup'])

            # Device swap after backup -> stops before apply
            broot = _make_verified_backup_fixture(t / 'backup', info['serial'])
            dev_swap = MockLabDevice(serial=info['serial'], supervised=False, backup_root=broot)
            calls = []
            async def swapped_find():
                calls.append(1)
                dev_swap.ops.append('find')
                return {'serial': info['serial'] if len(calls) == 1 else 'DIFFERENT-PHONE', 'ios': '16.7.16', 'model': 'iPhone 8', 'hw': {'product': 'iPhone10,1'}, 'supervised': False}
            dev_swap.find = swapped_find
            with patch.object(usb, 'get_identity', return_value=key), patch.object(lab, 'lab_state_path', return_value=t / 's2.json'):
                with self.assertRaises(lab.LabError):
                    await lab.run_no_erase_lab(
                        dev_swap, info,
                        {'dry_run': False, 'consent_checked': True, 'confirm_phrase': lab.PHRASE_CASE_1},
                        lambda *a: None, preflight_override=pf,
                    )
            self.assertEqual(dev_swap.ops, ['find', 'backup', 'find'])

    async def test_live_mode_requires_real_device_keybag_and_refuses_fallback(self):
        with tempfile.TemporaryDirectory() as td:
            t = Path(td)
            key = _make_keybag_pem(t)
            info = self._case1_info()
            empty_profs = {'OrderedIdentifiers': [], 'ProfileMetadata': {}}
            pf = lab.evaluate_preflight(info, self._case1_pf(), {}, empty_profs, False, 80, True, False)
            self.assertTrue(pf['can_proceed'])

            # Sub-case A: safety backup has invalid/corrupted BackupKeyBag -> stops BEFORE restore
            bad_broot = _make_verified_backup_fixture(t / 'bad_kb', info['serial'], encrypted=False, keybag=b'corrupted-keybag')
            dev1 = MockLabDevice(serial=info['serial'], supervised=False, backup_root=bad_broot)
            restore_called = []
            async def forbidden_apply(*a, **kw):
                restore_called.append(True)
                return {'restored': True}

            with patch.object(usb, 'get_identity', return_value=key), patch.object(lab, 'lab_state_path', return_value=t / 's_kb1.json'):
                with self.assertRaises(lab.LabError) as ctx:
                    await lab.run_no_erase_lab(
                        dev1, info,
                        {'dry_run': False, 'consent_checked': True, 'confirm_phrase': lab.PHRASE_CASE_1},
                        lambda *a: None, preflight_override=pf, apply_seed_fn=forbidden_apply,
                    )
            self.assertIn('BackupKeyBag', str(ctx.exception))
            self.assertEqual(restore_called, [])
            self.assertEqual(dev1.ops, ['find', 'backup'])

            # Sub-case B: safety backup missing BackupKeyBag key completely -> stops BEFORE restore
            no_kb_root = _make_verified_backup_fixture(t / 'no_kb', info['serial'], encrypted=False)
            (no_kb_root / info['serial'] / 'Manifest.plist').write_bytes(plistlib.dumps({'IsEncrypted': False}))
            dev2 = MockLabDevice(serial=info['serial'], supervised=False, backup_root=no_kb_root)
            with patch.object(usb, 'get_identity', return_value=key), patch.object(lab, 'lab_state_path', return_value=t / 's_kb2.json'):
                with self.assertRaises(lab.LabError):
                    await lab.run_no_erase_lab(
                        dev2, info,
                        {'dry_run': False, 'consent_checked': True, 'confirm_phrase': lab.PHRASE_CASE_1},
                        lambda *a: None, preflight_override=pf, apply_seed_fn=forbidden_apply,
                    )
            self.assertEqual(restore_called, [])
            self.assertEqual(dev2.ops, ['find', 'backup'])

            # Sub-case C: even if build_supervision_seed returned minimal_tlv_fallback, run_no_erase_lab refuses before restore
            good_broot = _make_verified_backup_fixture(t / 'good_kb', info['serial'], encrypted=False)
            dev3 = MockLabDevice(serial=info['serial'], supervised=False, backup_root=good_broot)
            real_build = lab.build_supervision_seed
            def fake_fallback_seed(*a, **kw):
                meta = real_build(*a, **kw)
                meta['keybag_source'] = 'minimal_tlv_fallback'
                return meta
            with patch.object(usb, 'get_identity', return_value=key),                  patch.object(lab, 'lab_state_path', return_value=t / 's_kb3.json'),                  patch.object(lab, 'build_supervision_seed', side_effect=fake_fallback_seed):
                with self.assertRaises(lab.LabError) as ctx3:
                    await lab.run_no_erase_lab(
                        dev3, info,
                        {'dry_run': False, 'consent_checked': True, 'confirm_phrase': lab.PHRASE_CASE_1},
                        lambda *a: None, preflight_override=pf, apply_seed_fn=forbidden_apply,
                    )
            self.assertIn('device_safety_backup', str(ctx3.exception))
            self.assertEqual(restore_called, [])


class Case2ReplaceExistingTests(unittest.IsolatedAsyncioTestCase):
    def _case2_info(self, product_type='iPhone10,4'):
        return {'serial': '00008020-CASE2TL', 'model': 'iPhone 8', 'ios': '16.7.16', 'name': 'TL iPhone 8', 'supervised': True, 'hw': {'product': product_type}}

    def _tl_cloud(self, **overrides):
        c = {
            'IsSupervised': True,
            'OrganizationName': 'Tech Lockdown',
            'ConfigurationSource': 2,
            'AllowPairing': True,
            'IsMDMUnremovable': False,
            'SupervisorHostCertificates': [_make_der_cert('Tech Lockdown')],
        }
        c.update(overrides)
        return c

    def _tl_profiles(self, mdm=False, block_pairing=False, force_enc=False):
        payloads = [{'PayloadType': 'com.apple.dnsSettings.managed'}]
        if mdm:
            payloads.append({'PayloadType': 'com.apple.mdm'})
        if block_pairing:
            payloads.append({'PayloadType': 'com.apple.applicationaccess', 'allowHostPairing': False})
        if force_enc:
            payloads.append({'PayloadType': 'com.apple.applicationaccess', 'forceEncryptedBackup': True})
        return {
            'OrderedIdentifiers': ['com.techlockdown.filter'],
            'ProfileMetadata': {
                'com.techlockdown.filter': {
                    'PayloadDisplayName': 'Tech Lockdown Content Filter',
                    'PayloadOrganization': 'Tech Lockdown',
                    'PayloadRemovalDisallowed': True,
                    'PayloadContent': payloads,
                }
            },
        }

    def _pf_ok(self):
        return {'encrypted': False, 'space': 'ok', 'space_msg': '30 GB free', 'backups': []}

    def _empty_valid_profiles(self):
        return {'Status': 'Acknowledged', 'OrderedIdentifiers': [], 'ProfileMetadata': {}}

    def test_case2_classification_and_specific_blockers(self):
        info = self._case2_info()
        # Case 2 with non-MDM Tech Lockdown filter profile -> allowed with warning
        rep = lab.evaluate_preflight(info, self._pf_ok(), self._tl_cloud(), self._tl_profiles(mdm=False), False, 90, True, False)
        self.assertTrue(rep['can_proceed'])
        self.assertEqual(rep['case'], lab.CASE_2_REPLACE_EXISTING)
        self.assertEqual(rep['case_info']['confirm_phrase'], lab.PHRASE_CASE_2)
        self.assertTrue(rep['profiles']['tech_lockdown_detected'])
        self.assertEqual(len(rep['profiles']['non_kg_mdm_profiles']), 0)
        self.assertTrue(any('non-KosherGuard non-MDM profile' in w for w in rep['warnings']))

        # Case 2 with existing non-KosherGuard MDM payload -> HARD BLOCK
        rep_mdm = lab.evaluate_preflight(info, self._pf_ok(), self._tl_cloud(), self._tl_profiles(mdm=True), False, 90, True, False)
        self.assertFalse(rep_mdm['can_proceed'])
        self.assertEqual(len(rep_mdm['profiles']['non_kg_mdm_profiles']), 1)
        self.assertTrue(any('non-KosherGuard MDM payload' in b and 'existing management provider' in b for b in rep_mdm['blockers']))

        # KosherGuard's own MDM payload is NOT blocked as a non-KosherGuard MDM
        kg_mdm = {
            'Status': 'Acknowledged',
            'OrderedIdentifiers': ['com.kosherguard.mdm'],
            'ProfileMetadata': {
                'com.kosherguard.mdm': {
                    'PayloadDisplayName': 'KosherGuard MDM',
                    'PayloadOrganization': 'KosherGuard',
                    'PayloadContent': [{'PayloadType': 'com.apple.mdm'}],
                }
            },
        }
        rep_kg_mdm = lab.evaluate_preflight(info, self._pf_ok(), self._tl_cloud(), kg_mdm, False, 90, True, False)
        self.assertTrue(rep_kg_mdm['can_proceed'])
        self.assertEqual(len(rep_kg_mdm['profiles']['non_kg_mdm_profiles']), 0)

        # ADE/DEP (ConfigurationSource == 1) -> HARD BLOCK
        ade = lab.evaluate_preflight(info, self._pf_ok(), self._tl_cloud(ConfigurationSource=1), self._empty_valid_profiles(), False, 90, True, False)
        self.assertFalse(ade['can_proceed'])
        self.assertTrue(any('ADE' in b or 'DEP' in b for b in ade['blockers']))

        # AllowPairing == False -> HARD BLOCK
        nopair = lab.evaluate_preflight(info, self._pf_ok(), self._tl_cloud(AllowPairing=False), self._empty_valid_profiles(), False, 90, True, False)
        self.assertFalse(nopair['can_proceed'])
        self.assertTrue(any('AllowPairing=False' in b for b in nopair['blockers']))

        # Profile allowHostPairing=False -> HARD BLOCK
        prof_nopair = lab.evaluate_preflight(info, self._pf_ok(), self._tl_cloud(), self._tl_profiles(block_pairing=True), False, 90, True, False)
        self.assertFalse(prof_nopair['can_proceed'])
        self.assertTrue(any('allowHostPairing' in b for b in prof_nopair['blockers']))

        # Profile forceEncryptedBackup=True -> HARD BLOCK
        prof_enc = lab.evaluate_preflight(info, self._pf_ok(), self._tl_cloud(), self._tl_profiles(force_enc=True), False, 90, True, False)
        self.assertFalse(prof_enc['can_proceed'])
        self.assertTrue(any('forceEncryptedBackup' in b for b in prof_enc['blockers']))

        # Already KosherGuard on THIS PC -> classified separately
        already = lab.evaluate_preflight(info, self._pf_ok(), self._tl_cloud(OrganizationName='KosherGuard'), self._empty_valid_profiles(), False, 90, True, True)
        self.assertEqual(already['case'], lab.CASE_ALREADY_KG)

    async def test_case2_blocks_live_restore_when_non_kg_mdm_installed(self):
        info = self._case2_info()
        pf_mdm = lab.evaluate_preflight(info, self._pf_ok(), self._tl_cloud(), self._tl_profiles(mdm=True), False, 90, True, False)
        self.assertFalse(pf_mdm['can_proceed'])
        dev = MockLabDevice(serial=info['serial'], supervised=True, product_type='iPhone10,4')
        with self.assertRaises(lab.LabError) as ctx:
            await lab.run_no_erase_lab(
                dev, info,
                {'dry_run': False, 'consent_checked': True, 'confirm_phrase': lab.PHRASE_CASE_2},
                lambda *a: None, preflight_override=pf_mdm,
            )
        self.assertIn('existing management provider', str(ctx.exception))
        # Even if preflight_override were tampered to can_proceed=True, live gate still refuses non-KG MDM
        tampered = dict(pf_mdm, can_proceed=True, blockers=[])
        with self.assertRaises(lab.LabError):
            await lab.run_no_erase_lab(
                dev, info,
                {'dry_run': False, 'consent_checked': True, 'confirm_phrase': lab.PHRASE_CASE_2},
                lambda *a: None, preflight_override=tampered,
            )
        self.assertEqual(dev.ops, [])

    async def test_case2_fails_closed_on_missing_or_unusable_cloud_config_or_profile_list(self):
        info = self._case2_info()
        valid_profs = self._empty_valid_profiles()
        valid_cloud = self._tl_cloud()

        # Failed/unusable profile_list must NEVER be interpreted as 0 installed profiles
        for bad_pl in (
            None,
            {},
            [],
            'error',
            {'Status': 'Error', 'OrderedIdentifiers': [], 'ProfileMetadata': {}},
            {'ProfileMetadata': 'not-a-dict'},
            {'OrderedIdentifiers': 'not-a-list', 'ProfileMetadata': {}},
            {'OrderedIdentifiers': ['missing.id'], 'ProfileMetadata': {}},
            {'OrderedIdentifiers': ['bad.meta'], 'ProfileMetadata': {'bad.meta': 'not-a-dict'}},
            {'OrderedIdentifiers': ['bad.payload'], 'ProfileMetadata': {'bad.payload': {'PayloadContent': 'not-a-list'}}},
        ):
            summary = lab.inspect_installed_profiles(bad_pl)
            self.assertFalse(summary['valid'], f'Expected invalid summary for {bad_pl!r}')
            self.assertIsNone(summary['count'], f'Failed scan must have count=None (never 0) for {bad_pl!r}')
            rep = lab.evaluate_preflight(info, self._pf_ok(), valid_cloud, bad_pl, False, 90, True, False)
            self.assertFalse(rep['can_proceed'], f'Case 2 must block on unusable profile_list {bad_pl!r}')
            self.assertTrue(any('get_profile_list()' in b for b in rep['blockers']))

        # Failed/unusable cloud_cfg must block Case 2
        for bad_cloud in (None, {}, [], 'error', {'OrganizationName': 'Tech Lockdown'}, {'IsSupervised': False}):
            rep = lab.evaluate_preflight(info, self._pf_ok(), bad_cloud, valid_profs, False, 90, True, False)
            self.assertFalse(rep['can_proceed'], f'Case 2 must block on unusable cloud_cfg {bad_cloud!r}')
            self.assertTrue(any('get_cloud_configuration()' in b for b in rep['blockers']))

        # Test run_lab_preflight directly when MobileConfigService methods raise exceptions
        class FakeClient:
            async def get_value(self, domain=None, key=None):
                if domain == 'com.apple.fmip':
                    return False
                if domain == 'com.apple.mobile.battery':
                    return {'BatteryCurrentCapacity': 90, 'ExternalConnected': True}
                return None

        class FakePreflightDev:
            client = FakeClient()
            async def preflight(self):
                return {'encrypted': False, 'space': 'ok', 'space_msg': '30 GB free', 'backups': []}

        import pymobiledevice3.services.mobile_config as mc_mod

        class FailingProfileMC:
            def __init__(self, *a): pass
            async def __aenter__(self): return self
            async def __aexit__(self, *a): pass
            async def get_cloud_configuration(self): return valid_cloud
            async def get_profile_list(self): raise RuntimeError('GetProfileList USB timeout')

        with patch.object(mc_mod, 'MobileConfigService', FailingProfileMC):
            pf_fail_prof = await lab.run_lab_preflight(FakePreflightDev(), info)
        self.assertFalse(pf_fail_prof['can_proceed'])
        self.assertFalse(pf_fail_prof['profiles']['valid'])
        self.assertIsNone(pf_fail_prof['profiles']['count'])
        self.assertTrue(any('get_profile_list()' in b for b in pf_fail_prof['blockers']))

        class FailingCloudMC:
            def __init__(self, *a): pass
            async def __aenter__(self): return self
            async def __aexit__(self, *a): pass
            async def get_cloud_configuration(self): raise RuntimeError('GetCloudConfiguration refused')
            async def get_profile_list(self): return valid_profs

        with patch.object(mc_mod, 'MobileConfigService', FailingCloudMC):
            pf_fail_cloud = await lab.run_lab_preflight(FakePreflightDev(), info)
        self.assertFalse(pf_fail_cloud['can_proceed'])
        self.assertFalse(pf_fail_cloud['before_cloud']['valid'])
        self.assertTrue(any('get_cloud_configuration()' in b for b in pf_fail_cloud['blockers']))

        # Live mode refuses both failed preflights with zero USB ops
        dev = MockLabDevice(serial=info['serial'], supervised=True, product_type='iPhone10,4')
        for bad_pf in (pf_fail_prof, pf_fail_cloud):
            with self.assertRaises(lab.LabError):
                await lab.run_no_erase_lab(
                    dev, info,
                    {'dry_run': False, 'consent_checked': True, 'confirm_phrase': lab.PHRASE_CASE_2},
                    lambda *a: None, preflight_override=bad_pf,
                )
        self.assertEqual(dev.ops, [])

    async def test_case2_mock_replace_verified_and_reports_remaining_profiles(self):
        with tempfile.TemporaryDirectory() as td:
            t = Path(td)
            key = _make_keybag_pem(t)
            info = self._case2_info()
            broot = _make_verified_backup_fixture(t / 'backup', info['serial'])
            dev = MockLabDevice(serial=info['serial'], supervised=True, backup_root=broot, product_type='iPhone10,4')
            pf = lab.evaluate_preflight(info, self._pf_ok(), self._tl_cloud(), self._tl_profiles(), False, 90, True, False)

            async def fake_apply(d, seed_root, udid, prog):
                d.ops.append('apply_partial_seed')
                return {'restored': True, 'restarted': True, 'options': lab.partial_restore_options(udid)}

            async def fake_verify_ok(d, kp, case, before_cloud, org):
                d.ops.append('verify_post')
                return {
                    'verdict': 'verified_replaced',
                    'verified': True,
                    'checks': {
                        'lockdown_supervised': True, 'cloud_is_supervised': True,
                        'organization_is_kosherguard': True, 'cert_matches_this_pc': True,
                        'escalate_accepted': True, 'escalate_error': '',
                        'previous_org': 'Tech Lockdown', 'previous_org_replaced': True,
                        'previous_certs_removed': True, 'lingering_old_certs': [],
                    },
                    'after_cloud': {'IsSupervised': True, 'OrganizationName': 'KosherGuard', 'ConfigurationSource': 2, 'AllowPairing': True, 'cert_fingerprints': ['kgcert123'], 'cert_matches_this_pc': True},
                    'remaining_profiles': lab.inspect_installed_profiles(self._tl_profiles()),
                }

            with patch.object(usb, 'get_identity', return_value=key), patch.object(lab, 'lab_state_path', return_value=t / 's.json'):
                # Rejects Case 1 phrase on Case 2 phone
                with self.assertRaises(lab.LabError):
                    await lab.run_no_erase_lab(dev, info, {'dry_run': False, 'consent_checked': True, 'confirm_phrase': lab.PHRASE_CASE_1}, lambda *a: None, preflight_override=pf)
                res = await lab.run_no_erase_lab(
                    dev, info,
                    {'dry_run': False, 'consent_checked': True, 'confirm_phrase': lab.PHRASE_CASE_2},
                    lambda *a: None,
                    preflight_override=pf,
                    apply_seed_fn=fake_apply,
                    verify_post_fn=fake_verify_ok,
                )
            self.assertTrue(res['verified'])
            self.assertEqual(res['verdict'], 'verified_replaced')
            self.assertTrue(any('Tech Lockdown Content Filter' in n for n in res['notes']))

    async def test_case2_real_verify_post_restore_handles_ignored_overwrite_and_failed_escalate(self):
        with tempfile.TemporaryDirectory() as td:
            t = Path(td)
            key = _make_keybag_pem(t)
            from cryptography import x509
            from cryptography.hazmat.primitives.serialization import Encoding
            kg_der = x509.load_pem_x509_certificate(key.read_bytes()).public_bytes(Encoding.DER)
            tl_der = _make_der_cert('Tech Lockdown')
            tl_fp = hashlib.sha256(tl_der).hexdigest()
            before_cloud = {
                'valid': True,
                'IsSupervised': True,
                'OrganizationName': 'Tech Lockdown',
                'previous_org': 'Tech Lockdown',
                'cert_fingerprints': [tl_fp],
                'previous_cert_fingerprints': [tl_fp],
                'cert_matches_this_pc': False,
            }

            class FakeDev:
                client = object()
                async def _is_supervised(self): return True

            # Sub-case A: iOS ignored overwrite (still Tech Lockdown)
            class IgnoredMC:
                def __init__(self, *a): pass
                async def __aenter__(self): return self
                async def __aexit__(self, *a): pass
                async def get_cloud_configuration(self):
                    return {'IsSupervised': True, 'OrganizationName': 'Tech Lockdown', 'SupervisorHostCertificates': [tl_der]}
                async def get_profile_list(self): return self._profs
                async def escalate(self, kp): raise RuntimeError('Invalid supervision key')
            IgnoredMC._profs = self._tl_profiles()

            import pymobiledevice3.services.mobile_config as mc_mod
            with patch.object(mc_mod, 'MobileConfigService', IgnoredMC):
                r_ignored = await lab.verify_post_restore(FakeDev(), key, lab.CASE_2_REPLACE_EXISTING, before_cloud)
            self.assertFalse(r_ignored['verified'])
            self.assertEqual(r_ignored['verdict'], 'not_applied')
            self.assertFalse(r_ignored['checks']['escalate_accepted'])
            self.assertFalse(r_ignored['checks']['previous_certs_removed'])

            # Sub-case B: Org changed to KosherGuard & cert added, BUT escalate rejected -> partial_or_unconfirmed
            class PartialMC(IgnoredMC):
                async def get_cloud_configuration(self):
                    return {'IsSupervised': True, 'OrganizationName': 'KosherGuard', 'SupervisorHostCertificates': [kg_der]}
            with patch.object(mc_mod, 'MobileConfigService', PartialMC):
                r_partial = await lab.verify_post_restore(FakeDev(), key, lab.CASE_2_REPLACE_EXISTING, before_cloud)
            self.assertFalse(r_partial['verified'])
            self.assertEqual(r_partial['verdict'], 'partial_or_unconfirmed')

            # Sub-case C: Org replaced, old cert gone, new cert matches, AND escalate succeeds -> verified_replaced
            class SuccessMC(PartialMC):
                async def escalate(self, kp): return True
            with patch.object(mc_mod, 'MobileConfigService', SuccessMC):
                r_ok = await lab.verify_post_restore(FakeDev(), key, lab.CASE_2_REPLACE_EXISTING, before_cloud)
            self.assertTrue(r_ok['verified'])
            self.assertEqual(r_ok['verdict'], 'verified_replaced')
            self.assertTrue(r_ok['checks']['escalate_accepted'])
            self.assertTrue(r_ok['checks']['previous_certs_removed'])

    def test_case2_validate_cloud_configuration_strict_requirements(self):
        valid_der = _make_der_cert('Tech Lockdown')
        valid_der_2 = _make_der_cert('Other Supervisor')

        # Valid single-cert and multi-cert Case 2 cloud configurations pass
        ok, err = lab.validate_cloud_configuration(self._tl_cloud(), require_supervised=True)
        self.assertTrue(ok, err)
        ok2, err2 = lab.validate_cloud_configuration(
            self._tl_cloud(SupervisorHostCertificates=[valid_der, valid_der_2]),
            require_supervised=True,
        )
        self.assertTrue(ok2, err2)

        # Unsupervised False passes only when require_supervised=False
        self.assertTrue(lab.validate_cloud_configuration({'IsSupervised': False}, require_supervised=False)[0])
        self.assertFalse(lab.validate_cloud_configuration({'IsSupervised': False}, require_supervised=True)[0])

        # Every missing / malformed / non-strict field must fail Case 2 validation & preflight
        bad_clouds = [
            # Non-True / non-bool IsSupervised
            self._tl_cloud(IsSupervised=False),
            self._tl_cloud(IsSupervised=1),
            self._tl_cloud(IsSupervised='true'),
            self._tl_cloud(IsSupervised=None),
            {k: v for k, v in self._tl_cloud().items() if k != 'IsSupervised'},
            # Missing / empty / whitespace / non-string OrganizationName
            {k: v for k, v in self._tl_cloud().items() if k != 'OrganizationName'},
            self._tl_cloud(OrganizationName=None),
            self._tl_cloud(OrganizationName=''),
            self._tl_cloud(OrganizationName='   \t\n  '),
            self._tl_cloud(OrganizationName=123),
            # Missing / empty / non-list / malformed SupervisorHostCertificates
            {k: v for k, v in self._tl_cloud().items() if k != 'SupervisorHostCertificates'},
            self._tl_cloud(SupervisorHostCertificates=None),
            self._tl_cloud(SupervisorHostCertificates=[]),
            self._tl_cloud(SupervisorHostCertificates=valid_der),       # bytes instead of list
            self._tl_cloud(SupervisorHostCertificates={'cert': valid_der}),
            self._tl_cloud(SupervisorHostCertificates=['not-bytes']),
            self._tl_cloud(SupervisorHostCertificates=[12345]),
            self._tl_cloud(SupervisorHostCertificates=[None]),
            self._tl_cloud(SupervisorHostCertificates=[b'']),
            self._tl_cloud(SupervisorHostCertificates=[b'not-a-valid-der-cert']),
            self._tl_cloud(SupervisorHostCertificates=[valid_der[:24]]),  # truncated DER
            self._tl_cloud(SupervisorHostCertificates=[valid_der, b'corrupted-second-cert']),
        ]
        info = self._case2_info()
        for idx, bad_c in enumerate(bad_clouds):
            ok_c, reason = lab.validate_cloud_configuration(bad_c, require_supervised=True)
            self.assertFalse(ok_c, f'bad_clouds[{idx}] unexpectedly passed validate_cloud_configuration: {bad_c!r}')
            self.assertTrue(bool(reason))
            rep = lab.evaluate_preflight(info, self._pf_ok(), bad_c, self._empty_valid_profiles(), False, 90, True, False)
            self.assertFalse(rep['can_proceed'], f'bad_clouds[{idx}] must block Case 2 preflight')
            self.assertFalse(rep['before_cloud']['valid'])
            self.assertEqual(rep['before_cloud']['previous_cert_fingerprints'], [])

        # Valid preflight records original OrganizationName and SHA-256 certificate fingerprints
        ok_rep = lab.evaluate_preflight(info, self._pf_ok(), self._tl_cloud(), self._empty_valid_profiles(), False, 90, True, False)
        self.assertTrue(ok_rep['can_proceed'])
        self.assertEqual(ok_rep['before_cloud']['OrganizationName'], 'Tech Lockdown')
        self.assertEqual(ok_rep['before_cloud']['previous_org'], 'Tech Lockdown')
        expected_fp = hashlib.sha256(valid_der).hexdigest()
        self.assertEqual(ok_rep['before_cloud']['cert_fingerprints'], [expected_fp])
        self.assertEqual(ok_rep['before_cloud']['previous_cert_fingerprints'], [expected_fp])

    async def test_case2_live_mode_blocks_tampered_preflight_and_persists_original_metadata_before_write(self):
        info = self._case2_info()
        valid_pf = lab.evaluate_preflight(info, self._pf_ok(), self._tl_cloud(), self._empty_valid_profiles(), False, 90, True, False)
        self.assertTrue(valid_pf['can_proceed'])
        valid_bc = dict(valid_pf['before_cloud'])

        # All tampered Case 2 preflight_override variants MUST fail BEFORE dev.find() / backup / restore
        tampered_variants = [
            # Missing / empty OrganizationName
            dict(valid_pf, before_cloud=dict(valid_bc, OrganizationName='', previous_org='')),
            dict(valid_pf, before_cloud=dict(valid_bc, OrganizationName='   ', previous_org='   ')),
            dict(valid_pf, before_cloud=dict(valid_bc, OrganizationName=None, previous_org=None)),
            # Missing / empty / malformed certificate fingerprints
            dict(valid_pf, before_cloud=dict(valid_bc, cert_fingerprints=[], previous_cert_fingerprints=[])),
            dict(valid_pf, before_cloud={k: v for k, v in valid_bc.items() if k not in ('cert_fingerprints', 'previous_cert_fingerprints')}),
            dict(valid_pf, before_cloud=dict(valid_bc, cert_fingerprints=['not-a-hex-fp'], previous_cert_fingerprints=['not-a-hex-fp'])),
            dict(valid_pf, before_cloud=dict(valid_bc, cert_fingerprints=['a' * 64], previous_cert_fingerprints=['b' * 64])),
            # Non-strict IsSupervised or valid=False
            dict(valid_pf, before_cloud=dict(valid_bc, IsSupervised=1)),
            dict(valid_pf, before_cloud=dict(valid_bc, IsSupervised=False)),
            dict(valid_pf, before_cloud=dict(valid_bc, valid=False)),
            # Tampered ADE/DEP or AllowPairing=False with forced can_proceed=True
            dict(valid_pf, before_cloud=dict(valid_bc, ConfigurationSource=1)),
            dict(valid_pf, before_cloud=dict(valid_bc, AllowPairing=False)),
            # Tampered case downgrade: trying to run a supervised device as Case 1
            dict(valid_pf, case=lab.CASE_1_UNSUPERVISED, case_info={'case': lab.CASE_1_UNSUPERVISED, 'title': 'Fake Case 1', 'confirm_phrase': lab.PHRASE_CASE_1}),
        ]
        for idx, tpf in enumerate(tampered_variants):
            dev = MockLabDevice(serial=info['serial'], supervised=True, product_type='iPhone10,4')
            phrase = tpf['case_info']['confirm_phrase']
            with self.assertRaises(lab.LabError, msg=f'tampered_variants[{idx}] must be blocked'):
                await lab.run_no_erase_lab(
                    dev, info,
                    {'dry_run': False, 'consent_checked': True, 'confirm_phrase': phrase},
                    lambda *a: None, preflight_override=tpf,
                )
            self.assertEqual(dev.ops, [], f'No USB ops allowed for tampered_variants[{idx}]')

        # Valid Case 2 live run MUST save original org and cert fingerprints to state BEFORE backup_to_pc runs!
        with tempfile.TemporaryDirectory() as td:
            t = Path(td)
            key = _make_keybag_pem(t)
            broot = _make_verified_backup_fixture(t / 'backups', info['serial'])
            state_file = t / 'lab-state.json'
            snapshot_before_backup = {}

            def capture_state_before_backup():
                snapshot_before_backup.update(lab.load_lab_state())

            dev = MockLabDevice(
                serial=info['serial'], supervised=True, backup_root=broot,
                product_type='iPhone10,4', on_backup=capture_state_before_backup,
            )

            async def fake_apply(d, seed_root, udid, prog):
                return {'restored': True}

            async def fake_verify(d, kp, case, before_cloud, org):
                return {
                    'verdict': 'verified_replaced', 'verified': True,
                    'checks': {'cert_matches_this_pc': True, 'escalate_accepted': True, 'previous_org_replaced': True, 'previous_certs_removed': True},
                    'after_cloud': {'IsSupervised': True, 'OrganizationName': org, 'cert_fingerprints': ['c' * 64], 'cert_matches_this_pc': True},
                    'remaining_profiles': lab.inspect_installed_profiles(self._empty_valid_profiles()),
                }

            with patch.object(usb, 'get_identity', return_value=key), patch.object(lab, 'lab_state_path', return_value=state_file):
                res = await lab.run_no_erase_lab(
                    dev, info,
                    {'dry_run': False, 'consent_checked': True, 'confirm_phrase': lab.PHRASE_CASE_2},
                    lambda *a: None, preflight_override=valid_pf, apply_seed_fn=fake_apply, verify_post_fn=fake_verify,
                )
            self.assertTrue(res['verified'])
            expected_fp = hashlib.sha256(_make_der_cert('Tech Lockdown')).hexdigest()
            self.assertEqual(snapshot_before_backup.get('original_organization'), 'Tech Lockdown')
            self.assertEqual(snapshot_before_backup.get('previous_cert_fingerprints'), [expected_fp])
            self.assertEqual(snapshot_before_backup.get('device_model_id'), 'iPhone10,4')

    async def test_case2_verify_post_restore_refuses_verified_replaced_without_recorded_original_certs(self):
        with tempfile.TemporaryDirectory() as td:
            t = Path(td)
            key = _make_keybag_pem(t)
            from cryptography import x509
            from cryptography.hazmat.primitives.serialization import Encoding
            kg_der = x509.load_pem_x509_certificate(key.read_bytes()).public_bytes(Encoding.DER)

            class FakeDev:
                client = object()
                async def _is_supervised(self): return True

            class PerfectAfterMC:
                def __init__(self, *a): pass
                async def __aenter__(self): return self
                async def __aexit__(self, *a): pass
                async def get_cloud_configuration(self):
                    return {'IsSupervised': True, 'OrganizationName': 'KosherGuard', 'SupervisorHostCertificates': [kg_der]}
                async def get_profile_list(self):
                    return {'Status': 'Acknowledged', 'OrderedIdentifiers': [], 'ProfileMetadata': {}}
                async def escalate(self, kp):
                    return True

            import pymobiledevice3.services.mobile_config as mc_mod
            missing_before_cases = [
                None,
                {},
                {'IsSupervised': True, 'OrganizationName': 'Tech Lockdown', 'cert_fingerprints': []},
                {'IsSupervised': True, 'OrganizationName': 'Tech Lockdown', 'previous_cert_fingerprints': []},
                {'IsSupervised': True, 'OrganizationName': 'Tech Lockdown'},
                {'IsSupervised': True, 'OrganizationName': 'Tech Lockdown', 'cert_fingerprints': ['not-valid-hex']},
                {'IsSupervised': True, 'OrganizationName': '', 'cert_fingerprints': ['a' * 64]},
                {'valid': False, 'IsSupervised': True, 'OrganizationName': 'Tech Lockdown', 'cert_fingerprints': ['a' * 64]},
            ]
            with patch.object(mc_mod, 'MobileConfigService', PerfectAfterMC):
                for idx, bad_before in enumerate(missing_before_cases):
                    res = await lab.verify_post_restore(FakeDev(), key, lab.CASE_2_REPLACE_EXISTING, bad_before)
                    self.assertFalse(res['verified'], f'Case {idx} must NOT verify without recorded original cert fingerprints')
                    self.assertNotEqual(res['verdict'], 'verified_replaced', f'Case {idx} must NEVER return verified_replaced')
                    self.assertFalse(res['checks']['previous_certs_removed'], f'Case {idx} must NOT claim previous_certs_removed=True')
                    self.assertFalse(res['checks']['previous_certs_recorded'], f'Case {idx} must report previous_certs_recorded=False')
                    self.assertIn('previous_certs_error', res['checks'])


class SafetyIsolationAndRecoveryTests(unittest.IsolatedAsyncioTestCase):
    def test_no_erase_or_silent_profile_removal_anywhere_in_no_erase_lab(self):
        src = (Path(__file__).parents[1] / 'no_erase_lab.py').read_text(encoding='utf-8')
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute):
                self.assertNotIn('erase', node.attr.lower(), f'Forbidden erase attribute found: {node.attr}')
                self.assertNotIn('remove_profile', node.attr.lower(), f'Forbidden profile removal attribute found: {node.attr}')
            if isinstance(node, ast.Name):
                self.assertNotIn('erase_device', node.id.lower())
                self.assertNotIn('remove_profile', node.id.lower())

    def test_separate_state_file_from_build24(self):
        import setup_engine as engine
        self.assertNotEqual(lab.lab_state_path(), engine.state_path())

    def test_recovery_guide_and_backup_verification(self):
        guide = lab.build_recovery_guide({'phase': 'restoring_seed', 'case': lab.CASE_2_REPLACE_EXISTING, 'safety_backup_dir': '/tmp/bak'}, 'ErrorCode 208')
        joined = '\n'.join(guide)
        self.assertIn('NEVER tap "Erase and Start Over"', joined)
        self.assertIn('Error 208', joined)
        self.assertIn('Case 2 note', joined)

        with tempfile.TemporaryDirectory() as td:
            root = _make_verified_backup_fixture(Path(td) / 'bak', 'UDID-REC')
            v = lab.verify_saved_safety_backup(root, 'UDID-REC')
            self.assertEqual(v['missing'], 0)
            (root / 'UDID-REC' / 'aa' / 'aa001').unlink()
            with self.assertRaises(usb.BackupError):
                lab.verify_saved_safety_backup(root, 'UDID-REC')

    async def test_restore_safety_backup_recovery_guard(self):
        with tempfile.TemporaryDirectory() as td:
            udid = 'UDID-REC2'
            root = _make_verified_backup_fixture(Path(td) / 'bak', udid)
            dev = MockLabDevice(serial=udid, supervised=False, backup_root=root)
            info = {'serial': udid}
            # Wrong phrase rejected
            with self.assertRaises(lab.LabError):
                await lab.restore_safety_backup_recovery(dev, info, root, 'WRONG', lambda *a: None)
            self.assertEqual(dev.ops, [])
            # Exact phrase succeeds
            res = await lab.restore_safety_backup_recovery(dev, info, root, lab.PHRASE_RESTORE_SAFETY, lambda *a: None)
            self.assertTrue(res['lab_recovery'])
            self.assertEqual(dev.ops, ['find', 'restore_safety_backup'])

    def test_offline_self_test(self):
        r = lab.self_test()
        self.assertTrue(r['passed'])
        self.assertTrue(r['seed_verified'])
        self.assertTrue(r['ios16_supported'])
        self.assertTrue(r['exact_ios16_7_16_only'])
        self.assertTrue(r['iphone8_model_only'])
        self.assertTrue(r['case2_cloud_validation_strict'])
        self.assertTrue(r['ios27_blocked'])


if __name__ == '__main__':
    unittest.main()
