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
    def __init__(self, serial='00008020-TESTIPHONE8', supervised=False, backup_root: Path | None = None):
        self.serial = serial
        self.supervised = supervised
        self.backup_root = backup_root
        self.ops = []
        self.restore_calls = []

    async def find(self):
        self.ops.append('find')
        return {'serial': self.serial, 'model': 'iPhone 8', 'ios': '16.7.16', 'name': 'Test iPhone 8', 'supervised': self.supervised}

    async def backup_to_pc(self, progress, password=''):
        self.ops.append('backup')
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


class VersionCompatibilityTests(unittest.TestCase):
    def test_ios_16_7_16_is_target(self):
        r = lab.check_ios_version('16.7.16')
        self.assertTrue(r['ok'])
        self.assertEqual(r['tier'], 'target_ios16')
        self.assertEqual(r['parsed'], (16, 7, 16))

    def test_ios_16_0_and_15_allowed(self):
        self.assertEqual(lab.check_ios_version('16.0')['tier'], 'target_ios16')
        r15 = lab.check_ios_version('15.8.3')
        self.assertTrue(r15['ok'])
        self.assertEqual(r15['tier'], 'ios15_warn')

    def test_ios_17_to_26_warns(self):
        for v in ('17.2.1', '18.5', '26.1'):
            r = lab.check_ios_version(v)
            self.assertTrue(r['ok'])
            self.assertEqual(r['tier'], 'ios17_26_warn')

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


class Case1UnsupervisedTests(unittest.IsolatedAsyncioTestCase):
    def _case1_info(self):
        return {'serial': '00008020-CASE1PHONE', 'model': 'iPhone 8', 'ios': '16.7.16', 'name': 'Spare iPhone 8', 'supervised': False}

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
                return {'serial': info['serial'] if len(calls) == 1 else 'DIFFERENT-PHONE', 'supervised': False}
            dev_swap.find = swapped_find
            with patch.object(usb, 'get_identity', return_value=key), patch.object(lab, 'lab_state_path', return_value=t / 's2.json'):
                with self.assertRaises(lab.LabError):
                    await lab.run_no_erase_lab(
                        dev_swap, info,
                        {'dry_run': False, 'consent_checked': True, 'confirm_phrase': lab.PHRASE_CASE_1},
                        lambda *a: None, preflight_override=pf,
                    )
            self.assertEqual(dev_swap.ops, ['find', 'backup', 'find'])


class Case2ReplaceExistingTests(unittest.IsolatedAsyncioTestCase):
    def _case2_info(self):
        return {'serial': '00008020-CASE2TL', 'model': 'iPhone 8', 'ios': '16.7.16', 'name': 'TL iPhone 8', 'supervised': True}

    def _tl_cloud(self, **overrides):
        c = {
            'IsSupervised': True,
            'OrganizationName': 'Tech Lockdown',
            'ConfigurationSource': 2,
            'AllowPairing': True,
            'IsMDMUnremovable': False,
            'SupervisorHostCertificates': [b'tech-lockdown-der-cert-bytes'],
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

    def test_case2_classification_and_specific_blockers(self):
        info = self._case2_info()
        # Standard Tech Lockdown supervised phone -> Case 2 with warnings (not blocked if pairing/encryption OK)
        rep = lab.evaluate_preflight(info, self._pf_ok(), self._tl_cloud(), self._tl_profiles(mdm=True), False, 90, True, False)
        self.assertTrue(rep['can_proceed'])
        self.assertEqual(rep['case'], lab.CASE_2_REPLACE_EXISTING)
        self.assertEqual(rep['case_info']['confirm_phrase'], lab.PHRASE_CASE_2)
        self.assertTrue(rep['profiles']['tech_lockdown_detected'])
        self.assertEqual(len(rep['profiles']['mdm_profiles']), 1)
        self.assertTrue(any('Existing MDM profile' in w for w in rep['warnings']))

        # ADE/DEP (ConfigurationSource == 1) -> HARD BLOCK
        ade = lab.evaluate_preflight(info, self._pf_ok(), self._tl_cloud(ConfigurationSource=1), {}, False, 90, True, False)
        self.assertFalse(ade['can_proceed'])
        self.assertTrue(any('ADE' in b or 'DEP' in b for b in ade['blockers']))

        # AllowPairing == False -> HARD BLOCK
        nopair = lab.evaluate_preflight(info, self._pf_ok(), self._tl_cloud(AllowPairing=False), {}, False, 90, True, False)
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
        already = lab.evaluate_preflight(info, self._pf_ok(), self._tl_cloud(OrganizationName='KosherGuard'), {}, False, 90, True, True)
        self.assertEqual(already['case'], lab.CASE_ALREADY_KG)

    async def test_case2_mock_replace_verified_and_reports_remaining_profiles(self):
        with tempfile.TemporaryDirectory() as td:
            t = Path(td)
            key = _make_keybag_pem(t)
            info = self._case2_info()
            broot = _make_verified_backup_fixture(t / 'backup', info['serial'])
            dev = MockLabDevice(serial=info['serial'], supervised=True, backup_root=broot)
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
            tl_der = b'old-tech-lockdown-cert'
            before_cloud = {
                'IsSupervised': True, 'OrganizationName': 'Tech Lockdown',
                'cert_fingerprints': [hashlib.sha256(tl_der).hexdigest()[:16]],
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


class SafetyIsolationAndRecoveryTests(unittest.IsolatedAsyncioTestCase):
    def test_no_erase_calls_anywhere_in_no_erase_lab(self):
        src = (Path(__file__).parents[1] / 'no_erase_lab.py').read_text(encoding='utf-8')
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute):
                self.assertNotIn('erase', node.attr.lower(), f'Forbidden erase attribute found: {node.attr}')
            if isinstance(node, ast.Name):
                self.assertNotIn('erase_device', node.id.lower())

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
        self.assertTrue(r['ios27_blocked'])


if __name__ == '__main__':
    unittest.main()
