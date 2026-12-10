"""Offline INTEGRATION tests: actual setup/URL/writer/parser modules.
All capture metadata, identity, certificates and keybags are SYNTHETIC fixtures.
Passing proves no Windows/device/server behavior or restore safety.
"""
import copy
from dataclasses import replace
import json
import os
from pathlib import Path
import plistlib
import tempfile
import unittest
from unittest.mock import patch
import offline_stage as s


def binary(value):
    return plistlib.dumps(value, fmt=plistlib.FMT_BINARY, sort_keys=True)

class Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.output = self.root/'stage'
        self.current = {'IsSupervised': True,
            'SupervisorHostCertificates': [b'SYNTHETIC-CERT-NOT-REAL'],
            'OrganizationMagic': 'SYNTHETIC-ORG', 'ConfigurationSource': 2,
            'IsMandatory': True, 'IsMDMUnremovable': True,
            'Unrelated': {'opaque': b'keep'}, 'PostSetupProfileWasInstalled': False}
        self.kw = dict(source_cloud_plist=binary(self.current),
            info=binary({'Synthetic': True}),
            status=binary({'SnapshotState':'finished','IsFullBackup':False}),
            manifest=binary({'IsEncrypted':False,'BackupKeyBag':b'SYNTHETIC-NOT-A-VALID-DEVICE-KEYBAG'}),
            enrollment_entrypoint='https://mdm.kosherguard.xyz/mdm/ade/enroll',
            known_mdm_urls=['https://mdm.kosherguard.xyz/mdm','https://mdm.kosherguard.xyz/checkin'],
            assertions=s.Assertions(True,True,True,True,True,True,True,False))

    def build(self):
        return s.assemble(self.output,self.current,**self.kw)

    def test_actual_modules_end_to_end_and_preservation(self):
        original=copy.deepcopy(self.current)
        result=self.build()
        self.assertEqual(self.current,original)
        self.assertEqual({p.name for p in self.output.iterdir()},s.NAMES)
        for name,key in [('Info.plist','info'),('Manifest.plist','manifest'),('Status.plist','status')]:
            self.assertEqual((self.output/name).read_bytes(),self.kw[key])
        payload=(self.output/s.PAYLOAD_NAME).read_bytes()
        cloud=plistlib.loads(payload)
        self.assertEqual(cloud['ConfigurationURL'],self.kw['enrollment_entrypoint'])
        for key in set(original)-s.CHANGES:self.assertEqual(cloud[key],original[key])
        self.assertTrue(all(cloud[k] is False for k in s.CHANGES-{'ConfigurationURL'}))
        self.assertEqual(len(s.mbdb.parse_mbdb((self.output/'Manifest.mbdb').read_bytes(),payload)),4)
        self.assertEqual(len(result.validate_staged()),64)
        self.assertEqual(result.validate_staged(),result.validate_staged())

    def test_each_gate_defaults_and_strict_boolean_types(self):
        baseline=self.kw['assertions']
        for key in vars(baseline):
            with self.subTest(key=key):
                self.kw['assertions']=replace(baseline,**{key:key=='unresolved_attempt'})
                with self.assertRaises(s.StageError):self.build()
                self.assertFalse(self.output.exists())
        for bad in [None,s.Assertions(),replace(baseline,current_state_fresh=1)]:
            self.kw['assertions']=bad
            with self.assertRaises(s.StageError):self.build()
        self.assertFalse(self.output.exists())

    def test_server_route_does_not_prove_contract(self):
        self.kw['assertions']=replace(self.kw['assertions'],entrypoint_contract_verified=False)
        with self.assertRaises(s.StageError):self.build()
        self.assertFalse(self.output.exists())

    def test_source_must_match_cloud_and_be_plist(self):
        for source in [binary({}),b'broken',b'',binary([])]:
            self.kw['source_cloud_plist']=source
            with self.assertRaises(s.StageError):self.build()
        self.assertFalse(self.output.exists())

    def test_status_not_normalized_or_encryption_bypassed(self):
        good_status,good_manifest=self.kw['status'],self.kw['manifest']
        for status in [{'SnapshotState':'finished','IsFullBackup':True},{'SnapshotState':'new','IsFullBackup':False}]:
            self.kw['status']=binary(status)
            with self.assertRaises(s.StageError):self.build()
        self.kw['status']=good_status
        for manifest in [{'IsEncrypted':True,'BackupKeyBag':b'x'},{'IsEncrypted':False,'BackupKeyBag':b''},{'BackupKeyBag':b'x'}]:
            self.kw['manifest']=binary(manifest)
            with self.assertRaises(s.StageError):self.build()
        self.kw['manifest']=good_manifest
        self.assertFalse(self.output.exists())

    def test_known_communication_endpoints_rejected(self):
        for url in self.kw['known_mdm_urls']+['http://vendor.com/enroll','https://user@vendor.com/enroll']:
            self.kw['enrollment_entrypoint']=url
            with self.assertRaises(s.StageError):self.build()
        self.assertFalse(self.output.exists())

    def test_every_member_tampering_and_extras_detected(self):
        result=self.build()
        for name in s.NAMES:
            with self.subTest(name=name):
                path=self.output/name;old=path.read_bytes()
                path.write_bytes(old+b'tampered')
                with self.assertRaises(s.StageError):result.validate_staged()
                path.write_bytes(old)
        extra=self.output/'extra';extra.write_bytes(b'x')
        with self.assertRaises(s.StageError):result.validate_staged()
        extra.unlink();self.assertTrue(result.validate_staged())

    def test_structurally_valid_metadata_tamper_rejected_by_baseline(self):
        result=self.build()
        (self.output/'Info.plist').write_bytes(binary({'Synthetic':True,'Extra':1}))
        with self.assertRaises(s.StageError):result.validate_staged()

    def test_existing_output_never_overwritten(self):
        self.output.mkdir();marker=self.output/'original';marker.write_bytes(b'keep')
        with self.assertRaises(s.StageError):self.build()
        self.assertEqual(marker.read_bytes(),b'keep')

    def test_link_and_junction_shape_rejected(self):
        result=self.build();path=self.output/'Info.plist';saved=path.read_bytes()
        outside=self.root/'external';outside.write_bytes(saved);path.unlink()
        try:path.symlink_to(outside)
        except (OSError,NotImplementedError):self.skipTest('symlinks unavailable')
        with self.assertRaises(s.StageError):result.validate_staged()
        self.assertEqual(outside.read_bytes(),saved)

    def test_hardlinks_rejected(self):
        result=self.build()
        try:os.link(self.output/'Info.plist',self.root/'hardlink')
        except (OSError,NotImplementedError):self.skipTest('hardlinks unavailable')
        with self.assertRaises(s.StageError):result.validate_staged()

    def test_parent_links_and_traversal_rejected(self):
        link=self.root/'link'
        try:link.symlink_to(self.root,target_is_directory=True)
        except (OSError,NotImplementedError):self.skipTest('symlinks unavailable')
        self.output=link/'stage'
        with self.assertRaises(s.StageError):self.build()
        self.output=self.root/'missing'/'..'/'stage'
        with self.assertRaises(s.StageError):self.build()
        self.assertFalse((self.root/'stage').exists())

    def test_read_cap(self):
        result=self.build()
        with patch.object(s,'MAX_FILE',4):
            with self.assertRaises(s.StageError):result.validate_staged()

    def test_reports_no_private_values_and_no_live_claim(self):
        result=self.build();report=json.dumps(result.report)
        for private in ['https://','kosherguard','SYNTHETIC',self.root.name]:self.assertNotIn(private,report)
        self.assertTrue(all(v is False for v in result.report.values() if type(v) is bool))

    def test_dependency_cannot_change_unrelated_fields(self):
        actual=s.setup.prepare
        def bad(*args,**kwargs):
            value,report=actual(*args,**kwargs);value['Unrelated']='changed';return value,report
        with patch.object(s.setup,'prepare',bad):
            with self.assertRaises(s.StageError):self.build()
        self.assertFalse(self.output.exists())

    def test_writer_failure_is_redacted_and_never_retried(self):
        def broken(output,*args,**kwargs):
            output.mkdir();(output/'partial').write_bytes(b'fixture')
            raise RuntimeError('SYNTHETIC-SECRET-DO-NOT-ECHO')
        with patch.object(s.mbdb,'write_candidate',side_effect=broken) as writer:
            with self.assertRaises(s.StageError) as result:self.build()
            self.assertEqual(writer.call_count,1)
        self.assertNotIn('SECRET',str(result.exception))
        self.assertEqual((self.output/'partial').read_bytes(),b'fixture')

if __name__=='__main__':unittest.main()
