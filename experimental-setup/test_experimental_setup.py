"""OFF-DEVICE integration through real capture validator, MBDB writer, stage,
NativeRuntime routing and one-attempt runner; backend I/O is explicitly fake.
No actual Windows/native dependency/device/restore/enrollment acceptance tested.
"""
import asyncio
import contextlib
import copy
import hashlib
from pathlib import Path
import plistlib
import sqlite3
import stat
import tempfile
import unittest
from unittest.mock import patch
import backup_format as fmt
import experimental_stage as stage
import experimental_setup as setup
import native_bridge
import offline_stage
import setup_handoff_runner as runner
import strict_mbdb

SERIAL='c'*40
CLOUD={'IsSupervised':True,'SupervisorHostCertificates':[b'SYNTHETIC-CERT'],
 'OrganizationMagic':'SYNTHETIC-ORG','ConfigurationSource':2,'IsMandatory':True,
 'IsMDMUnremovable':True,'CloudConfigurationUIComplete':True,
 'ConfigurationWasApplied':True,'PostSetupProfileWasInstalled':False,
 'Unrelated':{'preserve':b'opaque'}}
VALUES={'UniqueDeviceID':SERIAL,'ProductType':'iPhone10,1','ProductVersion':'16.7.16'}
PROFILES={'Status':'Acknowledged','ProfileMetadata':{}}

def write_capture(root,*,keybag=True,cloud=None):
    cloud=CLOUD if cloud is None else cloud
    folder=Path(root)/SERIAL;folder.mkdir()
    raw=plistlib.dumps(cloud,fmt=plistlib.FMT_BINARY)
    info={'Target Identifier':SERIAL,'Product Type':'iPhone10,1','Product Version':'16.7.16','Synthetic':True}
    status={'SnapshotState':'finished','IsFullBackup':True,'Version':'SYNTHETIC-NOT-COMPATIBILITY-EVIDENCE'}
    manifest={'IsEncrypted':False,'Lockdown':{'UniqueDeviceID':SERIAL},'Version':'SYNTHETIC'}
    if keybag:manifest['BackupKeyBag']=b'SYNTHETIC-NOT-A-REAL-KEYBAG'
    for name,value in [('Info.plist',info),('Status.plist',status),('Manifest.plist',manifest)]:
        (folder/name).write_bytes(plistlib.dumps(value,fmt=plistlib.FMT_BINARY))
    archive={'$archiver':'NSKeyedArchiver','$version':100000,'$top':{'root':plistlib.UID(1)},
      '$objects':['$null',{'$class':plistlib.UID(2),'Mode':stat.S_IFREG|0o644,'Size':len(raw),
        'Digest':hashlib.sha1(raw).digest()},{'$classname':'MBFile','$classes':['MBFile','NSObject']}]}
    # The sqlite3 context manager commits but never closes; an open connection
    # holds a Windows file lock that blocks temporary-directory cleanup.
    with contextlib.closing(sqlite3.connect(folder/'Manifest.db')) as db:
        with db:
            db.execute('CREATE TABLE Files(fileID TEXT,domain TEXT,relativePath TEXT,flags INTEGER,file BLOB)')
            db.execute('INSERT INTO Files VALUES(?,?,?,?,?)',(fmt.FILE_ID,fmt.DOMAIN,fmt.RELATIVE,1,plistlib.dumps(archive,fmt=plistlib.FMT_BINARY)))
    shard=folder/fmt.FILE_ID[:2];shard.mkdir();(shard/fmt.FILE_ID).write_bytes(raw)
    return folder

class Device:
    paired=True;udid=SERIAL
    def __init__(self):self.closed=0
    async def close(self):
        self.closed+=1
        if self.closed!=1:raise RuntimeError('doubleclose')
    async def get_value(self,*args):return False

class FakeBackend:
    def __init__(self):
        self.events=[];self.devices=[];self.capture_fail=False;self.restore_fail=False
        self.keybag=True;self.profiles={};self.cloud=copy.deepcopy(CLOUD);self.change_after_capture=False
        self.capture_count=0;self.reboot=asyncio.Event()
    async def usb(self,serial=None):self.events.append('usb');return SERIAL
    async def connect(self,serial):
        d=Device();self.devices.append(d);self.events.append('connect');return d
    async def state(self,device):
        cloud=copy.deepcopy(self.cloud)
        if self.change_after_capture and self.capture_count:cloud['Unrelated']='changed'
        return copy.deepcopy(VALUES),cloud,{'Status':'Acknowledged','ProfileMetadata':copy.deepcopy(self.profiles)}
    async def capture(self,device,root):
        self.capture_count+=1;self.events.append('capture')
        if self.capture_fail:raise RuntimeError('PRIVATE-CAPTURE-ERROR')
        write_capture(root,keybag=self.keybag,cloud=self.cloud)
    async def restore_setup_stage(self,device,root):
        self.events.append('restore_setup_stage')
        if self.restore_fail:raise RuntimeError('PRIVATE-RESTORE-ERROR')
        return {'restore_send_attempted':True,'restore_send_returned':True,'terminal_protocol_success_observed':True}
    async def restore(self,*args):raise AssertionError('must never use legacy restore')
    async def observe_reboot(self,serial,ready):
        self.events.append('observer_armed');ready.set();await self.reboot.wait()
    async def restart(self,device):
        self.events.append('restart');self.reboot.set()

class UI:
    def __init__(self):self.capture_allowed=True;self.restore_allowed=True;self.calls=[]
    async def capture_consent(self,warning):
        self.calls.append('capture');return setup.CaptureDecision(self.capture_allowed,self.capture_allowed,self.capture_allowed)
    async def restore_consent(self,warning):self.calls.append('restore');return self.restore_allowed

class StageTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.source=write_capture(self.root)
        self.state=stage.checked_state((VALUES,CLOUD,PROFILES),SERIAL)
    def build(self,**kwargs):
        return stage.build_trial_stage(source=self.source,output=self.root/'stage',serial=SERIAL,
          endpoint=setup.ENDPOINT,known_mdm_urls=setup.KNOWN_URLS,before=self.state,after=self.state,**kwargs)
    def test_real_source_to_real_mbdb_no_verification_lie(self):
        original=stage.capture_fingerprint(self.source);result=self.build(derive_partial_status=True)
        self.assertIs(type(result),offline_stage.StagedCandidate)
        self.assertEqual(stage.capture_fingerprint(self.source),original)
        for name in ['Info.plist','Manifest.plist']:
            self.assertEqual((self.source/name).read_bytes(),(result.path/name).read_bytes())
        self.assertIs(plistlib.loads((self.source/'Status.plist').read_bytes())['IsFullBackup'],True)
        self.assertIs(plistlib.loads((result.path/'Status.plist').read_bytes())['IsFullBackup'],False)
        cloud=plistlib.loads((result.path/strict_mbdb.PAYLOAD_NAME).read_bytes())
        self.assertEqual(cloud['Unrelated'],CLOUD['Unrelated'])
        self.assertEqual(cloud['SupervisorHostCertificates'],CLOUD['SupervisorHostCertificates'])
        self.assertIs(cloud['PostSetupProfileWasInstalled'],False)
        self.assertEqual(cloud['ConfigurationURL'],setup.ENDPOINT)
        self.assertIs(result.report['entrypoint_contract_verified'],False)
        self.assertNotIn(SERIAL,repr(result.report));self.assertNotIn(setup.ENDPOINT,repr(result.report))
        self.assertTrue(result.validate_staged())
    def test_partial_status_permission_not_inferred(self):
        with self.assertRaisesRegex(stage.Reject,'PARTIAL_STATUS_PERMISSION_REQUIRED'):self.build()
        self.assertFalse((self.root/'stage').exists())
    def test_source_tampering_and_unsafe_url_rejected(self):
        (self.source/fmt.FILE_ID[:2]/fmt.FILE_ID).write_bytes(b'tampered')
        with self.assertRaisesRegex(stage.Reject,'SELECTIVE_CAPTURE_REJECTED'):self.build(derive_partial_status=True)
        for url in setup.KNOWN_URLS:
            with self.assertRaises(stage.Reject):stage.check_endpoint(url,setup.KNOWN_URLS)
    def test_required_state_not_fabricated(self):
        for key in ['SupervisorHostCertificates','OrganizationMagic','ConfigurationSource','IsMandatory','IsMDMUnremovable']:
            cloud=copy.deepcopy(CLOUD);cloud.pop(key)
            with self.assertRaises(stage.Reject):stage.experimental_transform(cloud,setup.ENDPOINT)
    def test_strict_production_gate_stays_closed(self):
        import setup_candidate
        with self.assertRaises(setup_candidate.Blocked):
            setup_candidate.prepare(CLOUD,setup.ENDPOINT,existing_enrollment_absent=True,current_state_fresh=True,same_test_device_confirmed=True)

class CoordinatorTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.work=self.root/'work';self.guard=self.root/'guards'
        self.work.mkdir();self.guard.mkdir()
        self.config=setup.Config(self.work,self.guard,derive_partial_status=True)
        self.backend=FakeBackend();self.ui=UI();self.runtimes=[]
    def factory(self,candidate):
        rt=native_bridge.NativeRuntime(self.backend,staged_candidate=candidate)
        self.runtimes.append(rt);return rt
    async def run_case(self,**kwargs):
        return await setup.run_trial(self.config,self.ui,make_runtime=self.factory,**kwargs)
    async def test_real_runner_real_stage_explicit_setup_route(self):
        result=await self.run_case()
        self.assertEqual(result['status'],'REBOOT_AND_IDENTITY_OBSERVED')
        self.assertEqual(self.ui.calls,['capture','restore'])
        self.assertEqual(self.backend.events.count('capture'),1)
        self.assertEqual(self.backend.events.count('restore_setup_stage'),1)
        self.assertEqual(self.backend.events.count('restart'),1)
        self.assertLess(self.backend.events.index('observer_armed'),self.backend.events.index('restart'))
        self.assertTrue(all(d.closed==1 for d in self.backend.devices))
        self.assertEqual(len(list(self.guard.rglob(runner.MARKER))),1)
        self.assertIs(result['enrollment_proven'],False);self.assertIs(result['data_preservation_proven'],False)
        self.assertIs(result['entrypoint_contract_verified'],False)
        self.assertTrue(result['device_mutation_may_have_occurred'])
        self.assertNotIn(SERIAL,repr(result));self.assertNotIn(setup.ENDPOINT,repr(result))
    async def test_capture_denial_no_capture_no_marker(self):
        self.ui.capture_allowed=False;result=await self.run_case()
        self.assertEqual(result['code'],'CAPTURE_CONSENT_DECLINED')
        self.assertEqual(self.backend.capture_count,0)
        self.assertEqual(list(self.guard.rglob(stage.CAPTURE_MARKER)),[])
        self.assertTrue(all(d.closed==1 for d in self.backend.devices))
    async def test_existing_profile_blocks_before_consent(self):
        self.backend.profiles={'synthetic':{}};result=await self.run_case()
        self.assertEqual(result['code'],'EXISTING_PROFILES_PRESENT');self.assertEqual(self.ui.calls,[])
    async def test_missing_identity_blocks_without_fabrication(self):
        self.backend.cloud.pop('SupervisorHostCertificates');result=await self.run_case()
        self.assertEqual(result['code'],'SUPERVISOR_CERTIFICATE_INVALID');self.assertEqual(self.backend.capture_count,0)
    async def test_capture_failure_not_repeated_and_no_restore(self):
        self.backend.capture_fail=True;result=await self.run_case()
        self.assertEqual(result['code'],'CAPTURE_UNCERTAIN_NO_AUTOMATIC_RETRY')
        self.assertNotIn('PRIVATE',repr(result));self.assertNotIn('restore_setup_stage',self.backend.events)
        again=await self.run_case()
        self.assertEqual(again['code'],'CAPTURE_ALREADY_ATTEMPTED_MANUAL_REVIEW');self.assertEqual(self.backend.capture_count,1)
    async def test_changed_state_after_capture_blocks(self):
        self.backend.change_after_capture=True;result=await self.run_case()
        self.assertEqual(result['code'],'CLOUD_CHANGED_DURING_CAPTURE');self.assertNotIn('restore_setup_stage',self.backend.events)
    async def test_missing_keybag_blocks_no_fake_default(self):
        self.backend.keybag=False;result=await self.run_case()
        self.assertEqual(result['code'],'BACKUP_KEYBAG_MISSING');self.assertNotIn('restore_setup_stage',self.backend.events)
    async def test_restore_denial_no_restore_marker(self):
        self.ui.restore_allowed=False;result=await self.run_case()
        self.assertEqual(result['status'],'BLOCKED_BEFORE_ATTEMPT')
        self.assertEqual(list(self.guard.rglob(runner.MARKER)),[])
        self.assertNotIn('restore_setup_stage',self.backend.events)
    async def test_failure_after_marker_uncertain_and_no_restart(self):
        self.backend.restore_fail=True;result=await self.run_case()
        self.assertEqual(result['status'],'UNCERTAIN_DO_NOT_REPEAT')
        self.assertNotIn('restart',self.backend.events);self.assertEqual(self.backend.events.count('restore_setup_stage'),1)
        self.assertTrue(all(d.closed==1 for d in self.backend.devices))
        again=await self.run_case();self.assertEqual(again['code'],'RESTORE_ALREADY_ATTEMPTED_DO_NOT_REPEAT')
        self.assertEqual(self.backend.events.count('restore_setup_stage'),1)
    async def test_tampered_stage_before_real_runner_is_blocked(self):
        async def tamper(**kwargs):
            rt=kwargs['runtime'];(rt.staged_candidate.path/'Info.plist').write_bytes(b'tampered')
            return await setup.runner_bridge(**kwargs)
        result=await self.run_case(run_handoff=tamper)
        self.assertEqual(result['status'],'BLOCKED_BEFORE_ATTEMPT');self.assertNotIn('restore_setup_stage',self.backend.events)
    async def test_preflight_usb_failure_stage_code(self):
        async def bad(serial=None):raise RuntimeError('PRIVATE-USB')
        self.backend.usb=bad;result=await self.run_case()
        self.assertEqual(result['status'],'BLOCKED_BEFORE_ATTEMPT')
        self.assertEqual(result['code'],'DEVICE_PREFLIGHT_USB_REJECTED')
        self.assertNotIn('PRIVATE',repr(result));self.assertEqual(self.backend.capture_count,0)
    async def test_preflight_connect_failure_stage_code(self):
        async def bad(serial):raise RuntimeError('PRIVATE-CONNECT')
        self.backend.connect=bad;result=await self.run_case()
        self.assertEqual(result['status'],'BLOCKED_BEFORE_ATTEMPT')
        self.assertEqual(result['code'],'DEVICE_PREFLIGHT_CONNECT_REJECTED')
        self.assertNotIn('PRIVATE',repr(result))
        self.assertEqual(list(self.guard.rglob(stage.CAPTURE_MARKER)),[])
    async def test_preflight_state_failure_stage_code_and_closed(self):
        async def bad(device):raise RuntimeError('PRIVATE-STATE')
        self.backend.state=bad;result=await self.run_case()
        self.assertEqual(result['status'],'BLOCKED_BEFORE_ATTEMPT')
        self.assertEqual(result['code'],'DEVICE_PREFLIGHT_STATE_REJECTED')
        self.assertNotIn('PRIVATE',repr(result))
        self.assertTrue(all(d.closed==1 for d in self.backend.devices))
    async def test_guard_not_in_disposable_workspace(self):
        inner=self.work/'guards';inner.mkdir();self.config=setup.Config(self.work,inner,True)
        result=await self.run_case();self.assertEqual(result['code'],'GUARD_MUST_BE_OUTSIDE_WORKSPACE')
        self.assertEqual(self.runtimes,[])
    async def test_no_startup_native_access(self):
        import importlib
        with patch('selective_device.Native',side_effect=AssertionError('native init')):
            importlib.reload(setup)

if __name__=='__main__':unittest.main()
