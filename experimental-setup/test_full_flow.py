import asyncio
import tempfile
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock
import full_flow as flow
import experimental_setup as setup
import experimental_stage as stage

SERIAL='a'*40
CLOUD={'IsSupervised':True,'SupervisorHostCertificates':[b'public-only-test-fixture'],
 'OrganizationMagic':'test-org','ConfigurationSource':2,'IsMandatory':True,'IsMDMUnremovable':1}
VALUES={'UniqueDeviceID':SERIAL,'ProductType':'iPhone10,1','ProductVersion':'16.7.16',
 'ActivationState':'Activated','PasswordProtected':False,'IsSupervised':False}
PROFILES={'Status':'Acknowledged','ProfileMetadata':{}}

class Device:
    paired=True
    udid=SERIAL
    async def __aenter__(self):return self
    async def __aexit__(self,*args):pass
    async def get_value(self,*args):return False

class Native:
    async def usb(self):return SERIAL
    async def connect(self,serial):return Device()
    async def state(self,device):return VALUES.copy(),None,PROFILES.copy()

class TestFullFlow(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();root=Path(self.tmp.name)
        self.work=root/'work';self.guard=root/'guard';self.work.mkdir();self.guard.mkdir()
        self.config=setup.Config(self.work,self.guard,True)
        self.ui=SimpleNamespace(capture_consent=AsyncMock(return_value=setup.CaptureDecision(True,True,True)),
                                restore_consent=AsyncMock(return_value=True))
        self.calls=[]
        async def bootstrap(native,serial,supervisor,org,folder,guard,report,consent):
            self.calls.append('bootstrap')
            self.assertEqual(serial,SERIAL);self.assertEqual(org,'KosherGuard')
            self.assertTrue(await consent())
            flow.legacy.exclusive_marker(guard/flow.CAPTURE_MARKER)
            flow.legacy.exclusive_marker(guard/flow.WRITE_MARKER)
            return CLOUD.copy()
        self.bootstrap=bootstrap
        async def handoff(config,ui,make_runtime):
            self.calls.append('handoff')
            self.bound=make_runtime(None)
            return {**stage.FALSE_PROOFS,'status':'REBOOT_AND_IDENTITY_OBSERVED',
                    'code':'REBOOT_IDENTITY_ONLY_NO_ENROLLMENT_PROOF',
                    'capture_attempted':True,'device_mutation_may_have_occurred':True}
        self.handoff=handoff
    def tearDown(self):self.tmp.cleanup()
    async def run_flow(self,**kwargs):
        args=dict(make_supervision=Native,
         supervisor_factory=lambda:SimpleNamespace(public_der=b'public-only-test-fixture'),
         bootstrap=self.bootstrap,make_handoff_runtime=lambda candidate:object(),run_setup=self.handoff)
        args.update(kwargs)
        return await flow.run_full_trial(self.config,self.ui,**args)
    async def test_orders_supervision_then_handoff_and_never_claims_enrollment(self):
        out=await self.run_flow();self.assertEqual(self.calls,['bootstrap','handoff'])
        self.assertTrue(out['supervision_readback_observed']);self.assertFalse(out['enrollment_proven'])
        self.assertFalse(out['data_preservation_proven']);self.assertFalse(out['removal_proven'])
        self.assertTrue(out['device_mutation_may_have_occurred'])
    async def test_does_not_repeat_after_prior_full_write(self):
        guard=setup.guard_for(self.guard,SERIAL);(guard/flow.WRITE_MARKER).write_text('{}')
        out=await self.run_flow();self.assertEqual(self.calls,[])
        self.assertEqual(out['status'],'UNCERTAIN_DO_NOT_REPEAT')
    async def test_does_not_repeat_after_capture(self):
        guard=setup.guard_for(self.guard,SERIAL);(guard/flow.CAPTURE_MARKER).write_text('{}')
        out=await self.run_flow();self.assertEqual(self.calls,[])
        self.assertEqual(out['code'],'FULL_FLOW_PREVIOUS_ATTEMPT_DO_NOT_REPEAT')
    async def test_declined_capture_never_starts_bootstrap(self):
        self.ui.capture_consent.return_value=setup.CaptureDecision()
        out=await self.run_flow();self.assertEqual(self.calls,[])
        self.assertFalse(out['device_mutation_may_have_occurred'])
    async def test_requires_all_backup_acknowledgements(self):
        self.ui.capture_consent.return_value=setup.CaptureDecision(True,False,True)
        out=await self.run_flow();self.assertEqual(self.calls,[])
        self.assertEqual(out['code'],'CAPTURE_CONSENT_DECLINED')
    async def test_handoff_blocked_after_supervision_is_not_prewrite_failure(self):
        async def blocked(*args,**kwargs):return {'status':'BLOCKED_BEFORE_ATTEMPT'}
        out=await self.run_flow(run_setup=blocked)
        self.assertEqual(out['status'],'UNCERTAIN_DO_NOT_REPEAT')
        self.assertEqual(out['code'],'FULL_FLOW_HANDOFF_BLOCKED_AFTER_SUPERVISION')
    async def test_exception_after_write_is_uncertain(self):
        async def fail(native,serial,supervisor,org,folder,guard,report,consent):
            flow.legacy.exclusive_marker(guard/flow.WRITE_MARKER)
            raise RuntimeError('PRIVATE ERROR MUST NOT APPEAR')
        out=await self.run_flow(bootstrap=fail)
        self.assertEqual(out['status'],'UNCERTAIN_DO_NOT_REPEAT')
        self.assertNotIn('PRIVATE ERROR',str(out));self.assertNotIn('handoff',self.calls)
    async def test_bad_supervisor_identity_blocks_handoff(self):
        async def bad(*args,**kwargs):return {**CLOUD,'SupervisorHostCertificates':[b'wrong-public-fixture']}
        out=await self.run_flow(bootstrap=bad)
        self.assertEqual(out['code'],'FULL_FLOW_SUPERVISION_STATE_CHANGED')
        self.assertNotIn('handoff',self.calls)
    async def test_partial_status_permission_is_explicit(self):
        self.config=setup.Config(self.work,self.guard,False)
        out=await self.run_flow();self.assertEqual(self.calls,[])
        self.assertEqual(out['code'],'PARTIAL_STATUS_PERMISSION_REQUIRED')
    async def test_already_supervised_is_not_silently_rewritten(self):
        class Already(Native):
            async def state(self,device):return VALUES.copy(),CLOUD.copy(),PROFILES.copy()
        out=await self.run_flow(make_supervision=Already)
        self.assertEqual(self.calls,[]);self.assertFalse(out['device_mutation_may_have_occurred'])
    async def test_bound_usb_rejects_different_phone(self):
        inner=SimpleNamespace(usb=AsyncMock(return_value='b'*40))
        bound=flow.BoundRuntime(inner,SERIAL,CLOUD)
        with self.assertRaises(stage.Reject):await bound.usb(None)
    async def test_bound_state_rejects_changed_organization(self):
        values={**VALUES,'IsSupervised':True}
        inner=SimpleNamespace(state=AsyncMock(return_value=(values,{**CLOUD,'OrganizationMagic':'other'},PROFILES)))
        bound=flow.BoundRuntime(inner,SERIAL,CLOUD)
        with self.assertRaises(stage.Reject):await bound.state(Device())
    def test_legacy_native_has_no_direct_install_method(self):
        self.assertFalse(hasattr(flow.legacy.Native,'install'))
    def test_marker_is_exclusive(self):
        target=self.guard/'marker';flow.legacy.exclusive_marker(target)
        with self.assertRaises(FileExistsError):flow.legacy.exclusive_marker(target)
