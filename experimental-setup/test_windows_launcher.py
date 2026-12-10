"""Off-device launcher tests with explicit native I/O doubles."""
import ast
import asyncio
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import windows_launcher as w
PRIVATE='PRIVATE-DEVICE-IDENTITY-CERT-URL'

class Device:
    def __init__(self):self.closed=0;self.paired=True;self.fail_close=False
    async def close(self):
        self.closed+=1
        if self.fail_close:raise RuntimeError(PRIVATE)

class Backend:
    def __init__(self):
        self.device=Device();self.calls=[];self.failure=None
        self.values={'ProductType':'iPhone10,1','ProductVersion':'16.7.16','SerialNumber':PRIVATE}
        self.cloud={'IsSupervised':True,'SupervisorHostCertificates':[PRIVATE]}
        self.profiles={'Status':'Acknowledged','ProfileMetadata':{PRIVATE:{'Organization':PRIVATE}}}
    async def usb(self,**kwargs):
        self.calls.append('usb')
        if self.failure:raise self.failure
        return PRIVATE
    async def connect(self,serial):self.calls.append('connect');return self.device
    async def state(self,device):self.calls.append('state');return self.values,self.cloud,self.profiles

class Tests(unittest.TestCase):
    def run_check(self,backend=None):
        b=backend or Backend()
        return asyncio.run(w.device_check(backend_factory=lambda:b,system=lambda:'Windows',dependency=lambda:None))

    def test_import_and_selfcheck_no_native_access(self):
        import builtins
        real=builtins.__import__
        def guard(name,*args,**kwargs):
            if name.split('.')[0] in ('selective_device','pymobiledevice3'):self.fail('native import')
            return real(name,*args,**kwargs)
        spec=importlib.util.spec_from_file_location('isolated_launcher',w.__file__)
        with patch('builtins.__import__',side_effect=guard):spec.loader.exec_module(importlib.util.module_from_spec(spec))
        with patch.object(w,'device_check',side_effect=AssertionError),patch.object(w.metadata,'version',side_effect=AssertionError),contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(w.main(['--self-check']),0)
        self.assertEqual(json.loads(out.getvalue())['status'],'not_run')

    def test_default_only_gui_and_help_no_native(self):
        with patch.object(w,'gui',return_value=0) as gui,patch.object(w,'device_check',side_effect=AssertionError):
            self.assertEqual(w.main([]),0);gui.assert_called_once()
            with contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(SystemExit) as result:w.main(['--help'])
            self.assertEqual(result.exception.code,0)

    def test_platform_and_dependency_before_native(self):
        def forbidden():self.fail('native access')
        out=asyncio.run(w.device_check(system=lambda:'Linux',dependency=forbidden,backend_factory=forbidden))
        self.assertTrue(out['reason_flags']['windows_required'])
        for reason in ['dependency_missing','dependency_version_mismatch']:
            out=asyncio.run(w.device_check(system=lambda:'Windows',dependency=lambda:reason,backend_factory=forbidden))
            self.assertTrue(out['reason_flags'][reason])

    def test_dependency_pin(self):
        with patch.object(w.metadata,'version',side_effect=w.metadata.PackageNotFoundError):self.assertEqual(w.dependency_check(),'dependency_missing')
        for version,expected in [('11.70.0',None),('11.70.1','dependency_version_mismatch')]:
            with patch.object(w.metadata,'version',return_value=version):self.assertEqual(w.dependency_check(),expected)

    def test_success_closes_once_and_redacts(self):
        b=Backend();out=self.run_check(b)
        self.assertEqual(out['status'],'read_only_check_complete')
        self.assertTrue(out['paired']);self.assertTrue(out['supervised'])
        self.assertEqual(out['profile_count'],1);self.assertEqual(b.device.closed,1)
        self.assertEqual(b.calls,['usb','connect','state'])
        self.assertNotIn(PRIVATE,w.encode_report(out))

    def test_supervision_uses_cloud_not_root_values(self):
        b=Backend();b.cloud.pop('IsSupervised');b.values['IsSupervised']=True
        self.assertTrue(self.run_check(b)['reason_flags']['unknown_state'])
        b=Backend();b.cloud['IsSupervised']=False
        self.assertTrue(self.run_check(b)['reason_flags']['supervision_required'])

    def test_not_paired_never_reads_state(self):
        b=Backend();b.device.paired=False
        self.assertTrue(self.run_check(b)['reason_flags']['not_paired'])
        self.assertEqual(b.calls,['usb','connect']);self.assertEqual(b.device.closed,1)

    def test_unsupported_and_unknown_model_ios(self):
        for key in ['ProductType','ProductVersion']:
            b=Backend();b.values[key]=PRIVATE;out=self.run_check(b)
            self.assertEqual(out['status'],'blocked');self.assertNotIn(PRIVATE,w.encode_report(out))
            b=Backend();b.values.pop(key)
            self.assertTrue(self.run_check(b)['reason_flags']['unknown_state'])

    def test_profile_inventory_requires_acknowledged_valid_mapping(self):
        for profiles in [None,{}, {'Status':'Error','ProfileMetadata':{}}, {'Status':'Acknowledged','ProfileMetadata':{PRIVATE:'wrong'}}]:
            b=Backend();b.profiles=profiles
            self.assertTrue(self.run_check(b)['reason_flags']['unknown_state'])

    def test_native_stop_codes_and_unknown_errors_redacted(self):
        from selective_device import Stop
        for exc,reason in [(Stop('EXACTLY_ONE_USB_REQUIRED'),'usb_count_invalid'),(RuntimeError(PRIVATE),'unknown_state')]:
            b=Backend();b.failure=exc;out=self.run_check(b)
            self.assertTrue(out['reason_flags'][reason]);self.assertNotIn(PRIVATE,w.encode_report(out))
            self.assertEqual(b.device.closed,0)

    def test_stage_reaches_complete_on_success(self):
        self.assertEqual(self.run_check()['stage'],'complete')

    def test_stage_identifies_blocked_step_and_stays_bounded(self):
        out=asyncio.run(w.device_check(system=lambda:'Linux',dependency=lambda:None,backend_factory=lambda:None))
        self.assertEqual(out['stage'],'platform')
        out=asyncio.run(w.device_check(system=lambda:'Windows',dependency=lambda:'dependency_missing',backend_factory=lambda:None))
        self.assertEqual(out['stage'],'dependency')
        b=Backend();b.device.paired=False
        self.assertEqual(self.run_check(b)['stage'],'connect')
        out=json.loads(w.encode_report({'stage':PRIVATE}))
        self.assertEqual(out['stage'],'not_started')

    def test_usb_service_failure_named_without_message(self):
        for exc in [ConnectionRefusedError(PRIVATE),ConnectionResetError(PRIVATE)]:
            b=Backend();b.failure=exc;out=self.run_check(b)
            self.assertEqual(out['stage'],'usb_discovery')
            self.assertTrue(out['reason_flags']['usb_service_unavailable'])
            self.assertNotIn(PRIVATE,w.encode_report(out))

    def test_identity_stop_code_and_import_failure_flags(self):
        from selective_device import Stop
        b=Backend();b.failure=Stop('DEVICE_IDENTITY_INVALID');out=self.run_check(b)
        self.assertEqual(out['stage'],'usb_discovery')
        self.assertTrue(out['reason_flags']['device_identity_invalid'])
        b=Backend();b.failure=ModuleNotFoundError(PRIVATE);out=self.run_check(b)
        self.assertTrue(out['reason_flags']['dependency_missing'])
        self.assertNotIn(PRIVATE,w.encode_report(out))

    def test_connect_and_state_failures_keep_stage(self):
        b=Backend()
        async def bad_connect(serial):raise RuntimeError(PRIVATE)
        b.connect=bad_connect;out=self.run_check(b)
        self.assertEqual(out['stage'],'connect')
        self.assertTrue(out['reason_flags']['unknown_state'])
        b=Backend()
        async def bad_state(device):raise RuntimeError(PRIVATE)
        b.state=bad_state;out=self.run_check(b)
        self.assertEqual(out['stage'],'state_query')
        self.assertEqual(b.device.closed,1)

    def test_cleanup_failure_not_retried(self):
        b=Backend();b.device.fail_close=True
        self.assertTrue(self.run_check(b)['reason_flags']['cleanup_failed'])
        self.assertEqual(b.device.closed,1)

    def test_state_failure_closes_once(self):
        b=Backend()
        async def failure(*args):raise RuntimeError(PRIVATE)
        b.state=failure
        self.assertTrue(self.run_check(b)['reason_flags']['unknown_state'])
        self.assertEqual(b.device.closed,1)

    def test_no_arbitrary_proof_flags_serialized(self):
        data={k:PRIVATE for k in w.report()}
        data.update(device_mutated=True,installation_available=True,enrollment_proven=True,data_retention_proven=True,profile_count=True,injected=PRIVATE)
        out=json.loads(w.encode_report(data))
        self.assertNotIn(PRIVATE,w.encode_report(data));self.assertEqual(set(out),set(w.report()))
        self.assertIsNone(out['profile_count'])
        for key in ['device_mutated','installation_available','enrollment_proven','data_retention_proven']:self.assertIs(out[key],False)

    def test_exclusive_save_no_overwrite(self):
        with tempfile.TemporaryDirectory() as folder:
            target=Path(folder)/'chosen.json';w.save_report(target,self.run_check());original=target.read_bytes()
            with self.assertRaises(FileExistsError):w.save_report(target,w.report())
            self.assertEqual(target.read_bytes(),original);self.assertNotIn(PRIVATE.encode(),original)

    def test_bad_arguments_and_save_error_not_echoed(self):
        with contextlib.redirect_stderr(io.StringIO()) as out:
            with self.assertRaises(SystemExit):w.main(['--'+PRIVATE])
        self.assertNotIn(PRIVATE,out.getvalue())
        with patch.object(w,'save_report',side_effect=OSError(PRIVATE)),contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()) as out:
            self.assertEqual(w.main(['--self-check','--save-report',PRIVATE]),2)
        self.assertNotIn(PRIVATE,out.getvalue())

    def test_no_device_mutation_api_references(self):
        tree=ast.parse(Path(w.__file__).read_text())
        names={n.attr for n in ast.walk(tree) if isinstance(n,ast.Attribute)}|{n.id for n in ast.walk(tree) if isinstance(n,ast.Name)}
        self.assertFalse(names&{'restore','restart','erase','capture','pair','install_profile','set_configuration','assemble','prepare','urlopen'})

if __name__=='__main__':unittest.main()
