"""Pure GUI boundary tests; no display, native library or device access."""
import asyncio
from concurrent.futures import Future
import contextlib
import io
import json
from pathlib import Path
import queue
import tempfile
import unittest
from unittest.mock import patch
import experimental_setup
import trial_ui
import windows_launcher

class Tests(unittest.TestCase):
    def test_report_forces_unverified_and_hides_unknown_values(self):
        private='PRIVATE-CERT-SERIAL-URL'
        value={k:private for k in ['code','status','arbitrary','status_normalization_fields']}
        value.update(enrollment_proven=True,data_preservation_proven=True,
                     entrypoint_contract_verified=True,removal_proven=True)
        text=trial_ui.encode_trial_report(value);data=json.loads(text)
        self.assertNotIn(private,text)
        for key in ['enrollment_proven','data_preservation_proven','entrypoint_contract_verified','removal_proven']:
            self.assertIs(data[key],False)
        self.assertEqual(data['code'],'UNKNOWN_TRIAL_STATE')
        self.assertTrue(data['device_mutation_may_have_occurred'])
    def test_known_bounded_codes_and_normalization(self):
        text=trial_ui.encode_trial_report({'status':'UNCERTAIN_DO_NOT_REPEAT',
          'code':'HANDOFF_FAILED','status_normalization_fields':['IsFullBackup'],
          'capture_attempted':True,'device_mutation_may_have_occurred':True})
        data=json.loads(text);self.assertEqual(data['code'],'HANDOFF_FAILED')
        self.assertEqual(data['status_normalization_fields'],['IsFullBackup'])
    def test_preflight_stage_codes_bounded(self):
        for code in ['DEVICE_PREFLIGHT_USB_REJECTED','DEVICE_PREFLIGHT_CONNECT_REJECTED',
                     'DEVICE_PREFLIGHT_STATE_REJECTED']:
            data=json.loads(trial_ui.encode_trial_report({'status':'BLOCKED_BEFORE_ATTEMPT','code':code}))
            self.assertEqual(data['code'],code)
    def test_gui_default_delegates_to_trial_gui_without_native(self):
        with patch.object(trial_ui,'gui',return_value=0) as gui,patch('selective_device.Native',side_effect=AssertionError('native')):
            self.assertEqual(windows_launcher.gui(),0);gui.assert_called_once()
    def test_queued_consent_waits_for_exact_local_decision(self):
        async def exercise():
            events=queue.Queue();ui=trial_ui.QueuedConsent(events)
            task=asyncio.create_task(ui.capture_consent('SYNTHETIC-WARNING'))
            await asyncio.sleep(0)
            kind,which,warning,future=events.get_nowait()
            self.assertEqual((kind,which),('question','capture'));self.assertFalse(task.done())
            decision=experimental_setup.CaptureDecision(False,False,False)
            future.set_result(decision);self.assertIs(await task,decision)
        asyncio.run(exercise())
    def test_local_config_separate_persistent_store_and_explicit_permission(self):
        with tempfile.TemporaryDirectory() as tmp,patch.dict('os.environ',{'LOCALAPPDATA':tmp}):
            config=trial_ui.local_config(False)
            self.assertFalse(config.derive_partial_status)
            self.assertNotEqual(config.guard_base,config.work_root)
            self.assertFalse(config.guard_base.is_relative_to(config.work_root))
            self.assertTrue(config.guard_base.is_dir());self.assertTrue(config.work_root.is_dir())
    def test_static_startup_never_advertises_verified_install(self):
        with patch('selective_device.Native',side_effect=AssertionError('native')),contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(windows_launcher.main(['--self-check']),0)
        self.assertFalse(json.loads(output.getvalue())['installation_available'])

if __name__=='__main__':unittest.main()
