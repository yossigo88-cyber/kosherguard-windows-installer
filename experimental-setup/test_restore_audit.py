"""Offline tests of audit + pinned method-body fixture with fake I/O contexts.
No installed native dependencies, USB, real protocol, or Windows tests.
"""
import asyncio
import copy
from contextlib import asynccontextmanager
from pathlib import Path
import plistlib
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import pinned_restore_fixture as fixture
import restore_audit as audit
import strict_mbdb as mbdb

class Context:
    def __init__(self,value=None):self.value=value;self.fail_exit=False
    async def __aenter__(self):return self.value
    async def __aexit__(self,*unused):
        if self.fail_exit:raise RuntimeError('cleanup failed')

class Link:
    def __init__(self):self.messages=[];self.loops=0;self.fail_send=False;self.fail_loop=False;self.wait=None
    async def send_process_message(self,value):
        self.messages.append(value)
        if self.fail_send:raise RuntimeError('send failed')
    async def dl_loop(self,*args,**kwargs):
        self.loops+=1
        if self.fail_loop:raise RuntimeError('terminal error')
        if self.wait is not None:await self.wait.wait()
        return None

class AFC:
    def __init__(self):self.stale=False;self.removed=[];self.written=[];self.fail=False
    async def exists(self,path):return self.stale
    async def rm_single(self,path):
        self.removed.append(path)
        if self.fail:raise RuntimeError('AFC failed after dispatch')
    async def makedirs(self,path):self.written.append(path)
    async def set_file_contents(self,path,data):self.written.append(path)

class Base(fixture.PinnedRestoreMethods):
    def __init__(self,identifier='SYNTHETIC-UDID'):
        self.lockdown=SimpleNamespace(udid=identifier)
        self._udid=identifier
        self.logger=SimpleNamespace(error=lambda *args:None)
        self.link=Link();self.afc=AFC();self.link_context=Context(self.link)
    def device_link(self,*args,**kwargs):return self.link_context
    def _backup_lock(self,*args):return Context()

class Tests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.parent=Path(self.temp.name);self.stage=self.parent/'SYNTHETIC-UDID'
        mbdb.write_candidate(self.stage,plistlib.dumps({'Synthetic':True},fmt=plistlib.FMT_BINARY),
            info=plistlib.dumps({'Synthetic':True}),status=plistlib.dumps({'SnapshotState':'finished','IsFullBackup':False}),
            manifest=plistlib.dumps({'IsEncrypted':False,'BackupKeyBag':b'SYNTHETIC-INVALID-DEVICE-KEYBAG'}))
        self.service=audit.audited_service_class(Base)()
        self.p1=patch.object(fixture,'NotificationProxyService',lambda _:Context());self.p1.start();self.addCleanup(self.p1.stop)
        self.p2=patch.object(fixture,'AfcService',lambda _:Context(self.service.afc));self.p2.start();self.addCleanup(self.p2.stop)

    async def run_restore(self,policy=audit.EXPERIMENTAL_SETUP_SYSTEM_FILES):
        return await self.service.audited_restore(self.parent,'SYNTHETIC-UDID',policy=policy)

    async def test_mbdb_only_exact_reference_policy_and_none_completion(self):
        with patch('sqlite3.connect',side_effect=AssertionError('SQLite must not open')):
            result=await self.run_restore()
        self.assertFalse((self.stage/'Manifest.db').exists())
        self.assertEqual(self.service.link.messages,[{'MessageName':'Restore','TargetIdentifier':'SYNTHETIC-UDID','SourceIdentifier':'SYNTHETIC-UDID',
            'Options':{'RestoreShouldReboot':False,'RestoreDontCopyBackup':True,'RestorePreserveSettings':True,'RestoreSystemFiles':True,'RemoveItemsNotRestored':False}}])
        self.assertTrue(result['terminal_protocol_success_observed'])
        self.assertFalse(result['data_preservation_verified'])
        self.assertEqual(self.service.afc.written,[])

    async def test_legacy_policy_not_silently_broadened(self):
        await self.run_restore(audit.PRESERVE_LEGACY_SCOPE)
        self.assertIs(self.service.link.messages[0]['Options']['RestoreSystemFiles'],False)

    async def test_silent_encrypted_noop_rejected(self):
        (self.stage/'Manifest.plist').write_bytes(plistlib.dumps({'IsEncrypted':True}))
        with self.assertRaises(audit.RestoreAuditError):await self.run_restore()
        self.assertEqual(self.service.link.messages,[])
        self.assertFalse(self.service._restore_audit.terminal_returned)

    async def test_noop_upstream_rejected(self):
        async def no_op(*args,**kwargs):return None
        with patch.object(Base,'restore',no_op):
            with self.assertRaises(audit.RestoreAuditError):await self.run_restore()

    async def test_send_failure_is_uncertain_and_never_repeated(self):
        self.service.link.fail_send=True
        with self.assertRaises(RuntimeError):await self.run_restore()
        self.assertTrue(self.service._restore_audit.send_attempted)
        self.assertFalse(self.service._restore_audit.send_returned)
        with self.assertRaises(audit.RestoreAuditError):await self.run_restore()
        self.assertEqual(len(self.service.link.messages),1)

    async def test_terminal_failure_no_success_receipt(self):
        self.service.link.fail_loop=True
        with self.assertRaises(RuntimeError):await self.run_restore()
        self.assertFalse(self.service._restore_audit.terminal_returned)

    async def test_stale_apps_cleanup_is_acknowledged(self):
        self.service.afc.stale=True
        await self.run_restore()
        self.assertEqual(self.service.afc.removed,[fixture.RESTORE_APPLICATIONS_PATH])
        self.assertEqual(self.service.afc.written,[])

    async def test_afc_failure_after_dispatch_does_not_reach_loop(self):
        self.service.afc.stale=True;self.service.afc.fail=True
        with self.assertRaises(RuntimeError):await self.run_restore()
        self.assertTrue(self.service._restore_audit.send_returned)
        self.assertFalse(self.service._restore_audit.terminal_returned)
        self.assertEqual(self.service.link.loops,0)

    async def test_context_cleanup_failure_not_success(self):
        self.service.link_context.fail_exit=True
        with self.assertRaises(RuntimeError):await self.run_restore()
        # Underlying terminal may return but the outer operation must still raise.
        self.assertTrue(self.service._restore_audit.poisoned)

    async def test_wrong_parent_rejected_without_send(self):
        with self.assertRaises(AssertionError):
            await self.service.audited_restore(self.stage,'SYNTHETIC-UDID',policy=audit.EXPERIMENTAL_SETUP_SYSTEM_FILES)
        self.assertEqual(self.service.link.messages,[])

    async def test_identity_and_direct_unaudited_call_rejected(self):
        with self.assertRaises(audit.RestoreAuditError):await self.service.restore()
        with self.assertRaises(audit.RestoreAuditError):
            await self.service.audited_restore(self.parent,'WRONG',policy=audit.EXPERIMENTAL_SETUP_SYSTEM_FILES)
        self.assertEqual(self.service.link.messages,[])

    async def test_cancel_after_dispatch_cannot_be_reused(self):
        self.service.link.wait=asyncio.Event()
        task=asyncio.create_task(self.run_restore())
        # Bounded yielding only to execute the in-process test coroutine, not waiting on a real task.
        for _ in range(20):
            if self.service.link.loops:break
            await asyncio.sleep(0)
        self.assertEqual(self.service.link.loops,1)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):await task
        with self.assertRaises(audit.RestoreAuditError):await self.run_restore()
        self.assertEqual(len(self.service.link.messages),1)

    async def test_invalid_requests_rejected_before_send(self):
        canonical=audit._Audit('SYNTHETIC-UDID',audit.EXPERIMENTAL_SETUP_SYSTEM_FILES).expected
        variants=[]
        for key in ['SourceIdentifier','TargetIdentifier','MessageName']:
            value=copy.deepcopy(canonical);value[key]='WRONG';variants.append(value)
        for key in canonical['Options']:
            value=copy.deepcopy(canonical);value['Options'][key]=not value['Options'][key];variants.append(value)
        value=copy.deepcopy(canonical);value['Options']['RestoreSystemFiles']=1;variants.append(value)
        value=copy.deepcopy(canonical);value['Password']='NOT-ALLOWED';variants.append(value)
        for message in variants:
            with self.subTest(message=message):
                link=Link();state=audit._Audit('SYNTHETIC-UDID',audit.EXPERIMENTAL_SETUP_SYSTEM_FILES)
                with self.assertRaises(audit.RestoreAuditError):await audit._LinkProxy(link,state).send_process_message(message)
                self.assertEqual(link.messages,[])

    async def test_duplicate_send_and_out_of_order_loop_poison_audit(self):
        state=audit._Audit('SYNTHETIC-UDID',audit.EXPERIMENTAL_SETUP_SYSTEM_FILES);link=Link();proxy=audit._LinkProxy(link,state)
        with self.assertRaises(audit.RestoreAuditError):await proxy.dl_loop()
        with self.assertRaises(audit.RestoreAuditError):await proxy.send_process_message(state.expected)
        self.assertEqual(link.messages,[])
        state=audit._Audit('SYNTHETIC-UDID',audit.EXPERIMENTAL_SETUP_SYSTEM_FILES);proxy=audit._LinkProxy(link,state)
        await proxy.send_process_message(state.expected)
        with self.assertRaises(audit.RestoreAuditError):await proxy.send_process_message(state.expected)
        self.assertEqual(len(link.messages),1)
        with self.assertRaises(audit.RestoreAuditError):state.require_complete()

if __name__=='__main__':unittest.main()
