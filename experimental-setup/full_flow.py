"""UNVERIFIED full-flow SOURCE candidate, not a tested Windows installer.
Own unsupervised-device bootstrap followed by own setup-handoff trial.
No device operation on import. No direct USB profile install. Never retry writes.
"""
import asyncio
import os
from pathlib import Path
import tempfile
import experimental_setup as setup
import experimental_stage as stage
import legacy_supervision as legacy

WRITE_MARKER='FULL-FLOW-WRITE-ATTEMPT.json'
CAPTURE_MARKER='SUPERVISION-CAPTURE-ATTEMPT.json'
CAPTURE_WARNING=('FULL-FLOW EXPERIMENT on your disposable, already-paired UNSUPERVISED iPhone 8 / iOS 16.7.16. '
 'Attempts own supervision, then own MDM setup handoff. TWO separate selective captures/restores may occur. '
 'No explicit factory erase is sent, but total data loss, setup failure or computer recovery are possible. '
 'A selective capture is NOT a recovery backup. A separate complete recovery backup is required; usability is unverified. '
 'The generated supervision private key stays only in memory and is lost when this application exits. '
 'This candidate cannot reuse that identity in a later session. No automatic retry after capture or device write.')
SUPERVISION_WARNING=('FIRST OF TWO POSSIBLE RESTORES: attempt KosherGuard supervision on this disposable phone. '
 'This can lose all data or require recovery. The second restore attempts setup enrollment, not direct USB profile installation. '
 'This is not a verified reproduction of Tech Lockdown. No enrollment, data retention or nonremovability is guaranteed.')

class NativeSupervision(legacy.Native):
    """Keep historical supervision/auth algorithm; use newer audited restore transport."""
    def __init__(self):
        super().__init__()
        import selective_device
        self.transport=selective_device.Native()
    async def capture(self, device, root):
        # Same selective scope as legacy, using the current candidate's capture implementation.
        return await self.transport.capture(device,root)
    async def restore(self, device, root):
        receipt=await self.transport.restore(device,root)
        legacy.need(type(receipt) is dict and all(receipt.get(k) is True for k in
          ('restore_send_attempted','restore_send_returned','terminal_protocol_success_observed')),
          'SUPERVISION_RESTORE_RECEIPT_MISSING')
        return receipt

class BoundRuntime:
    """Reject device/organization/certificate switching between supervision and handoff."""
    def __init__(self, inner, serial, expected):
        self.inner=inner; self.serial=serial; self.expected=expected
    def __getattr__(self,name):return getattr(self.inner,name)
    async def usb(self, serial):
        stage.require(serial in (None,self.serial),'FULL_FLOW_DEVICE_CHANGED')
        actual=await self.inner.usb(self.serial)
        stage.require(actual==self.serial,'FULL_FLOW_DEVICE_CHANGED')
        return actual
    async def connect(self, serial):
        stage.require(serial==self.serial,'FULL_FLOW_DEVICE_CHANGED')
        return await self.inner.connect(serial)
    async def state(self, device):
        raw=stage.checked_state(await self.inner.state(device),self.serial)
        stage.require(raw[1]==self.expected,'FULL_FLOW_SUPERVISION_STATE_CHANGED')
        return raw

async def run_full_trial(config,ui,*,make_supervision=NativeSupervision,
                         supervisor_factory=legacy.Supervisor,bootstrap=legacy.bootstrap,
                         make_handoff_runtime=setup.runtime_factory,run_setup=setup.run_trial):
    """Explicit local UI only. Completion still means reboot/identity, NOT enrollment proof."""
    out={**stage.FALSE_PROOFS,'status':'BLOCKED_BEFORE_ATTEMPT','code':'FULL_FLOW_NOT_STARTED',
      'capture_attempted':False,'selective_capture_validated':False,
      'capture_is_recovery_backup':False,'status_normalization_fields':[],
      'device_mutation_may_have_occurred':False,'supervision_readback_observed':False}
    guard=None; native=None; supervisor=None; report=None; failure=None
    try:
        stage.require(type(config) is setup.Config,'CONFIG_INVALID')
        stage.require(config.derive_partial_status is True,'PARTIAL_STATUS_PERMISSION_REQUIRED')
        stage.check_endpoint(config.endpoint,config.known_mdm_urls)
        work=stage.real_directory(config.work_root); base=stage.real_directory(config.guard_base)
        stage.require(not base.is_relative_to(work) and not work.is_relative_to(base),'GUARD_MUST_BE_OUTSIDE_WORKSPACE')
        native=make_supervision()
        serial=stage.safe_serial(await native.usb())
        guard=setup.guard_for(base,serial)
        # A prior capture or write in EITHER phase requires manual review, never repeat.
        for name in (WRITE_MARKER,CAPTURE_MARKER,stage.MARKER,stage.CAPTURE_MARKER):
            stage.require(not os.path.lexists(guard/name),'FULL_FLOW_PREVIOUS_ATTEMPT_DO_NOT_REPEAT')
        async with await native.connect(serial) as device:
            legacy.need(device.paired is True,'DEVICE_NOT_ALREADY_PAIRED')
            values,cloud,profiles=await asyncio.wait_for(native.state(device),40)
            legacy.baseline(values,cloud,profiles,serial)
            legacy.need(await device.get_value('com.apple.mobile.backup','WillEncrypt') is False,
                        'BACKUP_ENCRYPTION_ENABLED_OR_UNKNOWN')
        decision=await ui.capture_consent(CAPTURE_WARNING)
        stage.require(type(decision) is setup.CaptureDecision and decision.approved is True and
          decision.separate_recovery_backup_checked is True and
          decision.recovery_usability_unverified_acknowledged is True,'CAPTURE_CONSENT_DECLINED')
        folder=Path(tempfile.mkdtemp(prefix='full-supervision-',dir=work))
        report=legacy.Report(folder)
        supervisor=supervisor_factory()  # private key never serialized or reported
        calls=0
        async def consent():
            nonlocal calls
            calls+=1
            stage.require(calls==1,'RESTORE_CONSENT_REPEATED')
            return await ui.restore_consent(SUPERVISION_WARNING)
        expected=await bootstrap(native,serial,supervisor,'KosherGuard',folder,guard,report,consent)
        # Not enough that restore returned: bootstrap has checked cloud identity, empty
        # profile inventory, and authenticated with THIS in-memory supervisor key.
        stage.require_cloud(expected)
        stage.require(expected['SupervisorHostCertificates']==[supervisor.public_der],
                      'FULL_FLOW_SUPERVISION_STATE_CHANGED')
        out['supervision_readback_observed']=True
        def bound(candidate):
            return BoundRuntime(make_handoff_runtime(candidate),serial,expected)
        result=await run_setup(config,ui,make_runtime=bound)
        stage.require(type(result) is dict and result.get('status') in setup.STATUSES,'RUNNER_RESULT_INVALID')
        out.update(result)
        out['supervision_readback_observed']=True
        if out['status']=='BLOCKED_BEFORE_ATTEMPT':
            # Phase 2 may be blocked BEFORE its write, but phase 1 DID modify the phone.
            out['status']='UNCERTAIN_DO_NOT_REPEAT'
            out['code']='FULL_FLOW_HANDOFF_BLOCKED_AFTER_SUPERVISION'
    except (KeyboardInterrupt,asyncio.CancelledError) as exc:
        failure=exc
        out['code']='CANCELLED_DO_NOT_AUTOMATICALLY_RETRY'
    except (stage.Reject,legacy.Stop) as exc:
        failure=exc
        allowed={'CONFIG_INVALID','PARTIAL_STATUS_PERMISSION_REQUIRED','CAPTURE_CONSENT_DECLINED',
                 'DEVICE_NOT_ALREADY_PAIRED','FULL_FLOW_PREVIOUS_ATTEMPT_DO_NOT_REPEAT',
                 'FULL_FLOW_SUPERVISION_STATE_CHANGED','FULL_FLOW_DEVICE_CHANGED','RESTORE_CONSENT_DECLINED'}
        out['code']=exc.code if exc.code in allowed else 'FULL_FLOW_SUPERVISION_REJECTED'
    except Exception as exc:
        failure=exc
        # Never export exception strings/certificates/IDs/backups/challenges.
        out['code']='FULL_FLOW_SUPERVISION_FAILED'
    finally:
        # The historical supervision report uses fixed stages and bounded native
        # numeric error codes, not arbitrary exception text or payloads.
        if report is not None and failure is not None:
            try:report.failed(failure)
            except Exception:pass  # A reporting failure must never trigger a retry.
        if report is not None:
            out['supervision_stage']=report.data.get('stage','preflight')
        mutated=guard is not None and os.path.lexists(guard/WRITE_MARKER)
        captured=guard is not None and os.path.lexists(guard/CAPTURE_MARKER)
        out['capture_attempted']=out['capture_attempted'] or captured
        out['device_mutation_may_have_occurred']=out['device_mutation_may_have_occurred'] or mutated
        if mutated and out['status']=='BLOCKED_BEFORE_ATTEMPT':out['status']='UNCERTAIN_DO_NOT_REPEAT'
        # No private key is retained outside this call. Keep warning explicit in UI.
        supervisor=None
    return out
