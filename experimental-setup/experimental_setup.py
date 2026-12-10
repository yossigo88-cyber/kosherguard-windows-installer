"""Explicitly opted-in unverified trial coordinator. No action on import.
Uses the real runner's synchronous consent callback and mutable report ABI.
No alternate restore loop, erase, direct InstallProfile, pairing, or retry path.
"""
import asyncio
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import tempfile
import setup_handoff_runner as runner
from experimental_stage import (Reject,require,real_directory,safe_serial,checked_state,
 compare_states,check_endpoint,build_trial_stage,FALSE_PROOFS,MARKER,CAPTURE_MARKER)

ENDPOINT='https://mdm.kosherguard.xyz/mdm/ade/enroll'
KNOWN_URLS=('https://mdm.kosherguard.xyz/mdm','https://mdm.kosherguard.xyz/checkin')
CAPTURE_WARNING=('Capture a selective backup from the single paired supervised test iPhone. '
 'This is NOT a recovery backup; extra data may be transferred before pruning. '
 'A separate complete recovery backup is required; this program cannot verify its usability. '
 'No automatic capture retry will occur.')
RESTORE_WARNING=('ONE-ATTEMPT UNVERIFIED EXPERIMENTAL SYSTEM-FILE RESTORE. '
 'Potential data loss, setup failure or unusable enrollment. Device acceptance, '
 'data retention, non-ABM enrollment and removal behavior are UNPROVEN. '
 'No explicit erase or direct profile-install command is used, but that does NOT guarantee data safety. '
 'The attempt marker remains after failure or completion. Do not repeat an uncertain attempt.')
STATUSES=frozenset(('BLOCKED_BEFORE_ATTEMPT','UNCERTAIN_DO_NOT_REPEAT','REBOOT_AND_IDENTITY_OBSERVED'))

@dataclass(frozen=True)
class CaptureDecision:
    approved:bool=False
    separate_recovery_backup_checked:bool=False
    recovery_usability_unverified_acknowledged:bool=False

@dataclass(frozen=True)
class Config:
    work_root:Path
    guard_base:Path
    derive_partial_status:bool=False
    endpoint:str=ENDPOINT
    known_mdm_urls:tuple=KNOWN_URLS

def runtime_factory(stage):
    from native_bridge import NativeRuntime
    return NativeRuntime(staged_candidate=stage)

def guard_for(base,serial):
    guard=base/hashlib.sha256(serial.encode('ascii')).hexdigest()
    guard.mkdir(mode=0o700,exist_ok=True)
    return real_directory(guard)

def capture_marker(guard):
    try:
        with (guard/CAPTURE_MARKER).open('xb') as stream:
            stream.write(b'{"capture_attempted":true,"automatic_retry":false}\n')
            stream.flush();os.fsync(stream.fileno())
        if os.name!='nt':
            fd=os.open(guard,os.O_RDONLY|os.O_DIRECTORY)
            try:os.fsync(fd)
            finally:os.close(fd)
    except FileExistsError:raise Reject('CAPTURE_ALREADY_ATTEMPTED_MANUAL_REVIEW') from None
    except OSError:raise Reject('CAPTURE_MARKER_WRITE_FAILED') from None

async def runner_bridge(*,runtime,serial,expected_cloud,restore_root,guard_root,validate_staged,request_consent):
    # The actual runner invokes a synchronous zero-argument consent callback.
    # Obtain the local async decision immediately before invocation instead of
    # passing a coroutine or blocking an active event loop. Runner then performs
    # its two fresh state/fingerprint checks before consuming its durable marker.
    approved=(await request_consent()) is True
    used=False
    def one_use_consent():
        nonlocal used
        if used:return False
        used=True
        return approved
    raw={}
    try:
        await runner.execute(runtime,serial,expected_cloud,restore_root,guard_root,
                             validate_staged,one_use_consent,raw)
    except runner.HandoffError:
        # Preserve the runner's failure status, never fabricate a successful result.
        if raw.get('status') not in STATUSES:raise
    status=raw.get('status')
    require(type(status) is str and status in STATUSES,'RUNNER_RESULT_INVALID')
    return status

async def run_trial(config,ui,*,make_runtime=runtime_factory,run_handoff=runner_bridge):
    """At most one capture and one real one-attempt handoff. Explicit UI only.
    Backend injection is for off-device tests, not a claim of native validation.
    """
    report={**FALSE_PROOFS,'status':'BLOCKED_BEFORE_ATTEMPT','code':'NOT_STARTED',
      'capture_attempted':False,'selective_capture_validated':False,
      'capture_is_recovery_backup':False,'status_normalization_fields':[],
      'device_mutation_may_have_occurred':False}
    prep=None;device=None;live=None;guard=None;phase='PREFLIGHT'
    def marked():return guard is not None and os.path.lexists(guard/MARKER)
    async def close_preparation():
        nonlocal device,prep
        d,device=device,None;r,prep=prep,None;bad=False
        if d is not None:
            try:await asyncio.wait_for(d.close(),15)
            except BaseException:bad=True
        if r is not None:
            try:
                if await asyncio.wait_for(r.close(),15) is False:bad=True
            except BaseException:bad=True
        require(not bad,'PREPARATION_CLOSE_FAILED')
    try:
        require(type(config) is Config,'CONFIG_INVALID')
        require(type(config.derive_partial_status) is bool,'STATUS_PERMISSION_INVALID')
        require(callable(run_handoff),'RUNNER_UNBOUND')
        check_endpoint(config.endpoint,config.known_mdm_urls)
        work=real_directory(config.work_root);base=real_directory(config.guard_base)
        require(not base.is_relative_to(work) and not work.is_relative_to(base),'GUARD_MUST_BE_OUTSIDE_WORKSPACE')
        # Stage-bounded preflight: USB discovery, connection, then state query.
        phase='DEVICE_PREFLIGHT_USB'
        prep=make_runtime(None)
        serial=safe_serial(await prep.usb(None))
        guard=guard_for(base,serial)
        require(not marked(),'RESTORE_ALREADY_ATTEMPTED_DO_NOT_REPEAT')
        require(not os.path.lexists(guard/CAPTURE_MARKER),'CAPTURE_ALREADY_ATTEMPTED_MANUAL_REVIEW')
        phase='DEVICE_PREFLIGHT_CONNECT'
        device=await prep.connect(serial)
        require(getattr(device,'paired',None) is True,'DEVICE_NOT_ALREADY_PAIRED')
        require(getattr(device,'udid',None)==serial,'CONNECTION_IDENTITY_MISMATCH')
        phase='DEVICE_PREFLIGHT_STATE'
        before=checked_state(await prep.state(device),serial)
        require(await prep.encryption_enabled(device) is False,'DEVICE_BACKUP_ENCRYPTION_ENABLED_OR_UNKNOWN')
        phase='CAPTURE_CONSENT'
        decision=await ui.capture_consent(CAPTURE_WARNING)
        require(type(decision) is CaptureDecision and decision.approved is True
          and decision.separate_recovery_backup_checked is True
          and decision.recovery_usability_unverified_acknowledged is True,'CAPTURE_CONSENT_DECLINED')
        trial=Path(tempfile.mkdtemp(prefix='experimental-',dir=work))
        capture_root=trial/'capture';capture_root.mkdir(mode=0o700)
        restore_root=trial/'stage';restore_root.mkdir(mode=0o700)
        capture_marker(guard)
        phase='CAPTURE';report['capture_attempted']=True
        await prep.capture(device,capture_root)
        after=checked_state(await prep.state(device),serial);compare_states(before,after)
        require(await prep.encryption_enabled(device) is False,'DEVICE_ENCRYPTION_CHANGED_OR_UNKNOWN')
        phase='STAGE'
        stage=build_trial_stage(source=capture_root/serial,output=restore_root/serial,
          serial=serial,endpoint=config.endpoint,known_mdm_urls=config.known_mdm_urls,
          before=before,after=after,derive_partial_status=config.derive_partial_status)
        report['selective_capture_validated']=True
        report['status_normalization_fields']=list(stage.report['status_normalization_fields'])
        stage.validate_staged()
        phase='PREPARATION_CLOSE';await close_preparation()
        phase='HANDOFF';live=make_runtime(stage)
        calls=0;granted=False
        async def request_consent():
            nonlocal calls,granted
            calls+=1;require(calls==1,'RESTORE_CONSENT_REPEATED')
            granted=(await ui.restore_consent(RESTORE_WARNING)) is True
            return granted
        status=await run_handoff(runtime=live,serial=serial,expected_cloud=after[1],
          restore_root=restore_root,guard_root=guard,validate_staged=stage.validate_staged,
          request_consent=request_consent)
        require(type(status) is str and status in STATUSES,'RUNNER_RESULT_INVALID')
        require(status=='BLOCKED_BEFORE_ATTEMPT' or calls==1 and granted,'RUNNER_CONSENT_CONTRACT_VIOLATION')
        require(status=='BLOCKED_BEFORE_ATTEMPT' or marked(),'RUNNER_MARKER_CONTRACT_VIOLATION')
        require(not(status=='BLOCKED_BEFORE_ATTEMPT' and marked()),'RUNNER_MARKER_STATUS_INCONSISTENT')
        report['status']=status
        report['code']='REBOOT_IDENTITY_ONLY_NO_ENROLLMENT_PROOF' if status=='REBOOT_AND_IDENTITY_OBSERVED' else status
    except Reject as exc:
        report['status']='UNCERTAIN_DO_NOT_REPEAT' if marked() else 'BLOCKED_BEFORE_ATTEMPT'
        report['code']=exc.code
    except asyncio.CancelledError:
        report['status']='UNCERTAIN_DO_NOT_REPEAT' if marked() else 'BLOCKED_BEFORE_ATTEMPT'
        report['code']='CANCELLED_DO_NOT_AUTOMATICALLY_RETRY'
    except Exception:
        report['status']='UNCERTAIN_DO_NOT_REPEAT' if marked() else 'BLOCKED_BEFORE_ATTEMPT'
        report['code']={
          'PREFLIGHT':'PREFLIGHT_REJECTED',
          'DEVICE_PREFLIGHT_USB':'DEVICE_PREFLIGHT_USB_REJECTED',
          'DEVICE_PREFLIGHT_CONNECT':'DEVICE_PREFLIGHT_CONNECT_REJECTED',
          'DEVICE_PREFLIGHT_STATE':'DEVICE_PREFLIGHT_STATE_REJECTED',
          'CAPTURE_CONSENT':'CAPTURE_CONSENT_FAILED','CAPTURE':'CAPTURE_UNCERTAIN_NO_AUTOMATIC_RETRY',
          'STAGE':'STAGE_REJECTED','PREPARATION_CLOSE':'PREPARATION_CLOSE_FAILED','HANDOFF':'HANDOFF_FAILED'}[phase]
    finally:
        failed=False
        try:await close_preparation()
        except BaseException:failed=True
        if live is not None:
            try:
                if await asyncio.wait_for(live.close(),15) is False:failed=True
            except BaseException:failed=True
        if failed:
            report['status']='UNCERTAIN_DO_NOT_REPEAT' if marked() else 'BLOCKED_BEFORE_ATTEMPT'
            report['code']='OWNED_RESOURCE_CLOSE_FAILED'
        report['device_mutation_may_have_occurred']=marked()
    return report
