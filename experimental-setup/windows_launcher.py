"""Windows experimental setup launcher, NOT a verified installation-ready build.
No native access at import, startup, --help or --self-check. The GUI's distinct
trial action requires deliberate local capture and restore consents.
"""
from __future__ import annotations
import argparse
import asyncio
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from importlib import metadata
import inspect
import json
import logging
import os
import platform
import queue
import sys
import threading

TITLE='KosherGuard Experimental Setup'
WARNING='Unverified experimental trial; possible data loss. No device operation on launch.'
PIN='11.70.0'
MODELS=frozenset(('iPhone10,1','iPhone10,4'))
IOS='16.7.16'
REASONS=('windows_required','dependency_missing','dependency_version_mismatch',
 'usb_count_invalid','not_paired','model_unsupported','ios_unsupported',
 'supervision_required','unknown_state','check_timed_out','cleanup_failed',
 'usb_service_unavailable','device_identity_invalid')
# Bounded startup stage: identifies which step a blocked check reached.
STAGES=('not_started','platform','dependency','usb_discovery','connect','state_query','complete')
ERROR_CODES={'NotPairedError':'not_paired','InvalidHostIDError':'not_paired',
 'PairingDialogResponsePendingError':'not_paired',
 'NoDeviceConnectedError':'usb_count_invalid','DeviceNotFoundError':'usb_count_invalid',
 'MultipleDevicesError':'usb_count_invalid','MultipleDevicesFoundError':'usb_count_invalid',
 'ConnectionRefusedError':'usb_service_unavailable',
 'ConnectionAbortedError':'usb_service_unavailable',
 'ConnectionResetError':'usb_service_unavailable',
 'MuxException':'usb_service_unavailable','MuxError':'usb_service_unavailable',
 'MuxVersionError':'usb_service_unavailable','BadDevError':'usb_service_unavailable',
 'ConnectionFailedError':'usb_service_unavailable',
 'ConnectionFailedToServiceError':'usb_service_unavailable',
 'StartServiceError':'usb_service_unavailable',
 'NoServiceConnectedError':'usb_service_unavailable',
 'ModuleNotFoundError':'dependency_missing','ImportError':'dependency_missing'}
NATIVE_STOP_CODES={'WINDOWS_REQUIRED':'windows_required',
 'EXACT_DEPENDENCY_REQUIRED':'dependency_version_mismatch',
 'EXACTLY_ONE_USB_REQUIRED':'usb_count_invalid',
 'DEVICE_IDENTITY_INVALID':'device_identity_invalid',
 'DEVICE_IDENTITY_CHANGED':'device_identity_invalid',
 'MODEL_OR_IOS_UNSUPPORTED':'unknown_state'}


def report(mode='self_check'):
    return {'schema_version':1,'product':TITLE,'mode':mode,'status':'not_run',
      'installation_available':False,'device_mutated':False,'enrollment_proven':False,
      'data_retention_proven':False,'stage':'not_started',
      'model':'unknown','ios':'unknown','supervised':None,
      'paired':None,'profile_count':None,'reason_flags':{k:False for k in REASONS}}


def encode_report(data):
    safe=report()
    for key,choices in {'mode':('self_check','check_device'),
      'status':('not_run','blocked','read_only_check_complete'),
      'model':('unknown','unsupported',*sorted(MODELS)),
      'ios':('unknown','unsupported',IOS),'stage':STAGES}.items():
        value=data.get(key)
        if type(value) is str and value in choices:safe[key]=value
    for key in ('supervised','paired'):
        if type(data.get(key)) is bool:safe[key]=data[key]
    value=data.get('profile_count')
    if type(value) is int and 0<=value<=10000:safe['profile_count']=value
    flags=data.get('reason_flags')
    if type(flags) is dict:
        for key in REASONS:safe['reason_flags'][key]=flags.get(key) is True
    return json.dumps(safe,sort_keys=True,indent=2)+'\n'


def save_report(path,data):
    fd=os.open(os.fspath(path),os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'w',encoding='utf-8',newline='\n') as stream:
        stream.write(encode_report(data))


def dependency_check():
    try:installed=metadata.version('pymobiledevice3')
    except metadata.PackageNotFoundError:return 'dependency_missing'
    return None if installed==PIN else 'dependency_version_mismatch'


def native_factory():
    from selective_device import Native
    return Native()


@contextmanager
def quiet_native():
    previous=logging.root.manager.disable
    with open(os.devnull,'w',encoding='utf-8') as sink:
        with redirect_stdout(sink),redirect_stderr(sink):
            logging.disable(sys.maxsize)
            try:yield
            finally:logging.disable(previous)


async def resolved(value):
    return await value if inspect.isawaitable(value) else value


def mark_exception(out,exc):
    code=ERROR_CODES.get(type(exc).__name__)
    if code is None and type(exc).__name__=='Stop':
        # Only bounded allowlisted codes; never stringify an exception/message.
        value=getattr(exc,'code',None)
        if type(value) is str:code=NATIVE_STOP_CODES.get(value)
    out['reason_flags'][code or 'unknown_state']=True


def inspect_state(out,state):
    if type(state) not in (tuple,list) or len(state)!=3:
        out['reason_flags']['unknown_state']=True;return
    values,cloud,profiles=state
    if type(values) is not dict or type(cloud) is not dict:
        out['reason_flags']['unknown_state']=True;return
    for source,dest,allowed,flag in (
      ('ProductType','model',MODELS,'model_unsupported'),
      ('ProductVersion','ios',frozenset((IOS,)),'ios_unsupported')):
        value=values.get(source)
        if type(value) is str and value:
            out[dest]=value if value in allowed else 'unsupported'
            if value not in allowed:out['reason_flags'][flag]=True
        else:out['reason_flags']['unknown_state']=True
    # Existing adapters use cloud.IsSupervised. Never substitute root values.
    supervised=cloud.get('IsSupervised')
    if type(supervised) is bool:
        out['supervised']=supervised
        if not supervised:out['reason_flags']['supervision_required']=True
    else:out['reason_flags']['unknown_state']=True
    inventory=profiles.get('ProfileMetadata') if type(profiles) is dict else None
    if (type(profiles) is dict and profiles.get('Status')=='Acknowledged'
      and type(inventory) is dict and len(inventory)<=10000
      and all(type(k) is str and type(v) is dict for k,v in inventory.items())):
        out['profile_count']=len(inventory)
    else:out['reason_flags']['unknown_state']=True


async def device_check(*,backend_factory=native_factory,
                       system=platform.system,dependency=dependency_check):
    out=report('check_device');out['status']='blocked';device=None
    out['stage']='platform'
    try:
        if system()!='Windows':
            out['reason_flags']['windows_required']=True;return out
        out['stage']='dependency'
        problem=dependency()
        if problem is not None:
            out['reason_flags'][problem if problem in REASONS else 'unknown_state']=True;return out
        out['stage']='usb_discovery'
        with quiet_native():
            try:
                backend=backend_factory()
                serial=await asyncio.wait_for(resolved(backend.usb(serial=None,allow_absent=False)),15)
                if type(serial) is not str or not serial:
                    out['reason_flags']['unknown_state']=True
                else:
                    out['stage']='connect'
                    device=await asyncio.wait_for(resolved(backend.connect(serial)),20)
                    paired=getattr(device,'paired',None)
                    if type(paired) is bool:out['paired']=paired
                    if device is None or paired is not True:
                        out['reason_flags']['not_paired']=True
                    else:
                        out['stage']='state_query'
                        inspect_state(out,await asyncio.wait_for(resolved(backend.state(device)),30))
                        out['stage']='complete'
            except asyncio.TimeoutError:
                out['reason_flags']['check_timed_out']=True
            except Exception as exc:
                mark_exception(out,exc)
            finally:
                if device is not None:
                    try:await asyncio.wait_for(resolved(device.close()),10)
                    except Exception:out['reason_flags']['cleanup_failed']=True
    except Exception:
        out['reason_flags']['unknown_state']=True
    if not any(out['reason_flags'].values()):out['status']='read_only_check_complete'
    return out


def gui():
    from trial_ui import gui as trial_gui
    return trial_gui()


class Parser(argparse.ArgumentParser):
    def error(self,message):self.exit(2,'Invalid arguments; use --help.\n')


def main(argv=None):
    parser=Parser(description=TITLE+'. '+WARNING)
    modes=parser.add_mutually_exclusive_group()
    modes.add_argument('--self-check',action='store_true',help='Static build status; no device access')
    modes.add_argument('--check-device',action='store_true',help='Explicit read-only check of already-paired test phone')
    parser.add_argument('--save-report',metavar='NEW_FILE',help='Create new redacted JSON report for a CLI action')
    args=parser.parse_args(argv)
    if args.save_report and not (args.self_check or args.check_device):parser.error('CLI action required')
    if not (args.self_check or args.check_device):return gui()
    out=asyncio.run(device_check()) if args.check_device else report()
    print(encode_report(out),end='')
    if args.save_report:
        try:save_report(args.save_report,out)
        except Exception:
            print('Report not saved; choose a new writable file.',file=sys.stderr);return 2
    return 1 if out['status']=='blocked' else 0

if __name__=='__main__':
    try:raise SystemExit(main())
    except KeyboardInterrupt:
        print('Read-only action interrupted; no installation attempted.',file=sys.stderr)
        raise SystemExit(130) from None
    except Exception:
        print('Development preview unavailable; unknown_state.',file=sys.stderr)
        raise SystemExit(2) from None
