"""Local GUI for an explicitly authorized, UNVERIFIED experimental setup trial.
No action on import/startup. All native work starts only from a local button.
Native consent is gathered in this local application, not inferred from chat.
"""
import asyncio
from concurrent.futures import Future
import json
import os
from pathlib import Path
import queue
import threading

TITLE='KosherGuard Experimental Setup'
STATUSES=('BLOCKED_BEFORE_ATTEMPT','UNCERTAIN_DO_NOT_REPEAT','REBOOT_AND_IDENTITY_OBSERVED')
CODES=frozenset('''FULL_FLOW_NOT_STARTED FULL_FLOW_PREVIOUS_ATTEMPT_DO_NOT_REPEAT
 FULL_FLOW_SUPERVISION_STATE_CHANGED FULL_FLOW_DEVICE_CHANGED FULL_FLOW_SUPERVISION_REJECTED
 FULL_FLOW_SUPERVISION_FAILED FULL_FLOW_HANDOFF_BLOCKED_AFTER_SUPERVISION RESTORE_CONSENT_DECLINED NOT_STARTED PATH_NOT_ABSOLUTE_OR_TRAVERSAL PATH_NOT_REAL_DIRECTORY
 DEVICE_IDENTIFIER_INVALID ENDPOINT_SYNTAX_REJECTED CLOUD_NOT_DICT DEVICE_NOT_SUPERVISED
 SUPERVISOR_CERTIFICATE_INVALID CONFIGURATION_SOURCE_INVALID MANDATORY_FLAG_INVALID
 UNREMOVABLE_FLAG_INVALID ORGANIZATION_IDENTITY_MISSING DEVICE_STATE_INVALID DEVICE_VALUES_INVALID
 DEVICE_MODEL_VERSION_OR_IDENTITY_REJECTED PROFILE_QUERY_UNACKNOWLEDGED PROFILE_METADATA_INVALID
 EXISTING_PROFILES_PRESENT DEVICE_CHANGED_DURING_CAPTURE CLOUD_CHANGED_DURING_CAPTURE
 PROFILES_CHANGED_DURING_CAPTURE CAPTURE_TOTAL_TOO_LARGE CAPTURE_EMPTY
 PREVIOUS_CONFIGURATION_URL_CONFLICT CANDIDATE_PRESERVATION_FAILED STATUS_PERMISSION_INVALID
 STAGE_ALREADY_EXISTS SELECTIVE_CAPTURE_REJECTED CAPTURE_CLOUD_MISMATCH CAPTURE_NOT_FINISHED
 CAPTURE_ENCRYPTED BACKUP_KEYBAG_MISSING SOURCE_METADATA_CHANGED FULL_BACKUP_FLAG_INVALID
 PARTIAL_STATUS_PERMISSION_REQUIRED WRITER_BYTES_CHANGED SOURCE_REVALIDATION_REJECTED
 SOURCE_CAPTURE_CHANGED CAPTURE_ALREADY_ATTEMPTED_MANUAL_REVIEW CAPTURE_MARKER_WRITE_FAILED
 RUNNER_RESULT_INVALID CONFIG_INVALID RUNNER_UNBOUND GUARD_MUST_BE_OUTSIDE_WORKSPACE
 RESTORE_ALREADY_ATTEMPTED_DO_NOT_REPEAT DEVICE_NOT_ALREADY_PAIRED CONNECTION_IDENTITY_MISMATCH
 DEVICE_BACKUP_ENCRYPTION_ENABLED_OR_UNKNOWN CAPTURE_CONSENT_DECLINED
 DEVICE_ENCRYPTION_CHANGED_OR_UNKNOWN RESTORE_CONSENT_REPEATED RUNNER_CONSENT_CONTRACT_VIOLATION
 RUNNER_MARKER_CONTRACT_VIOLATION RUNNER_MARKER_STATUS_INCONSISTENT
 REBOOT_IDENTITY_ONLY_NO_ENROLLMENT_PROOF CANCELLED_DO_NOT_AUTOMATICALLY_RETRY
 PREFLIGHT_REJECTED DEVICE_PREFLIGHT_REJECTED DEVICE_PREFLIGHT_USB_REJECTED
 DEVICE_PREFLIGHT_CONNECT_REJECTED DEVICE_PREFLIGHT_STATE_REJECTED CAPTURE_CONSENT_FAILED
 CAPTURE_UNCERTAIN_NO_AUTOMATIC_RETRY STAGE_REJECTED PREPARATION_CLOSE_FAILED HANDOFF_FAILED
 OWNED_RESOURCE_CLOSE_FAILED BLOCKED_BEFORE_ATTEMPT UNCERTAIN_DO_NOT_REPEAT
 TRIAL_INTERRUPTED_DO_NOT_RETRY UNKNOWN_TRIAL_STATE'''.split())


def encode_trial_report(data):
    safe={'product':TITLE,'experimental':True,'entrypoint_contract_verified':False,
      'restore_compatibility_verified':False,'data_preservation_proven':False,
      'enrollment_proven':False,'removal_proven':False,'live_endpoint_tested':False,
      'capture_is_recovery_backup':False,'status':'BLOCKED_BEFORE_ATTEMPT',
      'code':'UNKNOWN_TRIAL_STATE','capture_attempted':False,
      'selective_capture_validated':False,'device_mutation_may_have_occurred':True,
      'supervision_readback_observed':False,'status_normalization_fields':[]}
    if data.get('status') in STATUSES:safe['status']=data['status']
    if type(data.get('code')) is str and data['code'] in CODES:safe['code']=data['code']
    for key in ('capture_attempted','selective_capture_validated','device_mutation_may_have_occurred','supervision_readback_observed'):
        if type(data.get(key)) is bool:safe[key]=data[key]
    stages={'preflight','baseline','capture','validate_capture','stage','restore',
      'restart_after_restore','supervision_readback','supervisor_authenticate'}
    if data.get('supervision_stage') in stages:safe['supervision_stage']=data['supervision_stage']
    if data.get('status_normalization_fields')==['IsFullBackup']:
        safe['status_normalization_fields']=['IsFullBackup']
    return json.dumps(safe,sort_keys=True,indent=2)+'\n'


def local_config(derive_partial):
    from experimental_setup import Config
    from experimental_stage import real_directory
    base=os.environ.get('LOCALAPPDATA')
    if not base:raise RuntimeError('No stable local application directory')
    parent=real_directory(Path(base))
    app=parent/'KosherGuard-Experimental-Setup';app.mkdir(mode=0o700,exist_ok=True);real_directory(app)
    # Separate persistent guard store and disposable/per-attempt workspaces.
    work=app/'trials';guards=app/'persistent-guards'
    work.mkdir(mode=0o700,exist_ok=True);guards.mkdir(mode=0o700,exist_ok=True)
    real_directory(work);real_directory(guards)
    return Config(work,guards,derive_partial_status=derive_partial)


class QueuedConsent:
    def __init__(self,events):self.events=events
    async def ask(self,kind,warning):
        future=Future();self.events.put(('question',kind,warning,future))
        return await asyncio.wrap_future(future)
    async def capture_consent(self,warning):return await self.ask('capture',warning)
    async def restore_consent(self,warning):return await self.ask('restore',warning)


def gui():
    try:
        import tkinter as tk
        from tkinter import filedialog,messagebox
        window=tk.Tk()
    except Exception:
        print('Graphical launcher unavailable; no trial started.');return 2
    window.title(TITLE);window.geometry('820x700')
    tk.Label(window,text=TITLE,font=('',15,'bold')).pack(pady=8)
    tk.Label(window,text='UNVERIFIED EXPERIMENT — possible data loss or setup failure.\n'
      'Full flow: UNSUPERVISED disposable iPhone 8 / iOS 16.7.16 → own supervision → MDM setup handoff.\n'
      'No device operation starts automatically. No enrollment or data-retention guarantee.',
      wraplength=780,fg='#a00000').pack(pady=8)
    derived=tk.BooleanVar(value=False)
    tk.Checkbutton(window,text='Permit deriving a partial staged backup flag (IsFullBackup=False);\n'
      'the original selective capture remains unchanged. Required for this trial.',
      variable=derived).pack(pady=6)
    events=queue.Queue();busy=False;current=None;current_kind='trial'
    text=tk.Text(window,height=24,width=100);text.pack(fill='both',expand=True,padx=10,pady=8)
    def show(value):
        text.configure(state='normal');text.delete('1.0','end');text.insert('end',value);text.configure(state='disabled')
    def finish(kind,result):
        nonlocal busy,current,current_kind
        current=result;current_kind=kind;busy=False
        trial.configure(state='normal');check.configure(state='normal');save.configure(state='normal')
        if kind=='trial':
            show(encode_trial_report(result))
            if result.get('status')=='UNCERTAIN_DO_NOT_REPEAT':
                status.configure(text='Uncertain attempt. DO NOT REPEAT; manual review required.')
            elif result.get('status')=='REBOOT_AND_IDENTITY_OBSERVED':
                status.configure(text='Reboot and identity observed only. Enrollment and retained data NOT verified.')
            else:status.configure(text='Trial blocked before restore. See bounded reason code. No automatic retry.')
        else:
            from windows_launcher import encode_report
            show(encode_report(result));status.configure(text='Read-only check completed; this is not an installation result.')
    def process_question(kind,warning,future):
        from experimental_setup import CaptureDecision
        try:
            if kind=='capture':
                approved=messagebox.askyesno('Approve selective capture?',warning,parent=window,default='no',icon='warning')
                backup=approved and messagebox.askyesno('Separate recovery backup',
                  'Have you separately created and checked a complete recovery backup?\nThe selective capture is NOT that backup.',
                  parent=window,default='no',icon='warning')
                unverified=backup and messagebox.askyesno('Acknowledge backup uncertainty',
                  'This program cannot verify that your recovery backup will restore. Continue with that uncertainty?',
                  parent=window,default='no',icon='warning')
                answer=CaptureDecision(approved,backup,unverified)
            else:
                answer=messagebox.askyesno('Approve ONE experimental system restore?',warning,
                  parent=window,default='no',icon='warning')
            future.set_result(answer)
        except BaseException:
            if not future.done():future.set_result(CaptureDecision() if kind=='capture' else False)
    def poll():
        try:
            while True:
                item=events.get_nowait()
                if item[0]=='question':process_question(*item[1:])
                elif item[0]=='result':finish(*item[1:])
        except queue.Empty:pass
        window.after(100,poll)
    def run_worker(kind,derive):
        try:
            if kind=='trial':
                from full_flow import run_full_trial as run_trial
                from windows_launcher import quiet_native
                with quiet_native():
                    result=asyncio.run(run_trial(local_config(derive),QueuedConsent(events)))
            else:
                from windows_launcher import device_check
                result=asyncio.run(device_check())
        except BaseException:
            result={'status':'UNCERTAIN_DO_NOT_REPEAT','code':'TRIAL_INTERRUPTED_DO_NOT_RETRY',
              'device_mutation_may_have_occurred':True} if kind=='trial' else {}
        events.put(('result',kind,result))
    def start(kind):
        nonlocal busy
        if busy:return
        if kind=='trial':
            import platform
            if platform.system()!='Windows':
                messagebox.showerror('Windows required','No trial started. A Windows build is required.',parent=window);return
            if not derived.get():
                messagebox.showinfo('Explicit staging permission required',
                  'Read and select the staged partial-backup option before starting. No device access has occurred.',parent=window);return
        busy=True;trial.configure(state='disabled');check.configure(state='disabled');save.configure(state='disabled')
        status.configure(text='Experimental workflow running; local approvals may follow.' if kind=='trial' else 'Read-only check running.')
        threading.Thread(target=run_worker,args=(kind,derived.get()),daemon=False).start()
    def save_selected():
        if current is None:return
        path=filedialog.asksaveasfilename(title='Save redacted report to NEW file',defaultextension='.json',parent=window)
        if not path:return
        try:
            if current_kind=='trial':
                with open(path,'x',encoding='utf-8') as stream:stream.write(encode_trial_report(current))
            else:
                from windows_launcher import save_report
                save_report(path,current)
        except Exception:status.configure(text='Report not saved. Choose a new writable file.')
        else:status.configure(text='Redacted report saved.')
    trial=tk.Button(window,text='Experimental supervised setup trial…',command=lambda:start('trial'));trial.pack(pady=5)
    check=tk.Button(window,text='Optional read-only phone check',command=lambda:start('check'));check.pack()
    save=tk.Button(window,text='Save redacted report…',command=save_selected,state='disabled');save.pack(pady=5)
    status=tk.Label(window,text='No device access has occurred.',wraplength=780);status.pack(pady=5)
    def close_window():
        if busy:messagebox.showwarning('Operation in progress',
          'Do not disconnect the phone or repeat the operation. Wait for its bounded result.\n'
          'Force-closing during restore can leave an uncertain state; markers are never reset automatically.',parent=window)
        else:window.destroy()
    window.protocol('WM_DELETE_WINDOW',close_window)
    show('Development source. No native Windows build or real-phone validation has been established here.\n'
      'An experimental attempt is NOT proof of installation, data retention or non-removable management.\n')
    window.after(100,poll);window.mainloop();return 0
