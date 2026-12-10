"""Distinct opt-in UNVERIFIED experimental trial path. Strict APIs unchanged.
No network, subprocess, device access or fabricated identity/keybag. This does
not turn user consent or static server source into verified device compatibility.
"""
import copy
import hashlib
import os
from pathlib import Path
import plistlib
import re
import stat
import enrollment_contract
import offline_stage
import selective_device
import strict_mbdb

MARKER='DO-NOT-REPEAT-SETUP-HANDOFF.json'
CAPTURE_MARKER='EXPERIMENTAL-CAPTURE-ATTEMPT.json'
FALSE_PROOFS={'experimental':True,'entrypoint_contract_verified':False,
 'restore_compatibility_verified':False,'data_preservation_proven':False,
 'enrollment_proven':False,'removal_proven':False,'live_endpoint_tested':False}
CHANGED=('CloudConfigurationUIComplete','ConfigurationWasApplied','AwaitDeviceConfigured','ConfigurationURL')

class Reject(ValueError):
    def __init__(self,code):self.code=code;super().__init__(code)

def require(condition,code):
    if not condition:raise Reject(code)

def real_directory(path):
    path=Path(path)
    require(path.is_absolute() and '..' not in path.parts,'PATH_NOT_ABSOLUTE_OR_TRAVERSAL')
    for p in (*reversed(path.parents),path):
        st=p.lstat()
        require(stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode)
                and not getattr(st,'st_file_attributes',0)&0x400,'PATH_NOT_REAL_DIRECTORY')
    return path

def safe_serial(value):
    require(type(value) is str and re.fullmatch('[a-fA-F0-9]{40}',value) is not None,'DEVICE_IDENTIFIER_INVALID')
    return value

def check_endpoint(endpoint,known):
    result=enrollment_contract.classify_candidate_url(endpoint,known)
    require(result.get('syntax_eligible') is True,'ENDPOINT_SYNTAX_REJECTED')
    # Its contract_verified flag is deliberately not promoted or overridden.

def require_cloud(cloud):
    require(type(cloud) is dict,'CLOUD_NOT_DICT')
    require(cloud.get('IsSupervised') is True,'DEVICE_NOT_SUPERVISED')
    certs=cloud.get('SupervisorHostCertificates')
    require(type(certs) is list and len(certs)==1 and type(certs[0]) is bytes and bool(certs[0]),'SUPERVISOR_CERTIFICATE_INVALID')
    require(type(cloud.get('ConfigurationSource')) is int and cloud['ConfigurationSource']==2,'CONFIGURATION_SOURCE_INVALID')
    require(cloud.get('IsMandatory') is True,'MANDATORY_FLAG_INVALID')
    lock=cloud.get('IsMDMUnremovable')
    require(lock is True or type(lock) is int and lock==1,'UNREMOVABLE_FLAG_INVALID')
    require(type(cloud.get('OrganizationMagic')) is str and bool(cloud['OrganizationMagic']),'ORGANIZATION_IDENTITY_MISSING')

def checked_state(raw,serial):
    require(type(raw) in (tuple,list) and len(raw)==3,'DEVICE_STATE_INVALID')
    values,cloud,profiles=raw
    require(type(values) is dict,'DEVICE_VALUES_INVALID')
    try:selective_device.identity_check(values,serial)
    except Exception:raise Reject('DEVICE_MODEL_VERSION_OR_IDENTITY_REJECTED') from None
    require_cloud(cloud)
    require(type(profiles) is dict and profiles.get('Status')=='Acknowledged','PROFILE_QUERY_UNACKNOWLEDGED')
    inventory=profiles.get('ProfileMetadata')
    require(type(inventory) is dict,'PROFILE_METADATA_INVALID')
    require(not inventory,'EXISTING_PROFILES_PRESENT')
    return copy.deepcopy((values,cloud,profiles))

def compare_states(before,after):
    for key in ('UniqueDeviceID','ProductType','ProductVersion'):
        require(before[0].get(key)==after[0].get(key),'DEVICE_CHANGED_DURING_CAPTURE')
    # Canonical plist bytes retain bool/int distinctions that dict equality loses.
    require(offline_stage._encode(before[1])==offline_stage._encode(after[1]),'CLOUD_CHANGED_DURING_CAPTURE')
    require(offline_stage._encode(before[2])==offline_stage._encode(after[2]),'PROFILES_CHANGED_DURING_CAPTURE')

def capture_fingerprint(folder):
    folder=real_directory(folder);total=0;items=[]
    for root,dirs,files in os.walk(folder,followlinks=False):
        parent=Path(root)
        for name in dirs:real_directory(parent/name)
        for name in files:
            p=parent/name
            data=offline_stage._read(p)  # bounded, nonlinked, single-link files
            total+=len(data)
            require(total<=offline_stage.MAX_TOTAL,'CAPTURE_TOTAL_TOO_LARGE')
            items.append((p.relative_to(folder).as_posix(),hashlib.sha256(data).hexdigest()))
    require(bool(items),'CAPTURE_EMPTY')
    return tuple(sorted(items))

def experimental_transform(cloud,endpoint):
    require_cloud(cloud)
    require(cloud.get('ConfigurationURL') in (None,'',endpoint),'PREVIOUS_CONFIGURATION_URL_CONFLICT')
    result=copy.deepcopy(cloud)
    for key in CHANGED[:-1]:result[key]=False
    result['ConfigurationURL']=endpoint
    for key in set(result)|set(cloud):
        if key not in CHANGED:
            require(key in result and key in cloud and
              offline_stage._encode({'v':result[key]})==offline_stage._encode({'v':cloud[key]}),'CANDIDATE_PRESERVATION_FAILED')
    return result

def build_trial_stage(*,source,output,serial,endpoint,known_mdm_urls,before,after,derive_partial_status=False):
    """Actual selective capture -> actual strict MBDB writer, never fake metadata.
    Source info/manifest bytes remain EXACT. Only explicitly permitted staged
    Status.IsFullBackup may change; original capture files are never written.
    """
    safe_serial(serial);check_endpoint(endpoint,known_mdm_urls)
    require(type(derive_partial_status) is bool,'STATUS_PERMISSION_INVALID')
    compare_states(before,after);require_cloud(after[1])
    source=real_directory(source);output=Path(output);real_directory(output.parent)
    require(not os.path.lexists(output),'STAGE_ALREADY_EXISTS')
    initial=capture_fingerprint(source)
    try:checked=selective_device.validate_selective(source,serial,expected_cloud=after[1])
    except Exception:raise Reject('SELECTIVE_CAPTURE_REJECTED') from None
    _,raw,cloud=checked['target']
    require(offline_stage._encode(plistlib.loads(raw))==offline_stage._encode(after[1]),'CAPTURE_CLOUD_MISMATCH')
    status=checked['status'];manifest=checked['manifest']
    require(status.get('SnapshotState')=='finished','CAPTURE_NOT_FINISHED')
    require(manifest.get('IsEncrypted') is False,'CAPTURE_ENCRYPTED')
    keybag=manifest.get('BackupKeyBag')
    require(type(keybag) is bytes and bool(keybag),'BACKUP_KEYBAG_MISSING')
    info_bytes=offline_stage._read(source/'Info.plist')
    manifest_bytes=offline_stage._read(source/'Manifest.plist')
    status_bytes=offline_stage._read(source/'Status.plist')
    # Require byte inputs read here to still describe the already checked source.
    require(offline_stage._encode(plistlib.loads(info_bytes))==offline_stage._encode(checked['info']) and
      offline_stage._encode(plistlib.loads(manifest_bytes))==offline_stage._encode(manifest) and
      offline_stage._encode(plistlib.loads(status_bytes))==offline_stage._encode(status),'SOURCE_METADATA_CHANGED')
    normalized=[]
    if status.get('IsFullBackup') is not False:
        require(status.get('IsFullBackup') is True,'FULL_BACKUP_FLAG_INVALID')
        require(derive_partial_status is True,'PARTIAL_STATUS_PERMISSION_REQUIRED')
        derived=copy.deepcopy(status);derived['IsFullBackup']=False
        status_bytes=offline_stage._encode(derived);normalized=['IsFullBackup']
    payload=offline_stage._encode(experimental_transform(cloud,endpoint))
    strict_mbdb.write_candidate(output,payload,info=info_bytes,status=status_bytes,manifest=manifest_bytes,timestamp=0)
    hashes=offline_stage._snapshot(output)
    expected={'Info.plist':info_bytes,'Manifest.plist':manifest_bytes,'Status.plist':status_bytes,strict_mbdb.PAYLOAD_NAME:payload}
    require(all(hashes[k]==hashlib.sha256(v).hexdigest() for k,v in expected.items()),'WRITER_BYTES_CHANGED')
    try:selective_device.validate_selective(source,serial,expected_cloud=after[1])
    except Exception:raise Reject('SOURCE_REVALIDATION_REJECTED') from None
    require(capture_fingerprint(source)==initial,'SOURCE_CAPTURE_CHANGED')
    report={**FALSE_PROOFS,'kind':'UNVERIFIED_EXPERIMENTAL_SETUP_STAGE',
      'status_normalization_fields':normalized,'cloud_changed_fields':list(CHANGED),
      'source_capture_is_recovery_backup':False}
    stage=offline_stage.StagedCandidate(output,report,tuple(sorted(hashes.items())))
    stage.validate_staged()
    return stage
