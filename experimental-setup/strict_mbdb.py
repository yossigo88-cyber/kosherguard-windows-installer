"""Offline narrow MBDB candidate writer. No device compatibility claim."""
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import plistlib
import struct

MAGIC = b'mbdb\x05\x00'
WIRE_DOMAIN = 'SysSharedContainerDomain-systemgroup.com.apple.configurationprofiles'
PAYLOAD_PATH = 'Library/ConfigurationProfiles/CloudConfigurationDetails.plist'
PATHS = ('', 'Library', 'Library/ConfigurationProfiles', PAYLOAD_PATH)
PAYLOAD_NAME = hashlib.sha1((WIRE_DOMAIN+'-'+PAYLOAD_PATH).encode()).hexdigest()
FIXED = struct.Struct('>HQIIIIIQBB')

class ValidationError(ValueError): pass

@dataclass(frozen=True)
class Record:
    domain: str
    path: str
    link: bytes | None
    datahash: bytes | None
    encryptionkey: bytes | None
    mode: int
    inode: int
    uid: int
    gid: int
    mtime: int
    atime: int
    ctime: int
    size: int
    flags: int
    properties: tuple = ()

def _uint(value,bits,name):
    if type(value) is not int or not 0 <= value < (1<<bits):
        raise ValidationError('invalid '+name)

def _plist(data,name,binary=False):
    if type(data) is not bytes or (binary and not data.startswith(b'bplist00')):
        raise ValidationError('invalid '+name+' format')
    try: value=plistlib.loads(data)
    except Exception as exc: raise ValidationError('invalid '+name+' plist') from exc
    if type(value) is not dict: raise ValidationError(name+' must contain a dictionary')
    return value

def build_payload_records(cloud_plist,*,timestamp=0):
    _plist(cloud_plist,'cloud',True); _uint(timestamp,32,'timestamp')
    records=tuple(Record(WIRE_DOMAIN,p,None,
        hashlib.sha1(cloud_plist).digest() if p==PAYLOAD_PATH else None,
        None,0o100644 if p==PAYLOAD_PATH else 0o40755,i+1,501,501,
        timestamp,timestamp,timestamp,len(cloud_plist) if p==PAYLOAD_PATH else 0,4)
        for i,p in enumerate(PATHS))
    return validate_payload_records(records,cloud_plist)

def validate_payload_records(records,cloud_plist=None):
    records=tuple(records)
    if len(records)!=4: raise ValidationError('exactly four records required')
    if cloud_plist is not None: _plist(cloud_plist,'cloud',True)
    common_time=None; seen=set()
    for i,r in enumerate(records):
        if type(r) is not Record: raise ValidationError('record type required')
        if type(r.domain) is not str or r.domain!=WIRE_DOMAIN: raise ValidationError('wrong wire domain')
        if type(r.path) is not str or r.path not in PATHS: raise ValidationError('path outside allowlist')
        if r.path in seen: raise ValidationError('duplicate path')
        seen.add(r.path)
        if r.path!=PATHS[i]: raise ValidationError('parent-before-file order required')
        if r.link is not None or r.encryptionkey is not None: raise ValidationError('links/keys forbidden')
        if type(r.properties) is not tuple or r.properties: raise ValidationError('properties forbidden')
        for field,bits in [('mode',16),('inode',64),('uid',32),('gid',32),('mtime',32),('atime',32),('ctime',32),('size',64),('flags',8)]:
            _uint(getattr(r,field),bits,field)
        is_file=r.path==PAYLOAD_PATH
        if r.mode!=(0o100644 if is_file else 0o40755): raise ValidationError('wrong mode')
        if (r.inode,r.uid,r.gid,r.flags)!=(i+1,501,501,4): raise ValidationError('noncanonical metadata')
        if common_time is None: common_time=r.mtime
        if (r.mtime,r.atime,r.ctime)!=(common_time,)*3: raise ValidationError('inconsistent times')
        if is_file:
            if type(r.datahash) is not bytes or len(r.datahash)!=20: raise ValidationError('invalid digest')
            if cloud_plist is not None and (r.size!=len(cloud_plist) or r.datahash!=hashlib.sha1(cloud_plist).digest()):
                raise ValidationError('payload digest/size mismatch')
        elif r.datahash is not None or r.size!=0: raise ValidationError('invalid directory')
    return records

def _string(value):
    if value is None: return b'\xff\xff'
    if type(value) is str: value=value.encode('utf-8')
    if type(value) is not bytes or len(value)>=65535: raise ValidationError('invalid string')
    return struct.pack('>H',len(value))+value

def serialize_mbdb(records):
    chunks=[MAGIC]
    for r in validate_payload_records(records):
        chunks.extend(_string(v) for v in (r.domain,r.path,r.link,r.datahash,r.encryptionkey))
        chunks.append(FIXED.pack(r.mode,r.inode,r.uid,r.gid,r.mtime,r.atime,r.ctime,r.size,r.flags,0))
    return b''.join(chunks)

def parse_mbdb(data,cloud_plist=None):
    if type(data) is not bytes or not data.startswith(MAGIC): raise ValidationError('invalid header')
    position=6
    def take(count):
        nonlocal position
        if count>len(data)-position: raise ValidationError('truncated MBDB')
        result=data[position:position+count]; position+=count; return result
    def string():
        length=int.from_bytes(take(2),'big')
        return None if length==65535 else take(length)
    records=[]
    while position<len(data):
        if len(records)==4: raise ValidationError('trailing data')
        domain,path,link,digest,key=(string() for _ in range(5))
        if domain is None or path is None: raise ValidationError('null domain/path')
        try: domain,path=domain.decode('utf-8'),path.decode('utf-8')
        except UnicodeDecodeError as exc: raise ValidationError('invalid encoding') from exc
        mode,inode,uid,gid,mt,at,ct,size,flags,count=FIXED.unpack(take(40))
        if count: raise ValidationError('properties forbidden')
        records.append(Record(domain,path,link,digest,key,mode,inode,uid,gid,mt,at,ct,size,flags))
    return validate_payload_records(records,cloud_plist)

def _metadata(info,status,manifest):
    _plist(info,'Info'); s=_plist(status,'Status'); m=_plist(manifest,'Manifest')
    if m.get('IsEncrypted') is not False: raise ValidationError('must explicitly be unencrypted')
    if type(m.get('BackupKeyBag')) is not bytes or not m['BackupKeyBag']: raise ValidationError('keybag required')
    if s.get('SnapshotState')!='finished' or s.get('IsFullBackup') is not False: raise ValidationError('invalid status')

def write_candidate(output,cloud_plist,*,info,status,manifest,timestamp=0):
    records=build_payload_records(cloud_plist,timestamp=timestamp)
    _metadata(info,status,manifest); mbdb=serialize_mbdb(records); parse_mbdb(mbdb,cloud_plist)
    output=Path(output); output.mkdir(); directory_identity=None; created=[]
    try:
        st=output.stat(); directory_identity=(st.st_dev,st.st_ino)
        for name,content in [('Info.plist',info),('Manifest.plist',manifest),('Manifest.mbdb',mbdb),(PAYLOAD_NAME,cloud_plist),('Status.plist',status)]:
            path=output/name
            with path.open('xb') as stream:
                st=os.fstat(stream.fileno()); created.append((path,(st.st_dev,st.st_ino)))
                stream.write(content); stream.flush(); os.fsync(stream.fileno())
        return output
    except BaseException:
        for path,identity in reversed(created):
            try:
                st=path.lstat()
                if (st.st_dev,st.st_ino)==identity: path.unlink()
            except OSError: pass
        try:
            st=output.lstat()
            if directory_identity==(st.st_dev,st.st_ino): output.rmdir()
        except OSError: pass
        raise
