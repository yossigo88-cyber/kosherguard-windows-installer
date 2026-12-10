"""Offline enrollment input checks. Never establishes a server contract.
No file/network/device operations; no raw addresses or challenges in reports.
Unsigned plist support only. Hostname checks are syntax only, not DNS/publicness.
"""
import ipaddress
import plistlib
import re
from urllib.parse import urlsplit
MAX_PROFILE_BYTES=4*1024*1024
KNOWN_TYPES=frozenset({'Configuration','com.apple.mdm','com.apple.security.scep','com.apple.security.pkcs1','com.apple.security.pkcs12','com.apple.security.root','com.apple.security.pem','com.apple.wifi.managed','com.apple.webClip.managed','com.apple.applicationaccess'})
LOCAL_SUFFIXES=('.localhost','.local','.internal','.lan','.home','.home.arpa','.test','.invalid','.example','.onion')
LABEL=re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z')
class ProfileError(ValueError):pass
class _URLProblem(ValueError):pass

def _reject(code):raise _URLProblem(code)
def _url(value):
 if type(value) is not str or not value or len(value)>8192:_reject('url_type_or_length')
 if not value.isascii():_reject('url_non_ascii')
 if any(ord(c)<=32 or ord(c)==127 for c in value):_reject('url_whitespace_or_control')
 if '\\' in value:_reject('url_backslash')
 if '?' in value or '#' in value:_reject('url_query_or_fragment')
 try:
  p=urlsplit(value)
  if p.scheme.lower()!='https' or not p.netloc:_reject('url_requires_https_authority')
  if '@' in p.netloc or p.username is not None or p.password is not None:_reject('url_credentials')
  host=p.hostname;port=p.port
 except _URLProblem:raise
 except ValueError:_reject('url_parse_error')
 if not host:_reject('url_missing_host')
 if p.netloc.lower() not in (host.lower(),host.lower()+':443'):_reject('url_authority_not_canonical')
 if port not in (None,443):_reject('url_port')
 host=host.lower()
 try:ipaddress.ip_address(host)
 except ValueError:pass
 else:_reject('url_ip_literal')
 if host=='localhost' or host.endswith(LOCAL_SUFFIXES):_reject('url_local_or_reserved_hostname')
 labels=host.split('.')
 if len(host)>253 or len(labels)<2 or any(not LABEL.fullmatch(x) for x in labels):_reject('url_hostname_syntax')
 if not labels[-1].isalpha() or len(labels[-1])<2:_reject('url_hostname_syntax')
 path=p.path or '/'
 if '%' in path or ';' in path or '//' in path:_reject('url_ambiguous_path')
 if any(x in ('.','..') for x in path.split('/')):_reject('url_dot_segment')
 if not re.fullmatch(r"/[A-Za-z0-9/._~!$&'()*+,=:@-]*",path):_reject('url_path_syntax')
 return host,443,path

def _result(code,eligible=False,count=0):
 return {'schemaVersion':1,'contract_verified':False,'endpoint_status':'unknown','syntax_eligible':eligible,'reason_codes':[code],'known_mdm_url_count':count,'hostname_check':'syntax_only_no_dns'}

def classify_candidate_url(candidate,known_mdm_urls):
 if type(known_mdm_urls) not in (list,tuple) or len(known_mdm_urls)>1024:return _result('known_mdm_urls_type_or_length')
 count=len(known_mdm_urls)
 try:target=_url(candidate)
 except _URLProblem as exc:return _result(str(exc),count=count)
 refs=[]
 for v in known_mdm_urls:
  try:refs.append(_url(v))
  except _URLProblem:return _result('known_mdm_url_invalid',count=count)
 if target in refs:return _result('candidate_is_mdm_endpoint',count=count)
 path=target[2].rstrip('/').lower() or '/'
 for h,p,r in refs:
  if target[:2]==(h,p) and path==(r.rstrip('/').lower() or '/'):
   return _result('candidate_mdm_path_collision',count=count)
 fold=lambda x:x.lower().replace('-','').replace('_','').replace('.','')
 # A namespace such as /mdm/ may legitimately contain an enrollment route.
 # Reject obvious communication endpoint leaf names, not every path segment.
 # This is only syntax classification; even a plausible route stays unverified.
 leaf=target[2].rstrip('/').rsplit('/',1)[-1]
 if fold(leaf) in {'mdm','checkin','server','mdmcheckin','mdmserver'}:
  return _result('candidate_obvious_mdm_path',count=count)
 return _result('offline_syntax_only_contract_unknown',True,count)

def inspect_profile(data):
 if type(data) is not bytes:raise ProfileError('profile_requires_bytes')
 if len(data)>MAX_PROFILE_BYTES:raise ProfileError('profile_too_large')
 if not(data.startswith(b'bplist00') or data.lstrip().startswith((b'<?xml',b'<plist'))):
  raise ProfileError('unsupported_format_unsigned_plist_only')
 try:root=plistlib.loads(data)
 except Exception:raise ProfileError('malformed_plist') from None
 if type(root) is not dict:raise ProfileError('profile_requires_dictionary')
 if root.get('PayloadType')!='Configuration':raise ProfileError('outer_payload_type_requires_configuration')
 if type(root.get('PayloadContent')) is not list:raise ProfileError('payload_content_requires_list')
 counts={};hosts=set();flags=set();challenge=False;stack=list(root['PayloadContent']);seen=set();visited=0
 while stack:
  p=stack.pop();visited+=1
  if visited>10000:raise ProfileError('profile_structure_limit')
  if type(p) is not dict:raise ProfileError('payload_requires_dictionary')
  if id(p) in seen:raise ProfileError('profile_repeated_container_unsupported')
  seen.add(id(p));kind=p.get('PayloadType');kind=kind if type(kind) is str and kind in KNOWN_TYPES else 'other_or_missing'
  counts[kind]=counts.get(kind,0)+1
  if kind=='other_or_missing':flags.add('unknown_payload_type')
  if kind=='Configuration':
   if type(p.get('PayloadContent')) is not list:raise ProfileError('nested_payload_content_requires_list')
   stack.extend(p['PayloadContent'])
  if kind=='com.apple.mdm':
   flags.add('contains_mdm')
   for key in ('ServerURL','CheckInURL'):
    if key not in p:flags.add('mdm_endpoint_missing');continue
    try:host,_,_=_url(p[key])
    except _URLProblem:flags.add('mdm_endpoint_invalid_or_unsupported')
    else:hosts.add(host)
  if kind=='com.apple.security.scep':
   flags.add('contains_scep');content=p.get('PayloadContent')
   if type(content) is not dict:flags.add('scep_content_invalid_or_missing')
   else:
    todo=[content];scanned=set()
    while todo:
     x=todo.pop()
     if type(x) in (dict,list):
      if id(x) in scanned:continue
      scanned.add(id(x))
     if type(x) is dict:
      if 'Challenge' in x:challenge=True
      todo.extend(x.values())
     elif type(x) is list:todo.extend(x)
 return {'schemaVersion':1,'format':'unsigned_plist','outerPayloadType':'Configuration','outerPayloadCount':1,'payloadTypeCounts':dict(sorted(counts.items())),'mdmEndpointHostnames':sorted(hosts),'hasSCEPChallenge':challenge,'flags':sorted(flags),'contract_verified':False,'endpoint_status':'unknown','hostname_check':'syntax_only_no_dns'}
