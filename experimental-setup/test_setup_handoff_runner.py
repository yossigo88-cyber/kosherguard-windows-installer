import asyncio, copy, tempfile, unittest
from pathlib import Path
import setup_handoff_runner as h

SERIAL='a'*40
CLOUD={'IsSupervised':True,'SupervisorHostCertificates':[b'FIXTURE CERT'],'OrganizationMagic':'FIXTURE ORG','CloudConfigurationUIComplete':True,'ConfigurationWasApplied':True,'PostSetupProfileWasInstalled':False}
class Device:
 paired=True
 def __init__(self,rt):self.rt=rt;self.closed=0
 async def close(self):
  self.closed+=1
  if self.closed>1:raise RuntimeError('DOUBLE CLOSE')
  if self.rt.close_error:raise RuntimeError('private raw detail')
class Runtime:
 def __init__(self):
  self.events=[];self.devices=[];self.fail=None;self.close_error=False;self.encrypted=False;self.changed=False;self.profiles={};self.c=0
 async def usb(self,s):self.events.append('usb')
 async def connect(self,s):
  self.events.append('connect');d=Device(self);self.devices.append(d);return d
 async def state(self,d):
  self.events.append('state');self.c+=1
  vals={'UniqueDeviceID':SERIAL,'ProductType':'iPhone10,1','ProductVersion':'16.7.16'}
  if self.changed and self.c==2:vals['ProductVersion']='16.7.15'
  return vals,copy.deepcopy(CLOUD),{'Status':'Acknowledged','ProfileMetadata':self.profiles}
 async def encryption_enabled(self,d):return self.encrypted
 async def restore(self,d,r):
  self.events.append('restore')
  if self.fail=='restore':raise RuntimeError('PRIVATE SERVER OR SERIAL')
  if self.fail=='cancel':raise asyncio.CancelledError()
 async def restart(self,d):
  self.events.append('restart')
  if self.fail=='restart':raise RuntimeError('PRIVATE')
 async def wait_reconnect(self,s):
  self.events.append('reconnect')
  if self.fail=='reconnect':raise RuntimeError('PRIVATE')
  d=Device(self);self.devices.append(d);return d
class Tests(unittest.IsolatedAsyncioTestCase):
 async def run_case(self,rt,root,report=None,**kw):
  report={} if report is None else report
  return await h.execute(rt,SERIAL,copy.deepcopy(CLOUD),root,root,kw.get('validate',lambda:'fingerprint'),kw.get('consent',True),report)
 async def test_success_is_not_enrollment(self):
  with tempfile.TemporaryDirectory() as t:
   rt=Runtime();p=Path(t);r=await self.run_case(rt,p)
   self.assertEqual(r['status'],'REBOOT_AND_IDENTITY_OBSERVED');self.assertTrue(r['attempt_consumed'])
   for k in ['server_enrollment_verified','data_preservation_verified','management_removal_verified']:self.assertFalse(r[k])
   self.assertEqual((p/h.MARKER).read_bytes(),h.MARKER_BYTES)
   self.assertTrue(all(d.closed==1 for d in rt.devices))
 async def test_failed_restore_never_restarts(self):
  with tempfile.TemporaryDirectory() as t:
   rt=Runtime();rt.fail='restore';r={}
   with self.assertRaises(h.HandoffError):await self.run_case(rt,Path(t),r)
   self.assertEqual(r['status'],'UNCERTAIN_DO_NOT_REPEAT');self.assertNotIn('restart',rt.events)
   self.assertNotIn('PRIVATE',repr(r));self.assertTrue(all(d.closed==1 for d in rt.devices))
 async def test_failure_phases(self):
  for phase in ['restart','reconnect','cancel']:
   with self.subTest(phase=phase),tempfile.TemporaryDirectory() as t:
    rt=Runtime();rt.fail=phase;r={}
    with self.assertRaises(h.HandoffError):await self.run_case(rt,Path(t),r)
    self.assertTrue(r['uncertain']);self.assertTrue((Path(t)/h.MARKER).exists())
    self.assertEqual(rt.events.count('restore'),1)
 async def test_prior_marker_blocks(self):
  with tempfile.TemporaryDirectory() as t:
   p=Path(t);(p/h.MARKER).write_bytes(b'old');rt=Runtime();r={}
   with self.assertRaises(h.HandoffError):await self.run_case(rt,p,r)
   self.assertEqual(rt.events,[]);self.assertEqual((p/h.MARKER).read_bytes(),b'old');self.assertTrue(r['prior_attempt_marker_observed'])
 async def test_consent_exact(self):
  for c in [False,1,'yes',None]:
   with tempfile.TemporaryDirectory() as t:
    rt=Runtime();r={}
    with self.assertRaises(h.HandoffError):await self.run_case(rt,Path(t),r,consent=c)
    self.assertNotIn('restore',rt.events);self.assertFalse((Path(t)/h.MARKER).exists())
 async def test_encryption_unknown_blocks(self):
  for enc in [None,True,0]:
   with tempfile.TemporaryDirectory() as t:
    rt=Runtime();rt.encrypted=enc;r={}
    with self.assertRaises(h.HandoffError):await self.run_case(rt,Path(t),r)
    self.assertNotIn('restore',rt.events)
 async def test_second_state_checked(self):
  with tempfile.TemporaryDirectory() as t:
   rt=Runtime();rt.changed=True;r={}
   with self.assertRaises(h.HandoffError):await self.run_case(rt,Path(t),r)
   self.assertFalse(r['attempt_consumed']);self.assertNotIn('restore',rt.events)
 async def test_existing_profile_blocks(self):
  with tempfile.TemporaryDirectory() as t:
   rt=Runtime();rt.profiles={'fixture':{}};r={}
   with self.assertRaises(h.HandoffError):await self.run_case(rt,Path(t),r)
   self.assertFalse(r['attempt_consumed'])
 async def test_changed_staging_blocks(self):
  with tempfile.TemporaryDirectory() as t:
   vals=iter(['first','second']);rt=Runtime();r={}
   with self.assertRaises(h.HandoffError):await self.run_case(rt,Path(t),r,validate=lambda:next(vals))
   self.assertFalse(r['attempt_consumed'])
 async def test_report_cleared(self):
  with tempfile.TemporaryDirectory() as t:
   r={'secret':'PRIVATE'};await self.run_case(Runtime(),Path(t),r)
   self.assertNotIn('secret',r)
 async def test_connection_close_failure_blocks_before_attempt(self):
  with tempfile.TemporaryDirectory() as t:
   rt=Runtime();rt.close_error=True;r={}
   with self.assertRaises(h.HandoffError):await self.run_case(rt,Path(t),r)
   self.assertFalse(r['attempt_consumed']);self.assertNotIn('restore',rt.events)
 async def test_linked_guard_blocks(self):
  with tempfile.TemporaryDirectory() as t:
   p=Path(t);(p/'real').mkdir()
   try:(p/'link').symlink_to(p/'real',target_is_directory=True)
   except OSError:self.skipTest('symlinks unavailable')
   rt=Runtime();r={}
   with self.assertRaises(h.HandoffError):await self.run_case(rt,p/'link',r)
   self.assertEqual(rt.events,[])
if __name__=='__main__':unittest.main()
