import unittest,plistlib,json
from unittest.mock import patch
import enrollment_contract as e

def profile(payloads):return plistlib.dumps({'PayloadType':'Configuration','PayloadContent':payloads},fmt=plistlib.FMT_BINARY)
class Tests(unittest.TestCase):
 def test_never_contract_success(self):
  r=e.classify_candidate_url('https://enroll.vendor.com/configuration',[])
  self.assertTrue(r['syntax_eligible']);self.assertFalse(r['contract_verified'])
 def test_no_override(self):
  with self.assertRaises(TypeError):e.classify_candidate_url('https://enroll.vendor.com',[],contract_verified=True)
 def test_privacy(self):
  s='SYNTHETIC-PRIVATE-VALUE'
  r=e.inspect_profile(profile([{'PayloadType':'com.apple.mdm','ServerURL':'https://mdm.vendor.com/server','CheckInURL':'https://mdm.vendor.com/checkin','PrivateField':s},{'PayloadType':'com.apple.security.scep','PayloadContent':{'Challenge':s}},{'PayloadType':s}]))
  self.assertNotIn(s,json.dumps(r));self.assertNotIn('https://',json.dumps(r));self.assertTrue(r['hasSCEPChallenge']);self.assertFalse(r['contract_verified'])
 def test_collision(self):
  for u in ['https://MDM.vendor.com:443/checkin','https://mdm.vendor.com/CheckIn/']:
   self.assertFalse(e.classify_candidate_url(u,['https://mdm.vendor.com/checkin'])['syntax_eligible'])
 def test_known_mdm_names(self):
  for p in ['/mdm','/checkin','/mdm-check_in','/server','/MDMServer']:
   self.assertFalse(e.classify_candidate_url('https://vendor.com'+p,[])['syntax_eligible'])
 def test_nested_enrollment_route_is_only_syntax_eligible(self):
  r=e.classify_candidate_url('https://mdm.kosherguard.xyz/mdm/ade/enroll',['https://mdm.kosherguard.xyz/mdm','https://mdm.kosherguard.xyz/checkin'])
  self.assertTrue(r['syntax_eligible']);self.assertFalse(r['contract_verified'])
  self.assertEqual(r['endpoint_status'],'unknown')
 def test_nested_communication_leaf_stays_rejected(self):
  for path in ['/api/mdm','/api/CheckIn/','/api/mdm-server']:
   self.assertFalse(e.classify_candidate_url('https://vendor.com'+path,[])['syntax_eligible'])
 def test_nested_known_route_collision_stays_rejected(self):
  r=e.classify_candidate_url('https://vendor.com/mdm/ade/enroll',['https://vendor.com/mdm/ade/enroll'])
  self.assertFalse(r['syntax_eligible']);self.assertFalse(r['contract_verified'])
 def test_rejected_urls(self):
  bad=['http://vendor.com','https://user@vendor.com','https://vendor.com/?','https://vendor.com/#','https://vendor.com:444/','https://vendor.com:/','https://vendor.com:0443/','https://127.0.0.1','https://[::1]','https://localhost','https://host.local','https://host.invalid','https://2130706433','https://127.1','https://vendor.com/../a','https://vendor.com/%63heckin','https://vendor.com/a;b','https://vendor.com\\@evil.com','https://ven\ndor.com','https://vendor.com/\0','https://vendor.com./','https://-vendor.com','https://vendor.com/é']
  for u in bad:
   with self.subTest(u=u):self.assertFalse(e.classify_candidate_url(u,[])['syntax_eligible'])
 def test_bad_references(self):
  for refs in [None,True,['http://vendor.com/mdm'],[None]]:
   self.assertFalse(e.classify_candidate_url('https://enroll.vendor.com',refs)['syntax_eligible'])
 def test_bad_plists(self):
  for data in [b'',b'\x30\x82CMS',b'bplist00broken',plistlib.dumps([]),profile(['wrong']),plistlib.dumps({'PayloadType':'Configuration','PayloadContent':{}})]:
   with self.assertRaises(e.ProfileError):e.inspect_profile(data)
 def test_nested(self):
  r=e.inspect_profile(profile([{'PayloadType':'Configuration','PayloadContent':[{'PayloadType':'com.apple.security.scep','PayloadContent':{'Nested':[{'Challenge':''}]}}]}]))
  self.assertTrue(r['hasSCEPChallenge'])
 def test_no_io(self):
  with patch('socket.getaddrinfo',side_effect=AssertionError()),patch('socket.socket',side_effect=AssertionError()),patch('builtins.open',side_effect=AssertionError()):
   e.inspect_profile(profile([]));e.classify_candidate_url('https://enroll.vendor.com',[])
if __name__=='__main__':unittest.main()
