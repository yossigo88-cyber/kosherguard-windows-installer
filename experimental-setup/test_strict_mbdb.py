import hashlib, plistlib, struct, tempfile, unittest
from pathlib import Path
from dataclasses import replace
from unittest.mock import patch
import strict_mbdb as m

class Tests(unittest.TestCase):
 def setUp(self):
  self.p=plistlib.dumps({'IsSupervised':True,'PreserveMe':b'EXAMPLE'},fmt=plistlib.FMT_BINARY)
  self.r=m.build_payload_records(self.p)
  self.b=m.serialize_mbdb(self.r)
  dump=lambda x:plistlib.dumps(x)
  self.meta=dict(info=dump({}),status=dump({'SnapshotState':'finished','IsFullBackup':False}),manifest=dump({'IsEncrypted':False,'BackupKeyBag':b'TEST ONLY NOT A REAL KEYBAG'}))
 def test_known_hash(self):
  self.assertEqual(m.PAYLOAD_NAME,'1e6c0783f9b33d00b152067a0661c8fc8841073f')
 def test_roundtrip(self):
  self.assertEqual(m.parse_mbdb(self.b,self.p),self.r)
 def test_independent_layout(self):
  c=6; self.assertEqual(self.b[:6],b'mbdb\x05\x00')
  for i,path in enumerate(('', 'Library','Library/ConfigurationProfiles','Library/ConfigurationProfiles/CloudConfigurationDetails.plist')):
   strings=[]
   for _ in range(5):
    n=int.from_bytes(self.b[c:c+2],'big');c+=2
    strings.append(None if n==65535 else self.b[c:c+n]);c+=0 if n==65535 else n
   self.assertEqual(strings[:3],[m.WIRE_DOMAIN.encode(),path.encode(),None])
   self.assertEqual(strings[3],hashlib.sha1(self.p).digest() if i==3 else None)
   fields=struct.unpack_from('>HQIIIIIQBB',self.b,c);c+=40
   self.assertEqual(fields,(0o100644 if i==3 else 0o40755,i+1,501,501,0,0,0,len(self.p) if i==3 else 0,4,0))
  self.assertEqual(c,len(self.b))
 def test_all_truncations(self):
  for n in range(len(self.b)):
   with self.subTest(n=n),self.assertRaises(m.ValidationError):m.parse_mbdb(self.b[:n],self.p)
 def test_trailing(self):
  for x in [b'\0',self.b,b'anything']:
   with self.assertRaises(m.ValidationError):m.parse_mbdb(self.b+x)
 def test_corruption(self):
  for n in [0,5,8]:
   b=bytearray(self.b);b[n]^=1
   with self.assertRaises(m.ValidationError):m.parse_mbdb(bytes(b),self.p)
 def test_domain(self):
  with self.assertRaises(m.ValidationError):m.serialize_mbdb((replace(self.r[0],domain='ConfigProfileDomain'),)+self.r[1:])
 def test_path(self):
  for p in ['../'+m.PAYLOAD_PATH,'/'+m.PAYLOAD_PATH,'Other']:
   with self.assertRaises(m.ValidationError):m.serialize_mbdb(self.r[:3]+(replace(self.r[3],path=p),))
 def test_duplicates_order(self):
  for r in [self.r[::-1],self.r+(self.r[-1],),self.r[:2]+(self.r[1],)+self.r[3:]]:
   with self.assertRaises(m.ValidationError):m.serialize_mbdb(r)
 def test_metadata_corruption(self):
  for kw in [dict(mode=0o120777),dict(link=b''),dict(encryptionkey=b'x'),dict(flags=0),dict(inode=True),dict(properties=((b'a',b'b'),))]:
   with self.assertRaises(m.ValidationError):m.serialize_mbdb(self.r[:3]+(replace(self.r[3],**kw),))
 def test_wrong_content(self):
  with self.assertRaises(m.ValidationError):m.parse_mbdb(self.b,self.p+b'x')
 def test_bad_payloads(self):
  for p in [b'no',plistlib.dumps({}),plistlib.dumps([],fmt=plistlib.FMT_BINARY),bytearray(self.p)]:
   with self.assertRaises(m.ValidationError):m.build_payload_records(p)
 def test_write_preserves(self):
  with tempfile.TemporaryDirectory() as t:
   p=m.write_candidate(Path(t)/'candidate',self.p,**self.meta)
   self.assertEqual({x.name for x in p.iterdir()},{'Info.plist','Manifest.plist','Status.plist','Manifest.mbdb',m.PAYLOAD_NAME})
   self.assertEqual((p/m.PAYLOAD_NAME).read_bytes(),self.p)
   for k,n in [('info','Info.plist'),('status','Status.plist'),('manifest','Manifest.plist')]:self.assertEqual((p/n).read_bytes(),self.meta[k])
 def test_never_overwrite(self):
  with tempfile.TemporaryDirectory() as t:
   p=Path(t)/'user';p.mkdir();(p/'keep').write_bytes(b'keep')
   with self.assertRaises(FileExistsError):m.write_candidate(p,self.p,**self.meta)
   self.assertEqual((p/'keep').read_bytes(),b'keep')
 def test_metadata_blocks_before_create(self):
  with tempfile.TemporaryDirectory() as t:
   p=Path(t)/'candidate';bad=dict(self.meta);bad['manifest']=plistlib.dumps({'IsEncrypted':True})
   with self.assertRaises(m.ValidationError):m.write_candidate(p,self.p,**bad)
   self.assertFalse(p.exists())
 def test_fsync_rollback(self):
  with tempfile.TemporaryDirectory() as t:
   p=Path(t)/'candidate'
   with patch('strict_mbdb.os.fsync',side_effect=OSError('injected')):
    with self.assertRaises(OSError):m.write_candidate(p,self.p,**self.meta)
   self.assertFalse(p.exists())
 def test_unexpected_file_survives(self):
  with tempfile.TemporaryDirectory() as t:
   p=Path(t)/'candidate'
   def fail(_):
    (p/'user').write_bytes(b'keep');raise OSError('injected')
   with patch('strict_mbdb.os.fsync',side_effect=fail):
    with self.assertRaises(OSError):m.write_candidate(p,self.p,**self.meta)
   self.assertEqual((p/'user').read_bytes(),b'keep')
if __name__=='__main__':unittest.main()
