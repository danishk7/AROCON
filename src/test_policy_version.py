"""Regression fixtures use signed archived records; no workflows or model calls."""
import unittest, os, json, copy, zipfile
from pathlib import Path
from hardened import admit,evaluate,compare,expected_controls
from study import aggregate, KINDS
ROOT=Path(os.environ['P06_ARCHIVES'])
class PolicyVersion(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.sources=[]
  for fn,version in [('orig/prior/results/signed_evidence.json','WF-LAB-1'),('orig/multi/results/signed_evidence.json','WF-LAB-1'),('supp/results/signed_evidence.json','WF-LAB-2')]:
   cls.sources.append((json.loads((ROOT/fn).read_text()),version))
  with zipfile.ZipFile(ROOT/'orig/P06_Live_Agent_V2_Evidence_20261124_110745.zip') as z:
   for name in z.namelist():
    if name.endswith('signed_evidence.json'):cls.sources.append((json.loads(z.read(name)),'WF-LAB-2'))
 def fixtures(self):
  for source,version in self.sources:
   for wid,bundle in source['workflows'].items():yield wid,bundle,source['public_keys'],version
 def check(self,v,expected):
  for assessor in (evaluate,compare):
   f=assessor(v,expected_version=expected);self.assertEqual(tuple(f),expected_controls(expected));self.assertTrue(all(x is None for x in f.values()));self.assertEqual(aggregate(f),'I')
 def test_signed_mismatch_both_directions(self):
  for w,b,k,version in self.fixtures():
   v=admit(b,k,w);self.assertEqual(v['policy']['version'],version);self.check(v,'WF-LAB-2' if version=='WF-LAB-1' else 'WF-LAB-1')
 def test_missing_policy_both_versions(self):
  for w,b,k,version in self.fixtures():self.check(admit({x:y for x,y in b.items() if x!='policy'},k,w),version)
 def test_tampered_policy_both_versions(self):
  for w,b,k,version in self.fixtures():
   alt=copy.deepcopy(b);alt['policy']['record']['version']='WF-LAB-1' if version=='WF-LAB-2' else 'WF-LAB-2';v=admit(alt,k,w);self.assertNotIn('policy',v);self.check(v,version)
 def test_matching_policy_preserves_exact_controls(self):
  for w,b,k,version in self.fixtures():
   v=admit(b,k,w);f=evaluate(v,expected_version=version);g=compare(v,expected_version=version);self.assertEqual(tuple(f),expected_controls(version));self.assertEqual(f,g)
 def test_expected_version_required(self):
  for a in (evaluate,compare):
   with self.assertRaises(TypeError):a({})
   with self.assertRaises(ValueError):a({},expected_version='unknown')
if __name__=='__main__':unittest.main()
