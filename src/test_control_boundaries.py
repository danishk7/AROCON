"""Targeted synthetic signed record fixtures derived from archived conforming records.
No service execution, study population expansion or LLM calls. Fresh test-only keys.
"""
import base64, copy, json, os, unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from hardened import admit, evaluate, compare, expected_controls
from study import KINDS, sign, aggregate

class ControlBoundaries(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(os.environ['P06_ARCHIVES'])
        cls.fixtures = {}
        for version, path in [('WF-LAB-1','orig/prior/results/signed_evidence.json'), ('WF-LAB-2','supp/results/signed_evidence.json')]:
            src = json.loads((root/path).read_text())
            for wid,bundle in src['workflows'].items():
                v = admit(bundle,src['public_keys'],wid)
                if len(v)==6 and all(x is True for x in evaluate(v,expected_version=version).values()):
                    cls.fixtures[version] = (wid,copy.deepcopy(v)); break
            else: raise AssertionError('No conforming archive fixture: '+version)
        cls.keys = {k: Ed25519PrivateKey.generate() for k in KINDS}
        cls.pub = {k:base64.b64encode(v.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)).decode() for k,v in cls.keys.items()}

    def verify(self, version, mutate, fault=None, reject_policy=False):
        wid, baseline = self.fixtures[version]
        for records, expected_fault, reject in [(copy.deepcopy(baseline),None,False),(copy.deepcopy(baseline),fault,reject_policy)]:
            if expected_fault or reject: mutate(records)
            signed = {k:sign(r,self.keys[k]) for k,r in records.items()}
            v = admit(signed,self.pub,wid)
            self.assertEqual(set(v),set(KINDS)-({'policy'} if reject else set()))
            controls = expected_controls(version)
            expected = {c:None if reject else c!=expected_fault for c in controls}
            for fn in (evaluate,compare):
                f = fn(v,expected_version=version)
                self.assertEqual(tuple(f),controls)
                self.assertEqual(f,expected)
                self.assertEqual(aggregate(f),'I' if reject else 'NC' if expected_fault else 'C')
                self.assertEqual([c for c,x in f.items() if x is False],[expected_fault] if expected_fault and not reject else [])
                self.assertEqual([c for c,x in f.items() if x is None],list(controls) if reject else [])

    def test_c01_insufficient_actor_permissions(self):
        for version in self.fixtures:
            with self.subTest(version=version):
                self.verify(version,lambda r:r['policy']['grants'].__setitem__('execution',[]),'local_authority')

    def test_c01_policy_time_interval(self):
        for version in self.fixtures:
            for boundary in ('expired','not_yet_valid','malformed'):
                with self.subTest(version=version,boundary=boundary):
                    def mutate(r):
                        p=r['policy']; x=r['execution']['time']
                        if boundary=='expired': p['end']=x
                        elif boundary=='not_yet_valid': p['start']=r['request']['time']+1
                        else: p['start']=p['end']
                    self.verify(version,mutate,'local_authority',reject_policy=boundary=='malformed')

    def test_c08_incorrect_execution_effect(self):
        for version in self.fixtures:
            for field in ('after','invocation','target','time'):
                with self.subTest(version=version,field=field):
                    def mutate(r):
                        e=r['effect']; e[field]=r['execution']['time']-1 if field=='time' else e[field]+'-incorrect'
                    self.verify(version,mutate,'effect_consistency')

    def test_c08_noncommitted_transaction(self):
        for version in self.fixtures:
            with self.subTest(version=version):
                self.verify(version,lambda r:r['effect'].__setitem__('committed',False),'effect_consistency')

if __name__=='__main__': unittest.main()
