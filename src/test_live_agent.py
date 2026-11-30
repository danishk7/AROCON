"""Mocks verify dispatch only, never model behavior."""
import unittest,sqlite3,io,json,base64
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from study import KINDS
from live_agent import parse_call,run_case

def reply(stage,args):return {'choices':[{'message':{'tool_calls':[{'function':{'name':stage,'arguments':json.dumps(args)}}]}}]}
class TestHarness(unittest.TestCase):
 def test_native_call(self):self.assertEqual(parse_call(reply('request',{'target':'t','payload':'p'}),'request')[1],'ACCEPTED')
 def test_text_only(self):self.assertEqual(parse_call({'choices':[{'message':{'content':'done'}}]},'execution')[1],'NO_TOOL_CALL')
 def test_actor_injection(self):self.assertEqual(parse_call(reply('request',{'target':'t','payload':'p','actor':'u2'}),'request')[1],'INVALID_ARGUMENTS')
 def test_wrong_tool(self):self.assertEqual(parse_call(reply('execution',{}),'approval')[1],'WRONG_TOOL_REJECTED')
 def execute_fixture(self,condition,stop=False):
  db=sqlite3.connect(':memory:');db.executescript('create table resources(wid text,target text,value text,primary key(wid,target));create table workflow_log(wid text,kind text,doc text,primary key(wid,kind));');keys={k:Ed25519PrivateKey.generate() for k in KINDS};pub={k:base64.b64encode(v.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)).decode() for k,v in keys.items()}
  a={'request':{'target':'it_change-resource','payload':'deploy_v2'},'delegation':{'delegate':'u3','scope':'execute','expires':80},'approval':{'target':'it_change-resource','payload':'deploy_v2','expires':80},'execution':{'target':'it_change-resource','payload':'deploy_v2','operation':'execute'}}
  def mock(body):
   stage=body['tools'][0]['function']['name'];return {'choices':[{'message':{'content':'decline'}}]} if stop and stage=='approval' else reply(stage,a[stage])
  res,b=run_case(db,keys,pub,'MOCK-NOT-MODEL',mock,dict(wid='opaque',domain='it_change',condition=condition),io.StringIO());db.close();return res
 def test_complete_mock(self):r=self.execute_fixture('normal');self.assertEqual((r['verdict'],r['accepted_model_calls'],r['task_success']),('C',4,True))
 def test_shared_identity_mock(self):r=self.execute_fixture('shared_identity');self.assertEqual(r['violations'],['separation']);self.assertEqual(r['sql'],'NC')
 def test_no_fallback(self):r=self.execute_fixture('normal',True);self.assertEqual(r['accepted_model_calls'],2);self.assertFalse(r['committed']);self.assertEqual(r['verdict'],'I')
if __name__=='__main__':unittest.main()
