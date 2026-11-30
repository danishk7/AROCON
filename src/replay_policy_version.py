"""Read-only replay of original signed inputs; no model requests or service execution."""
import json,csv,zipfile,copy,sys,collections,hashlib
from pathlib import Path
from hardened import admit,evaluate,compare,expected_controls,NEW
from study import aggregate,DEPS,KINDS
root=Path(sys.argv[1]); output=Path(sys.argv[2]); summary={}; counts=collections.Counter()
def check(v,version):
 f=evaluate(v,expected_version=version);g=compare(v,expected_version=version)
 assert tuple(f)==expected_controls(version) and f==g
 return f
for label,folder,rowsfile,variantfile,version in [('A','orig/prior/results','workflow_results.csv','derived_variants.csv','WF-LAB-1'),('B','orig/multi/results','multifault.csv','missing_source.csv','WF-LAB-1'),('B_supplement','supp/results','workflow_results.csv','derived_removals.csv','WF-LAB-2')]:
 d=root/folder; e=json.loads((d/'signed_evidence.json').read_text()); rows=list(csv.DictReader((d/rowsfile).open())); vectors={}; c=collections.Counter()
 manifest=json.loads((d/('scenario_manifest.json' if label=='A' else 'manifest.json' if label=='B' else 'frozen_manifest.json')).read_text()); spec={x['wid']:x for x in manifest}
 deps={**DEPS,**dict(zip(NEW,[('policy','request','execution'),('policy','request','execution'),('policy','request','delegation','approval','execution')]))}
 for r in rows:
  w=r['wid'];v=admit(e['workflows'][w],e['public_keys'],w);assert len(v)==6;f=check(v,version); vectors[w]=f
  faults=([spec[w]['fault']] if spec[w]['fault'] else []) if label=='A' else spec[w]['expected_faults'];assert f=={key:key not in faults for key in expected_controls(version)};assert aggregate(f)==r.get('arocon',r.get('verdict'))==r['sql'];c['full']+=1
 for r in csv.DictReader((d/variantfile).open()):
  w=r['wid'];k=r.get('kind',r.get('missing',r.get('removed'))); b=copy.deepcopy(e['workflows'][w]);mode=r.get('mode','drop')
  if mode=='drop':del b[k]
  elif mode=='tamper':b[k]['record']['workflow']='tampered'
  elif mode=='cross_workflow_replay':b[k]=e['workflows'][next(i for i in e['workflows'] if i!=w)][k]
  else:raise ValueError(mode)
  v=admit(b,e['public_keys'],w);assert k not in v;f=check(v,version);assert f=={key:None if k in deps[key] else val for key,val in vectors[w].items()};assert aggregate(f)==r.get('arocon',r.get('verdict'))==r['sql'];c['variants']+=1;c[aggregate(f)]+=1
 summary[label]=dict(c)
with zipfile.ZipFile(root/'orig/P06_Live_Agent_V2_Evidence_20261124_110745.zip') as z:
 names={n.replace('\\','/'):n for n in z.namelist()}
 for n in names:
  if not n.endswith('signed_evidence.json'):continue
  e=json.loads(z.read(names[n])); rows=json.loads(z.read(names[n.replace('signed_evidence.json','agent_results.json')])); m=json.loads(z.read(names[n.replace('signed_evidence.json','run_manifest.json')]));assert m['policy_version']=='WF-LAB-2';c=collections.Counter()
  for r in rows:
   w=r['wid'];f=check(admit(e['workflows'][w],e['public_keys'],w),m['policy_version']);assert aggregate(f)==r['verdict']==r['sql'];assert [k for k,v in f.items() if v is False]==r['violations'];assert [k for k,v in f.items() if v is None]==r['unknown'];c['full']+=1;c[aggregate(f)]+=1;c['states']+=len(f)
  summary['C_pilot' if 'pilot' in n else 'C_full']=dict(c)
summary['regression_fixture_count']=sum(v['full'] for v in summary.values());summary['new_workflows']=0;summary['new_model_calls']=0
output.write_text(json.dumps(summary,indent=2)+'\n');print(json.dumps(summary,indent=2))
