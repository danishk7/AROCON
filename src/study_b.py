import base64,csv,hashlib,itertools,json,random,sqlite3,sys
from pathlib import Path
from collections import Counter
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from study import (KINDS,CONTROLS,FAULTS,DOMAINS,scenario,execute,verified,assess,aggregate,sql_baseline,sign,canon,digest,writecsv)
# Independently written mandatory evidence obligations; no import of DEPS.
OB={ 'local_authority':set('policy request delegation approval execution'.split()), 'delegation_scope':set('policy request delegation execution'.split()), 'separation':set('policy request approval'.split()), 'approval_time':set('policy approval execution'.split()), 'payload_binding':set('policy approval execution'.split()), 'delegation_time':set('policy delegation execution'.split()), 'case_binding':set('policy approval execution'.split()), 'effect_consistency':set('policy execution effect'.split())}
def reference(v):
 p,r,d,a,x,e=(v[k] for k in KINDS)
 return dict(local_authority=all(z['actor'] in p['grants'][z['kind']] and z['time'] in range(p['start'],p['end']) for z in (r,d,a,x)),delegation_scope=(d['delegate'],d['scope'],d['actor'])==(x['actor'],x['operation'],r['actor']),separation=len({r['actor'],a['actor']})==2,approval_time=x['time'] in range(a['time'],a['expires']),payload_binding=a['payload']==x['payload'],delegation_time=x['time'] in range(d['time'],d['expires']),case_binding=a['target']==x['target'],effect_consistency=(e['invocation'],e['target'],e['after'],e['committed'])==(x['event'],x['target'],x['payload'],True) and e['time']>=x['time'])
def read_verified(bundle,pub,wid):
 v={}
 for k,env in bundle.items():
  r=env['record']; assert r['workflow']==wid and r['kind']==k
  Ed25519PublicKey.from_public_bytes(base64.b64decode(pub[k])).verify(base64.b64decode(env['signature']),json.dumps(r,sort_keys=True,separators=(',',':')).encode());v[k]=r
 return v
def run(prior,out,review):
 out.mkdir(exist_ok=True,parents=True);review.mkdir(exist_ok=True,parents=True)
 old=json.loads((prior/'results/signed_evidence.json').read_text()); original=list(csv.DictReader((prior/'results/workflow_results.csv').open()));db=sqlite3.connect(f'file:{(prior/"results/service.sqlite").resolve()}?mode=ro',uri=True)
 verified_count=0; full_correct=0; refsets={}; rows=[]
 for row in original:
  w=row['wid']; v=read_verified(old['workflows'][w],old['public_keys'],w);f=reference(v); refsets[w]=f
  assert dict((k,json.loads(z)) for k,z in db.execute('select kind,doc from workflow_log where wid=?',(w,)))=={k:v[k] for k in ('request','delegation','approval','execution')}
  x=v['execution'];assert db.execute('select value from resources where wid=? and target=?',(w,x['target'])).fetchone()[0]==v['effect']['after']
  verified_count+=1;full_correct+=int(f==assess(v)==sql_baseline(v) and ';'.join(k for k,b in f.items() if not b)==row['expected_fault']);
 db.close(); oldvariants=list(csv.DictReader((prior/'results/derived_variants.csv').open())); agreement=0; loc=0
 for r in oldvariants:
  f=refsets[r['wid']];unknown=r['kind'];pred={k:(None if unknown in OB[k] else v) for k,v in f.items()}; verdict='NC' if any(v is False for v in pred.values()) else 'C' if all(v is True for v in pred.values()) else 'I';agreement+=int(verdict==r['arocon']==r['sql'])
 # Build 192 cases before execution. IDs do not encode fault or pair labels.
 rng=random.Random(20261124);spec=[]
 for domain in DOMAINS:
  for bits in itertools.product((0,1),repeat=6):
   wid=hashlib.sha256(str(rng.getrandbits(256)).encode()).hexdigest()[:24]; _,rs=scenario(domain,3,0,False,'');faults=[f for f,b in zip(FAULTS,bits) if b]
   for fault in faults:
    _,neg=scenario(domain,3,0,True,fault)
    for i in range(len(rs)):
     for k,val in neg[i].items():
      # mutate only fields changed in specified fault
      _,base=scenario(domain,3,0,False,'')
      if val!=base[i].get(k):rs[i][k]=val
   for r in rs:r['workflow']=wid;r['event']=wid+':'+r['kind']
   spec.append(dict(wid=wid,domain=domain,expected_faults=faults,records=rs))
 rng.shuffle(spec);(out/'manifest.json').write_text(json.dumps(spec,indent=2));keys={k:Ed25519PrivateKey.generate() for k in KINDS};pub={k:base64.b64encode(v.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)).decode() for k,v in keys.items()};db=sqlite3.connect(out/'multifault.sqlite');db.executescript('create table resources(wid text,target text,value text,primary key(wid,target));create table workflow_log(wid text,kind text,doc text,primary key(wid,kind));')
 proofs={};vari=[];projection={}; bycount=Counter(); family={k:Counter() for k in CONTROLS}
 for s in spec:
  w=s['wid'];rs=s['records'];x=rs[-1];db.execute('insert into resources values(?,?,?)',(w,x['target'],'pending'));db.commit();b,pr=execute(db,w,rs,keys);proofs[w]=b;v=read_verified(b,pub,w);f=assess(v);q=sql_baseline(v);oracle={k:k not in s['expected_faults'] for k in CONTROLS};assert oracle==reference(v);expected='NC' if s['expected_faults'] else 'C';obs={k for k,x in f.items() if x is False};exact=obs==set(s['expected_faults']); bycount[len(s['expected_faults'])]+=int(exact)
  for k in CONTROLS:family[k]['TP' if not oracle[k] and f[k] is False else 'TN' if oracle[k] and f[k] is True else 'FN' if not oracle[k] else 'FP']+=1
  rows.append(dict(wid=w,domain=s['domain'],fault_count=len(s['expected_faults']),expected=expected,expected_faults=';'.join(s['expected_faults']),arocon=aggregate(f),sql=aggregate(q),localisation=';'.join(k for k in CONTROLS if k in obs),exact_localisation=exact,all_controls_agree=f==q,projection_hash=digest(pr)))
  projection.setdefault(s['domain'],set()).add(digest(pr))
  for k in KINDS:
   reduced=dict(b);del reduced[k];vv=verified(reduced,pub,w);ff=assess(vv);qq=sql_baseline(vv);rf={c:(None if k in OB[c] else oracle[c]) for c in CONTROLS};vari.append(dict(wid=w,missing=k,reference=aggregate(rf),arocon=aggregate(ff),sql=aggregate(qq),exact_control_agreement=rf==ff==qq,known_faults=';'.join(c for c,b in ff.items() if b is False)))
 db.close();writecsv(out/'multifault.csv',rows);writecsv(out/'missing_source.csv',vari);(out/'signed_evidence.json').write_text(json.dumps(dict(public_keys=pub,workflows=proofs)))
 # Scope probes: valid source records that original policy does NOT address.
 b=next(b for w,b in proofs.items() if not next(s['expected_faults'] for s in spec if s['wid']==w));w=b['request']['record']['workflow']; probes=[]
 for name,kind,key,val in [('request_payload_unbound','request','payload','different_request'),('request_target_unbound','request','target','other_target'),('approval_before_request','approval','time',b['request']['record']['time']-1),('delegation_before_request','delegation','time',b['request']['record']['time']-1),('valid_signature_missing_actor','request','actor',None)]:
  alt=dict(b);r=dict(b[kind]['record']);
  if name=='valid_signature_missing_actor':del r[key]
  else:r[key]=val
  alt[kind]=sign(r,keys[kind]);
  try: verdict=aggregate(assess(verified(alt,pub,w)))
  except Exception as ex:verdict='ERROR:'+type(ex).__name__
  probes.append(dict(probe=name,original_assessor=verdict,interpretation='unmodelled control' if 'unbound' in name or 'before_request' in name else 'schema robustness defect'))
 writecsv(out/'scope_probes.csv',probes)
 # Review files: source records only, no expected or evaluator labels; case IDs opaque.
 (review/'policy_and_trace_source.json').write_text(json.dumps(dict(public_keys=pub,workflows=proofs),indent=2));writecsv(review/'blank_review.csv',[dict(wid=s['wid'],policy_applicable='',reviewed_verdict='',violated_controls='',effect='',evidence_refs='',uncertainties='',reviewer='',timestamp='') for s in spec]);
 summary=dict(prior_source_reconciled=verified_count,prior_exact_full_control_agreement=full_correct,prior_variant_verdict_recheck=agreement,new_workflows=len(rows),new_correct=sum(r['arocon']==r['expected'] for r in rows),new_sql_correct=sum(r['sql']==r['expected'] for r in rows),new_exact_localisation=sum(r['exact_localisation'] for r in rows),new_nonconforming=sum(r['expected']=='NC' for r in rows),new_all_controls_agree=sum(r['all_controls_agree'] for r in rows),projection_counts={k:len(v) for k,v in projection.items()},local_and_outcome_all_success_correct=sum(r['expected']=='C' for r in rows),local_and_outcome_all_success_violations_detected=0,by_fault_count=dict(bycount),per_control={k:dict(v) for k,v in family.items()},derived_missing_source=len(vari),derived_exact_control_agreement=sum(r['exact_control_agreement'] for r in vari),derived_verdicts=dict(Counter(r['arocon'] for r in vari)),scope_probes=probes)
 (out/'summary.json').write_text(json.dumps(summary,indent=2));print(json.dumps(summary,indent=2))
if __name__=='__main__':run(Path(sys.argv[1]),Path(sys.argv[2]),Path(sys.argv[3]))
