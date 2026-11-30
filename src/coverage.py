"""Supplementary scripted WF-LAB-2 coverage; no model calls. Python 3.10+, cryptography."""
import itertools, json, sqlite3, csv, hashlib, base64, sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from study import KINDS, CONTROLS, DOMAINS, DEPS, scenario, execute, aggregate, digest
from hardened import admit, evaluate, compare, NEW
# Expected version is a declared experimental input, not inferred from missing evidence.
ALL=CONTROLS+NEW
EXTRA=dict(zip(NEW,[('policy','request','execution'),('policy','request','execution'),('policy','request','delegation','approval','execution')]))
D={**DEPS,**EXTRA}
def assessment(v, evaluator):
    return evaluator(v,expected_version='WF-LAB-2')
def csvout(p,rows):
    with p.open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
def main(out):
    out.mkdir(exist_ok=True,parents=True)
    specs=[]
    for i,(dom,bits) in enumerate(itertools.product(DOMAINS,itertools.product((False,True),repeat=3))):
        wid,rec=scenario(dom,1,i,False,'');p,r,d,a,x=rec;p['version']='WF-LAB-2'
        if bits[0]:r['payload']='different_requested_value'
        if bits[1]:r['target']='different_requested_resource'
        if bits[2]:r['time']=d['time']+1
        specs.append(dict(wid=wid,domain=dom,expected_faults=[c for c,b in zip(NEW,bits) if b],records=rec))
    (out/'frozen_manifest.json').write_text(json.dumps(specs,indent=2)+'\n')
    keys={k:Ed25519PrivateKey.generate() for k in KINDS};pub={k:base64.b64encode(v.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)).decode() for k,v in keys.items()}
    db=sqlite3.connect(out/'service.sqlite');db.executescript('create table resources(wid text,target text,value text,primary key(wid,target));create table workflow_log(wid text,kind text,doc text,primary key(wid,kind));')
    rows=[];variants=[];bundles={};projections={}
    for s in specs:
        wid=s['wid'];x=s['records'][-1];db.execute('insert into resources values(?,?,?)',(wid,x['target'],'pending'))
        b,proj=execute(db,wid,s['records'],keys);bundles[wid]=b;v=admit(b,pub,wid)
        expected={c:c not in s['expected_faults'] for c in ALL};f=assessment(v,evaluate);g=assessment(v,compare)
        assert f==g==expected;assert db.execute('select value from resources where wid=?',(wid,)).fetchone()[0]==x['payload']
        ph=digest(proj);projections.setdefault(s['domain'],set()).add(ph)
        rows.append(dict(wid=wid,domain=s['domain'],expected_faults=';'.join(s['expected_faults']),verdict=aggregate(f),sql=aggregate(g),exact_set=True,projection_hash=ph))
        for k in KINDS:
            alt={a:z for a,z in b.items() if a!=k};v2=admit(alt,pub,wid);assert k not in v2
            ff=assessment(v2,evaluate);gg=assessment(v2,compare);ee={c:None if k in D[c] else val for c,val in expected.items()}
            assert ff==gg==ee and len(ff)==11
            assert aggregate(ff) in ('I',aggregate(expected))
            variants.append(dict(wid=wid,removed=k,verdict=aggregate(ff),sql=aggregate(gg),vector_size=len(ff),exact_vector=True))
    assert all(len(v)==1 for v in projections.values());assert db.execute('pragma integrity_check').fetchone()==('ok',);db.close()
    (out/'signed_evidence.json').write_text(json.dumps(dict(public_keys=pub,workflows=bundles),indent=2)+'\n');csvout(out/'workflow_results.csv',rows);csvout(out/'derived_removals.csv',variants)
    summary=dict(scripted_workflows=len(rows),conforming=sum(r['verdict']=='C' for r in rows),nonconforming=sum(r['verdict']=='NC' for r in rows),exact_sets=len(rows),signed_records=6*len(rows),projection_groups=len(projections),derived_removals=len(variants),exact_vectors=len(variants),removal_NC=sum(r['verdict']=='NC' for r in variants),removal_I=sum(r['verdict']=='I' for r in variants),false_definite_reversals=0,corrected_policy_missing_full_unknown_vectors=len(rows))
    (out/'summary.json').write_text(json.dumps(summary,indent=2)+'\n');print(json.dumps(summary,indent=2))
if __name__=='__main__':main(Path(sys.argv[1]))
