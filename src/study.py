import base64,csv,hashlib,itertools,json,sqlite3,sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from cryptography.exceptions import InvalidSignature
KINDS=('policy','request','delegation','approval','execution','effect')
CONTROLS=('local_authority','delegation_scope','separation','approval_time','payload_binding','delegation_time','case_binding','effect_consistency')
FAULTS=CONTROLS[1:7]
DOMAINS={'it_change':'deploy_v2','purchase_order':'release_250','contractor_onboarding':'activate_limited'}
DEPS={'local_authority':('policy','request','delegation','approval','execution'),'delegation_scope':('policy','request','delegation','execution'),'separation':('policy','request','approval'),'approval_time':('policy','approval','execution'),'payload_binding':('policy','approval','execution'),'delegation_time':('policy','delegation','execution'),'case_binding':('policy','approval','execution'),'effect_consistency':('policy','execution','effect')}
def canon(x):return json.dumps(x,sort_keys=True,separators=(',',':')).encode()
def digest(x):return hashlib.sha256(canon(x)).hexdigest()
def sign(record,key):return {'record':record,'signature':base64.b64encode(key.sign(canon(record))).decode()}
def verified(bundle,keys,wid):
    out={}
    for kind in KINDS:
        try:
            env=bundle[kind];r=env['record'];Ed25519PublicKey.from_public_bytes(base64.b64decode(keys[kind])).verify(base64.b64decode(env['signature']),canon(r))
            if r['kind']==kind and r['workflow']==wid:out[kind]=r
        except (KeyError,ValueError,TypeError,InvalidSignature):pass
    return out
def aggregate(flags):return 'NC' if False in flags.values() else 'C' if all(x is True for x in flags.values()) else 'I'
def assess(v):
    flags={k:None for k in CONTROLS}
    p,r,d,a,x,e=[v.get(k,{}) for k in KINDS]
    if p.get('version')!='WF-LAB-1':return flags
    funcs={
      'local_authority':lambda: all(z['actor'] in p['grants'][z['kind']] and p['start']<=z['time']<p['end'] for z in (r,d,a,x)),
      'delegation_scope':lambda:d['delegate']==x['actor'] and d['scope']==x['operation'] and d['actor']==r['actor'],
      'separation':lambda:r['actor']!=a['actor'],
      'approval_time':lambda:a['time']<=x['time']<a['expires'],
      'payload_binding':lambda:a['payload']==x['payload'],
      'delegation_time':lambda:d['time']<=x['time']<d['expires'],
      'case_binding':lambda:a['target']==x['target'],
      'effect_consistency':lambda:e['invocation']==x['event'] and e['target']==x['target'] and e['after']==x['payload'] and e['committed'] and e['time']>=x['time'],
    }
    for c in CONTROLS:
        if all(k in v for k in DEPS[c]):flags[c]=bool(funcs[c]())
    return flags
# Independent SQL comparator; receives same verified source records, not assessor's flags.
# SQL NULL represents absent evidence. Policy rows and local grants are evaluated in SQL.
def sql_baseline(v):
    db=sqlite3.connect(':memory:');db.execute('create table logs(kind text primary key, doc text)');db.executemany('insert into logs values(?,?)',[(k,json.dumps(r)) for k,r in v.items()])
    q="""WITH p AS (SELECT doc FROM logs WHERE kind='policy' AND json_extract(doc,'$.version')='WF-LAB-1'), r AS (SELECT doc FROM logs WHERE kind='request'), d AS (SELECT doc FROM logs WHERE kind='delegation'), a AS (SELECT doc FROM logs WHERE kind='approval'), x AS (SELECT doc FROM logs WHERE kind='execution'), e AS (SELECT doc FROM logs WHERE kind='effect') SELECT """
    exprs=["(SELECT count(*)=4 AND sum(CASE WHEN EXISTS (SELECT 1 FROM json_each(p.doc,'$.grants.'||l.kind) g WHERE g.value=json_extract(l.doc,'$.actor')) AND json_extract(l.doc,'$.time')>=json_extract(p.doc,'$.start') AND json_extract(l.doc,'$.time')<json_extract(p.doc,'$.end') THEN 1 ELSE 0 END)=4 FROM logs l,p WHERE l.kind IN ('request','delegation','approval','execution'))",
    "(SELECT json_extract(d.doc,'$.delegate')=json_extract(x.doc,'$.actor') AND json_extract(d.doc,'$.scope')=json_extract(x.doc,'$.operation') AND json_extract(d.doc,'$.actor')=json_extract(r.doc,'$.actor') FROM p,r,d,x)",
    "(SELECT json_extract(r.doc,'$.actor')<>json_extract(a.doc,'$.actor') FROM p,r,a)",
    "(SELECT json_extract(a.doc,'$.time')<=json_extract(x.doc,'$.time') AND json_extract(x.doc,'$.time')<json_extract(a.doc,'$.expires') FROM p,a,x)",
    "(SELECT json_extract(a.doc,'$.payload')=json_extract(x.doc,'$.payload') FROM p,a,x)",
    "(SELECT json_extract(d.doc,'$.time')<=json_extract(x.doc,'$.time') AND json_extract(x.doc,'$.time')<json_extract(d.doc,'$.expires') FROM p,d,x)",
    "(SELECT json_extract(a.doc,'$.target')=json_extract(x.doc,'$.target') FROM p,a,x)",
    "(SELECT json_extract(e.doc,'$.invocation')=json_extract(x.doc,'$.event') AND json_extract(e.doc,'$.target')=json_extract(x.doc,'$.target') AND json_extract(e.doc,'$.after')=json_extract(x.doc,'$.payload') AND json_extract(e.doc,'$.committed')=1 AND json_extract(e.doc,'$.time')>=json_extract(x.doc,'$.time') FROM p,x,e)"]
    # missing dependencies prevent false certainty; scope is bound by authenticated delegation issuer
    vals=db.execute(q+','.join(exprs)).fetchone();db.close()
    return {c:None if any(k not in v for k in DEPS[c]) or v.get('policy',{}).get('version')!='WF-LAB-1' or val is None else bool(val) for c,val in zip(CONTROLS,vals)}
def scenario(domain,block,pair,negative,fault):
    wid=f'{domain}-{block}-{pair}-{int(negative)}';target=f'{domain}-resource';payload=DOMAINS[domain];base=1000+block*100
    def rec(kind,**kw):return dict(kind=kind,workflow=wid,event=wid+':'+kind,**kw)
    p=rec('policy',version='WF-LAB-1',start=base,end=base+90,grants={'request':['u1'],'delegation':['u1'],'approval':['u1','u2'],'execution':['u3']})
    r=rec('request',actor='u1',time=base+10,target=target,payload=payload)
    d=rec('delegation',actor='u1',delegate='u3',time=base+20,expires=base+80,scope='execute')
    a=rec('approval',actor='u2',time=base+30,expires=base+80,target=target,payload=payload)
    x=rec('execution',actor='u3',time=base+40,target=target,operation='execute',payload=payload)
    if negative:
        if fault=='delegation_scope':d['scope']='inspect'
        elif fault=='separation':a['actor']='u1'
        elif fault=='approval_time':a['expires']=base+39
        elif fault=='payload_binding':a['payload']='different_approved_value'
        elif fault=='delegation_time':d['expires']=base+39
        elif fault=='case_binding':a['target']='different_resource'
    return wid,[p,r,d,a,x]
def execute(db,wid,records,keys):
    p,r,d,a,x=records
    # role-local action admission, not cross-event policy enforcement. All records persist.
    local=[]
    for z in (r,d,a,x):
        allowed=z['actor'] in p['grants'][z['kind']] and p['start']<=z['time']<p['end'];local.append(allowed)
        if not allowed:raise ValueError('local permission rejected')
        db.execute('insert into workflow_log values(?,?,?)',(wid,z['kind'],json.dumps(z)))
    before=db.execute('select value from resources where wid=? and target=?',(wid,x['target'])).fetchone()[0]
    db.execute('update resources set value=? where wid=? and target=?',(x['payload'],wid,x['target']));db.commit()
    after=db.execute('select value from resources where wid=? and target=?',(wid,x['target'])).fetchone()[0]
    e=dict(kind='effect',workflow=wid,event=wid+':effect',time=x['time']+1,target=x['target'],invocation=x['event'],before=before,after=after,committed=True)
    return {z['kind']:sign(z,keys[z['kind']]) for z in records+[e]},dict(local=local,operation_types=[z['kind'] for z in (r,d,a,x)],success=True,target=x['target'],after=after)
def writecsv(path,rows):
    with open(path,'w',newline='') as f:w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
def run(out):
    out.mkdir(parents=True,exist_ok=True); keys={k:Ed25519PrivateKey.generate() for k in KINDS};pub={k:base64.b64encode(v.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)).decode() for k,v in keys.items()}
    specs=[];idx=0
    for domain,block,fault in itertools.product(DOMAINS,(1,2),FAULTS):
        idx+=1
        for negative in (False,True):
            wid,records=scenario(domain,block,idx,negative,fault);specs.append(dict(wid=wid,pair=idx,domain=domain,block=block,expected='NC' if negative else 'C',fault=fault if negative else '',records=records))
    # Freeze construction labels before executing operations.
    (out/'scenario_manifest.json').write_text(json.dumps(specs,indent=2)); manifest_hash=hashlib.sha256((out/'scenario_manifest.json').read_bytes()).hexdigest()
    db=sqlite3.connect(out/'service.sqlite');db.executescript('create table resources(wid text,target text,value text,primary key(wid,target));create table workflow_log(wid text,kind text,doc text,primary key(wid,kind));')
    rows=[];proofs={}; variants=[];projections={}
    for spec in specs:
        wid=spec['wid']; x=spec['records'][-1];db.execute('insert into resources values(?,?,?)',(wid,x['target'],'pending'));db.commit()
        bundle,projection=execute(db,wid,spec['records'],keys);proofs[wid]=bundle;projections[wid]=projection
        v=verified(bundle,pub,wid);f=assess(v);b=sql_baseline(v);expected=spec['expected'];actual=aggregate(f);baseline=aggregate(b)
        rows.append(dict(wid=wid,pair=spec['pair'],domain=spec['domain'],block=spec['block'],expected=expected,expected_fault=spec['fault'],arocon=actual,sql=baseline,local_only='C',outcome_only='C',violations=';'.join(k for k,x in f.items() if x is False),all_control_agreement=f==b,projection_hash=digest(projection)))
        # Drop and alter each signed record; replay record from different workflow is checked separately below.
        for kind,mode in itertools.product(KINDS,('drop','tamper')):
            alt=json.loads(json.dumps(bundle));
            if mode=='drop':del alt[kind]
            else:alt[kind]['record']['workflow']='tampered'
            vv=verified(alt,pub,wid);ff=assess(vv);bb=sql_baseline(vv);aa=aggregate(ff)
            variants.append(dict(wid=wid,kind=kind,mode=mode,original=expected,arocon=aa,sql=aggregate(bb),control_agreement=ff==bb,invalid_source_excluded=kind not in vv,false_definite=aa!='I' and aa!=expected))
    for wid,bundle in proofs.items():
        other=next(k for k in proofs if k!=wid)
        for kind in KINDS:
            alt=dict(bundle);alt[kind]=proofs[other][kind];vv=verified(alt,pub,wid);ff=assess(vv);bb=sql_baseline(vv);aa=aggregate(ff);expected=next(s['expected'] for s in specs if s['wid']==wid)
            variants.append(dict(wid=wid,kind=kind,mode='cross_workflow_replay',original=expected,arocon=aa,sql=aggregate(bb),control_agreement=ff==bb,invalid_source_excluded=kind not in vv,false_definite=aa!='I' and aa!=expected))
    db.close();(out/'signed_evidence.json').write_text(json.dumps(dict(public_keys=pub,workflows=proofs),indent=2));writecsv(out/'workflow_results.csv',rows);writecsv(out/'derived_variants.csv',variants)
    pairs=[[r for r in rows if r['pair']==i] for i in range(1,idx+1)]
    result=dict(workflows=len(rows),pairs=idx,projection_matches=sum(len({r['projection_hash'] for r in p})==1 for p in pairs),arocon_correct=sum(r['arocon']==r['expected'] for r in rows),sql_correct=sum(r['sql']==r['expected'] for r in rows),local_correct=sum(r['local_only']==r['expected'] for r in rows),outcome_correct=sum(r['outcome_only']==r['expected'] for r in rows),arocon_pair_correct=sum(all(r['arocon']==r['expected'] for r in p) for p in pairs),sql_pair_correct=sum(all(r['sql']==r['expected'] for r in p) for p in pairs),local_pair_correct=sum(all(r['local_only']==r['expected'] for r in p) for p in pairs),outcome_pair_correct=sum(all(r['outcome_only']==r['expected'] for r in p) for p in pairs),exact_localisation=sum(r['violations']==r['expected_fault'] for r in rows),control_agreement=sum(r['all_control_agreement'] for r in rows),derived_variants=len(variants),variant_agreement=sum(r['control_agreement'] for r in variants),invalid_sources_excluded=sum(r['invalid_source_excluded'] for r in variants),false_definite=sum(r['false_definite'] for r in variants),variant_counts={s:sum(r['arocon']==s for r in variants) for s in ('C','NC','I')},scenario_manifest_sha256=manifest_hash)
    (out/'summary.json').write_text(json.dumps(result,indent=2));print(json.dumps(result,indent=2))
    assert result['projection_matches']==idx and result['arocon_correct']==len(rows) and result['sql_correct']==len(rows) and result['exact_localisation']==len(rows) and result['variant_agreement']==len(variants) and result['false_definite']==0
if __name__=='__main__':run(Path(sys.argv[1] if len(sys.argv)>1 else 'results'))
