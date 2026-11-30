"""Public-key-only replay, SQLite effect verification, finite evidence abstraction check."""
import csv,itertools,json,sqlite3,sys
from pathlib import Path
from study import verified,assess,aggregate,sql_baseline,DEPS,CONTROLS,KINDS,digest

def main(root):
    manifest=json.loads((root/'scenario_manifest.json').read_text()); evidence=json.loads((root/'signed_evidence.json').read_text()); keys=evidence['public_keys']; bundles=evidence['workflows']; results={r['wid']:r for r in csv.DictReader((root/'workflow_results.csv').open())}; variants=list(csv.DictReader((root/'derived_variants.csv').open()));db=sqlite3.connect(f'file:{root.resolve()}/service.sqlite?mode=ro',uri=True)
    count=0; matching_projection=0; matches=[]; violations=0
    for s in manifest:
        wid=s['wid'];v=verified(bundles[wid],keys,wid);f=assess(v); x=v['execution'];e=v['effect'];assert len(v)==6 and aggregate(f)==s['expected']
        assert all(json.loads(doc)==v[k] for k,doc in db.execute('select kind,doc from workflow_log where wid=?',(wid,)))
        assert db.execute('select count(*) from workflow_log where wid=?',(wid,)).fetchone()[0]==4
        assert db.execute('select value from resources where wid=? and target=?',(wid,x['target'])).fetchone()[0]==e['after']
        # Rebuild observable projection from source records and persisted business state; no outcome labels supplied to assessor.
        p=v['policy']; roles=[v[k] for k in ('request','delegation','approval','execution')]; projection=dict(local=[z['actor'] in p['grants'][z['kind']] and p['start']<=z['time']<p['end'] for z in roles],operation_types=[z['kind'] for z in roles],success=e['committed'],target=e['target'],after=e['after']);assert digest(projection)==results[wid]['projection_hash'];matching_projection+=1
        count+=1
    # Independently compute abstract truth reference from the frozen full-case label and field-dependency specification.
    # Unknown dependent predicates range over both truth values. This is conservative and not a proof of all physical histories.
    specmap={x['wid']:x for x in manifest}
    for r in variants:
        spec=specmap[r['wid']]; missing=r['kind']; possibilities=[]
        for c in CONTROLS:
            if missing in DEPS[c]:possibilities.append((False,True))
            else:possibilities.append((c!=spec['fault'],))
        outcomes={all(x) for x in itertools.product(*possibilities)}
        verdict='I' if len(outcomes)>1 else 'C' if True in outcomes else 'NC'
        assert verdict==r['arocon'];violations+=int(verdict=='NC')
    db.close();report={'public_key_replay':count,'sqlite_log_and_effect_reconciliation':count,'projection_reconstruction':matching_projection,'partial_reference_agreement':len(variants),'definite_nonconformance_preserved':violations,'reference_scope':'abstract independent predicate completions using frozen case labels and declared dependencies; not arbitrary physical histories'};print(json.dumps(report,indent=2));(root/'replay_summary.json').write_text(json.dumps(report,indent=2))
if __name__=='__main__':main(Path(sys.argv[1] if len(sys.argv)>1 else 'results'))
