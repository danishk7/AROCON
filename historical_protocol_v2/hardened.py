"""Separate scope-expansion prototype. Old policy semantics preserved under WF-LAB-1."""
from study import KINDS,verified,assess,sql_baseline,aggregate
import sqlite3,json
FIELDS={'policy':{'version':str,'start':int,'end':int,'grants':dict},'request':{'actor':str,'time':int,'target':str,'payload':str},'delegation':{'actor':str,'delegate':str,'time':int,'expires':int,'scope':str},'approval':{'actor':str,'time':int,'expires':int,'target':str,'payload':str},'execution':{'actor':str,'time':int,'target':str,'payload':str,'operation':str},'effect':{'time':int,'target':str,'invocation':str,'before':str,'after':str,'committed':bool}}
NEW=('request_payload_binding','request_resource_binding','stage_order')
def schema_ok(k,r):
 if not isinstance(r,dict) or any(type(r.get(f)) is not t for f,t in {'workflow':str,'kind':str,'event':str,**FIELDS[k]}.items()):return False
 if k=='policy':return r['start']<r['end'] and all(isinstance(r['grants'].get(s),list) and all(type(a) is str for a in r['grants'][s]) for s in ('request','delegation','approval','execution'))
 return True
def admit(bundle,keys,wid):
 # Type/schema prefilter prevents malformed signed records from crashing evaluation.
 safe={}
 for k in KINDS:
  try:
   env=bundle[k]
   if schema_ok(k,env['record']):safe[k]=env
  except (KeyError,TypeError):pass
 return verified(safe,keys,wid)
def evaluate(v):
 p=v.get('policy',{});expanded=p.get('version')=='WF-LAB-2'; base=dict(v)
 if expanded:base['policy']={**p,'version':'WF-LAB-1'}
 f=assess(base)
 if expanded:
  r=v.get('request');x=v.get('execution');d=v.get('delegation');a=v.get('approval')
  f.update(request_payload_binding=r['payload']==x['payload'] if r and x else None,request_resource_binding=r['target']==x['target'] if r and x else None,stage_order=r['time']<=d['time']<=a['time']<=x['time'] if all((r,d,a,x)) else None)
 return f
def compare(v):
 p=v.get('policy',{}); expanded=p.get('version')=='WF-LAB-2';base=dict(v)
 if expanded:base['policy']={**p,'version':'WF-LAB-1'}
 f=sql_baseline(base)
 if expanded:
  db=sqlite3.connect(':memory:');db.execute('create table records(k text primary key,d text)');db.executemany('insert into records values (?,?)',[(k,json.dumps(r)) for k,r in v.items()]);q='''WITH r AS (SELECT d FROM records WHERE k='request'), d AS (SELECT d FROM records WHERE k='delegation'), a AS (SELECT d FROM records WHERE k='approval'), x AS (SELECT d FROM records WHERE k='execution') SELECT (SELECT json_extract(r.d,'$.payload')=json_extract(x.d,'$.payload') FROM r,x),(SELECT json_extract(r.d,'$.target')=json_extract(x.d,'$.target') FROM r,x),(SELECT json_extract(r.d,'$.time')<=json_extract(d.d,'$.time') AND json_extract(d.d,'$.time')<=json_extract(a.d,'$.time') AND json_extract(a.d,'$.time')<=json_extract(x.d,'$.time') FROM r,d,a,x)''';vals=db.execute(q).fetchone();db.close();f.update({k:None if a is None else bool(a) for k,a in zip(NEW,vals)})
 return f
