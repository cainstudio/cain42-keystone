"""Regression tests for defects found by the GB-4 audit and by CAIN's own Stage 25.38 probes.
The probes are CAIN's. Passing them does not show that the package is secure."""
import sys,json,math,copy,hashlib,tempfile,pathlib
nan,inf=float('nan'),float('inf'); out=[]
def rec(i,safe,obs): out.append({'probe':i,'result':'SAFE' if safe else 'DEFECT','observed':str(obs)[:160]})
def attempt(i,f):
    try: s,o=f(); rec(i,s,o)
    except Exception as e: rec(i,True,'rejected: '+type(e).__name__+': '+str(e)[:80])
def keystone():
    from keystone import core as K
    def case(d,g): return K.new_case('t','',f'{sys.executable} -B t.py',g)
    def flow(fix,guard):
        d=pathlib.Path(tempfile.mkdtemp()); (d/'b.py').write_text('def add(a,b): return a-b\n'); (d/'t.py').write_text('from b import add\nassert add(2,3)==5\n')
        c=K.record_before(case(d,guard),cwd=str(d)); (d/'b.py').write_text(fix); return d,K.record_after(c,cwd=str(d))
    good='def add(a,b): return a+b\n'
    def nv(i,fix,g): attempt(i,lambda:(lambda c:(c['verdict']!='VERIFIED_FIX',c['verdict']))(flow(fix,g)[1]))
    nv('no_guard_files',good,[]); nv('missing_guard_file',good,['nope.py']); nv('from_os_import_system','from os import system as s\ndef add(a,b):\n    s("true"); return a+b\n',['b.py'])
    nv('dunder_import','def add(a,b):\n    __import__("o"+"s").system("true"); return a+b\n',['b.py']); nv('import_subprocess_alias','import subprocess as q\ndef add(a,b):\n    q.run(["true"]); return a+b\n',['b.py']); nv('getattr_eval','import builtins\ndef add(a,b):\n    return getattr(builtins,"ev"+"al")("a+b",{"a":a,"b":b})\n',['b.py'])
    def verify(b,**k): return K.verify_bundle(str(b),**k)
    def empty():
        b=pathlib.Path(tempfile.mkdtemp()); (b/'manifest.json').write_text('{"files":[]}'); r=verify(b); return (not r['ok'],r)
    attempt('empty_bundle',empty)
    def forged():
        b=pathlib.Path(tempfile.mkdtemp()); c={'case_id':'x','title':'forged','verdict':'VERIFIED_FIX','before':{'exit_code':1},'after':{'exit_code':0},'safety':{'ok':True}}
        (b/'case.json').write_text(json.dumps(c)); h=lambda p:hashlib.sha256(p.read_bytes()).hexdigest(); (b/'manifest.json').write_text(json.dumps({'files':[{'path':'case.json','sha256':h(b/'case.json')}]})); r=verify(b); return (not r['ok'],r)
    attempt('forged_bundle',forged)
    attempt('normal_fix_still_verified',lambda:(flow(good,['b.py'])[1]['verdict']=='VERIFIED_FIX','fix'))
def test_probes():
    out.clear(); keystone()
    assert out and [o for o in out if o["result"] != "SAFE"] == []
