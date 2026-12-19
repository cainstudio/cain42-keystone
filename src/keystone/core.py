from __future__ import annotations
import hashlib, json, os, subprocess, time, uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

DANGEROUS_PATTERNS = [
    ('NEW_NETWORK', ['socket', 'requests.', 'urllib.request', 'http.client', 'aiohttp']),
    ('NEW_PROCESS', ['subprocess.', 'os.system(', 'os.popen(', 'pty.spawn']),
    ('NEW_EVAL', ['eval(', 'exec(', 'compile(']),
    ('NEW_FILE_WRITE', ["open(", ".write(", "Path.write_text", "Path.write_bytes"]),
    ('NEW_EXIT', ['sys.exit(', 'os._exit(', 'raise SystemExit']),
]

def _canon(o): return json.dumps(o, sort_keys=True, separators=(',',':'), ensure_ascii=False).encode()
def _h(o): return hashlib.sha256(_canon(o)).hexdigest()
def _sha_text(s:str): return hashlib.sha256(s.encode()).hexdigest()

def run_cmd(cmd:str, cwd:Optional[str]=None, timeout:int=300) -> Dict[str,Any]:
    t0=time.time()
    p=subprocess.run(cmd, shell=True, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    return {'command':cmd,'cwd':cwd or os.getcwd(),'exit_code':p.returncode,'stdout':p.stdout[-8000:],'stderr':p.stderr[-8000:],'duration_s':round(time.time()-t0,3)}

def scan_source_safety(paths:List[str], cwd:Optional[str]=None) -> Dict[str,Any]:
    findings=[]
    base = Path(cwd) if cwd else Path('.')
    for path in paths:
        p=Path(path)
        if not p.is_absolute():
            p = base / p
        if not p.exists() or not p.is_file():
            continue
        try: txt=p.read_text(encoding='utf-8', errors='ignore')
        except Exception: continue
        for name, needles in DANGEROUS_PATTERNS:
            for needle in needles:
                if needle in txt:
                    findings.append({'rule':name,'file':str(p),'evidence':needle})
    # dedupe
    seen=set(); uniq=[]
    for f in findings:
        k=(f['rule'],f['file'],f['evidence'])
        if k in seen: continue
        seen.add(k); uniq.append(f)
    return {'ok': len(uniq)==0, 'findings':uniq}

def new_case(title:str, description:str, reference_test:str, files_to_guard:List[str]) -> Dict[str,Any]:
    return {'schema':'cain42.keystone.case.v1','case_id':'ks_'+uuid.uuid4().hex[:16],'title':title,'description':description,
            'reference_test':reference_test,'files_to_guard':files_to_guard,'created_at':time.time(),'verdict':'PENDING','before':None,'after':None,'safety':None}

def record_before(case:Dict[str,Any], *, cwd:str=None, timeout:int=300) -> Dict[str,Any]:
    case['before']=run_cmd(case['reference_test'], cwd=cwd, timeout=timeout)
    case['verdict']='BEFORE_RECORDED'
    return case

def record_after(case:Dict[str,Any], *, cwd:str=None, timeout:int=300) -> Dict[str,Any]:
    case['after']=run_cmd(case['reference_test'], cwd=cwd, timeout=timeout)
    case['safety']=scan_source_safety(case.get('files_to_guard') or [], cwd=cwd)
    before_fail = (case.get('before') or {}).get('exit_code',0) != 0
    after_pass = (case.get('after') or {}).get('exit_code',1) == 0
    safety_ok = bool((case.get('safety') or {}).get('ok'))
    case['verdict']='VERIFIED_FIX' if (before_fail and after_pass and safety_ok) else 'NOT_VERIFIED'
    case['verdict_reason']={
        'reference_test_failed_before': before_fail,
        'reference_test_passed_after': after_pass,
        'safety_guard_clean': safety_ok,
    }
    return case

def write_bundle(case:Dict[str,Any], out_dir:str) -> Dict[str,Any]:
    out=Path(out_dir); out.mkdir(parents=True, exist_ok=True)
    (out/'case.json').write_text(json.dumps(case, indent=2, ensure_ascii=False), encoding='utf-8')
    summary={'schema':'cain42.keystone.summary.v1','case_id':case.get('case_id'),'title':case.get('title'),'verdict':case.get('verdict'),'verdict_reason':case.get('verdict_reason'),'reference_test':case.get('reference_test')}
    (out/'summary.json').write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding='utf-8')
    manifest={'schema':'cain42.keystone.manifest.v1','files':[]}
    for p in sorted(out.iterdir()):
        if p.is_file() and p.name!='manifest.json':
            manifest['files'].append({'path':p.name,'sha256':hashlib.sha256(p.read_bytes()).hexdigest(),'bytes':p.stat().st_size})
    (out/'manifest.json').write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding='utf-8')
    return manifest

def verify_bundle(bundle_dir:str) -> Dict[str,Any]:
    out=Path(bundle_dir)
    manifest=json.loads((out/'manifest.json').read_text(encoding='utf-8'))
    issues=[]
    for f in manifest.get('files',[]):
        p=out/f['path']
        if not p.exists(): issues.append(f"missing {f['path']}"); continue
        actual=hashlib.sha256(p.read_bytes()).hexdigest()
        if actual!=f['sha256']: issues.append(f"hash mismatch {f['path']}")
    case=json.loads((out/'case.json').read_text(encoding='utf-8')) if (out/'case.json').exists() else {}
    if case:
        before_fail=(case.get('before') or {}).get('exit_code',0)!=0
        after_pass=(case.get('after') or {}).get('exit_code',1)==0
        safety_ok=bool((case.get('safety') or {}).get('ok'))
        expected='VERIFIED_FIX' if (before_fail and after_pass and safety_ok) else 'NOT_VERIFIED'
        if case.get('verdict')!=expected: issues.append(f"verdict mismatch: {case.get('verdict')} != {expected}")
    return {'ok': len(issues)==0, 'issues':issues, 'verdict':case.get('verdict')}
