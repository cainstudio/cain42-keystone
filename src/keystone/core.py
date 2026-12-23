from __future__ import annotations
import ast, base64, hashlib, json, os, subprocess, time, uuid
from pathlib import Path
from typing import Any, Dict, List, Optional
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

DANGEROUS_PATTERNS = [
    ('NEW_NETWORK', ['socket', 'requests.', 'urllib.request', 'http.client', 'aiohttp']),
    ('NEW_PROCESS', ['subprocess.', 'os.system(', 'os.popen(', 'pty.spawn']),
    ('NEW_EVAL', ['eval(', 'exec(', 'compile(']),
    ('NEW_FILE_WRITE', ["open(", ".write(", "Path.write_text", "Path.write_bytes"]),
    ('NEW_EXIT', ['sys.exit(', 'os._exit(', 'raise SystemExit']),
]

# Modules and names a guarded Python file may not use, however they are imported or renamed.
RISKY_MODULES = {'os','sys','subprocess','socket','pty','ctypes','importlib','builtins','requests','urllib','http','aiohttp','httpx','shutil','multiprocessing','signal','pickle','marshal','runpy','code'}
RISKY_NAMES = {'eval','exec','compile','__import__','getattr','setattr','globals','locals','vars','open','breakpoint','__builtins__','__loader__'}

def _ast_findings(txt:str) -> List[tuple]:
    try: tree=ast.parse(txt)
    except (SyntaxError, ValueError): return [('UNPARSEABLE','not valid Python')]
    out=[]
    for n in ast.walk(tree):
        if isinstance(n,ast.Import): out += [('RISKY_IMPORT',a.name) for a in n.names if a.name.split('.')[0] in RISKY_MODULES]
        elif isinstance(n,ast.ImportFrom) and (n.module or '').split('.')[0] in RISKY_MODULES: out.append(('RISKY_IMPORT',n.module))
        elif isinstance(n,ast.Name) and n.id in RISKY_NAMES: out.append(('RISKY_NAME',n.id))
        elif isinstance(n,ast.Attribute) and n.attr.startswith('__') and n.attr not in ('__init__','__name__','__doc__'): out.append(('RISKY_ATTRIBUTE',n.attr))
    return out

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
    if not paths:
        findings.append({'rule':'NO_GUARD_FILES','file':'','evidence':'nothing was scanned'})
    for path in paths:
        p=Path(path)
        if not p.is_absolute():
            p = base / p
        try: txt=p.read_text(encoding='utf-8')
        except (OSError, UnicodeDecodeError) as e:
            findings.append({'rule':'GUARD_FILE_UNREADABLE','file':str(p),'evidence':type(e).__name__}); continue
        if p.suffix in ('.py','.pyw'):
            findings += [{'rule':r,'file':str(p),'evidence':e} for r,e in _ast_findings(txt)]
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

def expected_verdict(case:Dict[str,Any]) -> str:
    """The verdict the recorded evidence supports. Both runs must be of the case's own reference test."""
    b=case.get('before') or {}; a=case.get('after') or {}; t=case.get('reference_test')
    ok = (bool(t) and b.get('command')==t and a.get('command')==t and type(b.get('exit_code')) is int and b['exit_code']!=0
          and type(a.get('exit_code')) is int and a['exit_code']==0 and (case.get('safety') or {}).get('ok') is True)
    return 'VERIFIED_FIX' if ok else 'NOT_VERIFIED'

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
    case['verdict']=expected_verdict(case)
    case['verdict_reason']={
        'reference_test_failed_before': before_fail,
        'reference_test_passed_after': after_pass,
        'safety_guard_clean': safety_ok,
    }
    return case

def new_key() -> Ed25519PrivateKey: return Ed25519PrivateKey.generate()
def public_key_b64(key:Ed25519PrivateKey) -> str: return base64.b64encode(key.public_key().public_bytes_raw()).decode()

def write_bundle(case:Dict[str,Any], out_dir:str, *, signing_key:Optional[Ed25519PrivateKey]=None) -> Dict[str,Any]:
    """Write the evidence. Without signing_key the bundle is unsigned and verify_bundle will not accept it."""
    out=Path(out_dir); out.mkdir(parents=True, exist_ok=True)
    (out/'case.json').write_text(json.dumps(case, indent=2, ensure_ascii=False), encoding='utf-8')
    summary={'schema':'cain42.keystone.summary.v1','case_id':case.get('case_id'),'title':case.get('title'),'verdict':case.get('verdict'),'verdict_reason':case.get('verdict_reason'),'reference_test':case.get('reference_test')}
    (out/'summary.json').write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding='utf-8')
    manifest={'schema':'cain42.keystone.manifest.v1','files':[]}
    for p in sorted(out.iterdir()):
        if p.is_file() and p.name not in ('manifest.json','manifest.sig'):
            manifest['files'].append({'path':p.name,'sha256':hashlib.sha256(p.read_bytes()).hexdigest(),'bytes':p.stat().st_size})
    raw=json.dumps(manifest, indent=2, ensure_ascii=False).encode()
    (out/'manifest.json').write_bytes(raw)
    if signing_key is not None: (out/'manifest.sig').write_text(base64.b64encode(signing_key.sign(raw)).decode()+'\n')
    elif (out/'manifest.sig').exists(): (out/'manifest.sig').unlink()
    return manifest

REQUIRED=('case.json','summary.json')

def verify_bundle(bundle_dir:str, *, public_key:Optional[str]=None) -> Dict[str,Any]:
    """ok is True only if the files are intact, the verdict follows from the evidence, and the
    manifest is signed by public_key. Get that key from the signer, never from the bundle.
    """
    out=Path(bundle_dir); issues=[]; case={}; auth='UNAUTHENTICATED'
    try:
        raw=(out/'manifest.json').read_bytes(); files=json.loads(raw)['files']
        listed={f['path']:f['sha256'] for f in files}
    except (OSError, ValueError, KeyError, TypeError) as e:
        return {'ok':False,'issues':[f'manifest unreadable: {type(e).__name__}'],'verdict':None,'authenticity':auth}
    for name in REQUIRED:
        if name not in listed: issues.append(f'not in manifest: {name}')
    for name,digest in listed.items():
        if name!=Path(name).name or name in ('.','..'): issues.append(f'unsafe path {name!r}'); continue
        p=out/name
        if p.is_symlink() or not p.is_file(): issues.append(f'missing {name}'); continue
        if hashlib.sha256(p.read_bytes()).hexdigest()!=digest: issues.append(f'hash mismatch {name}')
    for p in sorted(out.iterdir()):
        if p.name not in listed and p.name not in ('manifest.json','manifest.sig'): issues.append(f'unlisted file {p.name}')
    if not issues:
        try:
            case=json.loads((out/'case.json').read_text(encoding='utf-8')); summary=json.loads((out/'summary.json').read_text(encoding='utf-8'))
            expected=expected_verdict(case)
            if case.get('verdict')!=expected: issues.append(f"verdict mismatch: {case.get('verdict')} != {expected}")
            if any(summary.get(k)!=case.get(k) for k in ('case_id','verdict','reference_test')): issues.append('summary does not match case')
        except (OSError, ValueError, AttributeError) as e: issues.append(f'case unreadable: {type(e).__name__}')
    if public_key is None: issues.append('not authenticated: no trusted public key given')
    else:
        try:
            Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key,validate=True)).verify(base64.b64decode((out/'manifest.sig').read_text().strip(),validate=True), raw)
            auth='SIGNED'
        except (OSError, ValueError, InvalidSignature): issues.append('signature missing or invalid')
    return {'ok': len(issues)==0, 'issues':issues, 'verdict':case.get('verdict'),'authenticity':auth}
