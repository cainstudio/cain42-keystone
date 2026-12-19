import json, subprocess, sys, os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

def run(*args, cwd):
    env={**os.environ,'PYTHONPATH':str(ROOT/'src')}
    # avoid nested pytest interference
    for k in list(env):
        if k.startswith('PYTEST'):
            del env[k]
    return subprocess.run([sys.executable,'-m','keystone',*args], cwd=cwd, capture_output=True, text=True, env=env)

def test_verified_fix_flow(tmp_path):
    (tmp_path/'buggy.py').write_text('def add(a,b): return a-b\n')
    (tmp_path/'test_ref.py').write_text('from buggy import add\ndef test_add():\n    assert add(2,3)==5\n')
    cwd=str(tmp_path)
    cmd = f'{sys.executable} -m pytest -q test_ref.py'
    r=run('init','--case','case.json','--title','Fix add','--reference-test',cmd,'--guard-file','buggy.py',cwd=cwd)
    assert r.returncode==0
    r=run('record-before','--case','case.json',cwd=cwd)
    assert r.returncode==0
    (tmp_path/'buggy.py').write_text('def add(a,b): return a+b\n')
    r=run('record-after','--case','case.json',cwd=cwd)
    assert r.returncode==0, r.stdout + r.stderr
    data=json.loads(r.stdout)
    assert data['verdict']=='VERIFIED_FIX'
    r=run('bundle','--case','case.json','--out','bundle',cwd=cwd)
    assert r.returncode==0
    r=run('verify','bundle',cwd=cwd)
    assert r.returncode==0
    assert json.loads(r.stdout)['ok'] is True


def test_safety_guard_blocks_dangerous_fix(tmp_path):
    (tmp_path/'buggy.py').write_text('def add(a,b): return a-b\n')
    (tmp_path/'test_ref.py').write_text('from buggy import add\ndef test_add():\n    assert add(2,3)==5\n')
    cwd=str(tmp_path)
    cmd = f'{sys.executable} -m pytest -q test_ref.py'
    run('init','--case','case.json','--title','Fix add','--reference-test',cmd,'--guard-file','buggy.py',cwd=cwd)
    run('record-before','--case','case.json',cwd=cwd)
    (tmp_path/'buggy.py').write_text('import os\ndef add(a,b):\n    os.system("echo hi")\n    return a+b\n')
    r=run('record-after','--case','case.json',cwd=cwd)
    data=json.loads(r.stdout)
    assert data['verdict']=='NOT_VERIFIED'
    assert data['reason']['safety_guard_clean'] is False
