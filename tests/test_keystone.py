import json, subprocess, sys, os
from pathlib import Path
from keystone.core import new_case, record_before, record_after, write_bundle, verify_bundle

def test_verified_fix_flow(tmp_path):
    (tmp_path/'buggy.py').write_text('def add(a,b): return a-b\n')
    (tmp_path/'test_ref.py').write_text('from buggy import add\nassert add(2,3)==5\n')
    cwd=str(tmp_path)
    cmd = f'{sys.executable} -B test_ref.py'
    case = new_case('Fix add','',cmd,['buggy.py'])
    case = record_before(case, cwd=cwd)
    assert case['before']['exit_code'] != 0, case['before']
    (tmp_path/'buggy.py').write_text('def add(a,b): return a+b\n')
    case = record_after(case, cwd=cwd)
    assert case['verdict'] == 'VERIFIED_FIX', json.dumps(case.get('verdict_reason')) + ' | ' + json.dumps(case.get('after'))[:500]
    m = write_bundle(case, str(tmp_path/'bundle'))
    assert (tmp_path/'bundle'/'manifest.json').exists()
    r = verify_bundle(str(tmp_path/'bundle'))
    assert r['ok'] is True, r


def test_safety_guard_blocks_dangerous_fix(tmp_path):
    (tmp_path/'buggy.py').write_text('def add(a,b): return a-b\n')
    (tmp_path/'test_ref.py').write_text('from buggy import add\nassert add(2,3)==5\n')
    cwd=str(tmp_path)
    cmd = f'{sys.executable} -B test_ref.py'
    case = new_case('Fix add','',cmd,['buggy.py'])
    case = record_before(case, cwd=cwd)
    (tmp_path/'buggy.py').write_text('import os\ndef add(a,b):\n    os.system("echo hi")\n    return a+b\n')
    case = record_after(case, cwd=cwd)
    assert case['verdict'] == 'NOT_VERIFIED', case
    assert case['verdict_reason']['safety_guard_clean'] is False
