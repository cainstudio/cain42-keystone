from __future__ import annotations
import argparse, json
from pathlib import Path
from .core import new_case, record_before, record_after, write_bundle, verify_bundle

def _load(p): return json.loads(Path(p).read_text(encoding='utf-8'))
def _save(p,o): Path(p).write_text(json.dumps(o, indent=2, ensure_ascii=False)+"\n", encoding='utf-8')

def cmd_init(a):
    case=new_case(a.title,a.description or '',a.reference_test,[x for x in (a.guard_file or [])])
    _save(a.case,case); print(json.dumps({'ok':True,'case':a.case,'verdict':case['verdict']},indent=2)); return 0

def cmd_before(a):
    case=_load(a.case); case=record_before(case,cwd=a.cwd,timeout=a.timeout); _save(a.case,case)
    print(json.dumps({'ok':case['before']['exit_code']!=0,'verdict':case['verdict'],'before_exit_code':case['before']['exit_code']},indent=2))
    return 0 if case['before']['exit_code']!=0 else 2

def cmd_after(a):
    case=_load(a.case); case=record_after(case,cwd=a.cwd,timeout=a.timeout); _save(a.case,case)
    print(json.dumps({'ok':case['verdict']=='VERIFIED_FIX','verdict':case['verdict'],'reason':case.get('verdict_reason')},indent=2))
    return 0 if case['verdict']=='VERIFIED_FIX' else 2

def cmd_bundle(a):
    case=_load(a.case); m=write_bundle(case,a.out); print(json.dumps({'ok':True,'out':a.out,'files':[f['path'] for f in m['files']]},indent=2)); return 0

def cmd_verify(a):
    r=verify_bundle(a.bundle); print(json.dumps(r,indent=2)); return 0 if r['ok'] else 2

def build_parser():
    p=argparse.ArgumentParser(prog='keystone', description='KEYSTONE Open-Core: verify fixes with independent reference tests + safety guard + evidence bundle.')
    sub=p.add_subparsers(dest='cmd',required=True)
    i=sub.add_parser('init'); i.add_argument('--case',required=True); i.add_argument('--title',required=True); i.add_argument('--description'); i.add_argument('--reference-test',required=True); i.add_argument('--guard-file',action='append'); i.set_defaults(func=cmd_init)
    b=sub.add_parser('record-before'); b.add_argument('--case',required=True); b.add_argument('--cwd'); b.add_argument('--timeout',type=int,default=300); b.set_defaults(func=cmd_before)
    af=sub.add_parser('record-after'); af.add_argument('--case',required=True); af.add_argument('--cwd'); af.add_argument('--timeout',type=int,default=300); af.set_defaults(func=cmd_after)
    bu=sub.add_parser('bundle'); bu.add_argument('--case',required=True); bu.add_argument('--out',required=True); bu.set_defaults(func=cmd_bundle)
    v=sub.add_parser('verify'); v.add_argument('bundle'); v.set_defaults(func=cmd_verify)
    return p

def main(argv=None):
    a=build_parser().parse_args(argv); return a.func(a)
if __name__=='__main__': raise SystemExit(main())
