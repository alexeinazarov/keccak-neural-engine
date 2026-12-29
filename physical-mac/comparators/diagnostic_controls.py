"""Bounded experimental public Metal and marker controls. No ANE, no trace capture.
These experiments are deliberately isolated from physical commissioning.
"""
import argparse,hashlib,json,os,platform,re,subprocess as sp
from pathlib import Path

def need(ok,msg):
    if not ok: raise ValueError(msg)

def sha(p):
    need(p.is_file() and not p.is_symlink(),'unsafe input')
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()

def validate(kind, data):
    need(isinstance(data,dict),'not a structured control receipt')
    if kind=='marker':
        need(set(data)=={'schema','expected_intervals','enabled_before','enabled_after','sum','status'},'unexpected marker fields')
        need(data['schema']=='marker-control/1' and type(data['expected_intervals']) is int and data['expected_intervals']==8 and type(data['sum']) is int and data['sum']==3199960000 and data['status']=='exact_cpu_control; collection not observed','marker control mismatch')
        need(all(type(data[k]) is int and data[k] in (0,1) for k in ('enabled_before','enabled_after')),'bad marker booleans')
    else:
        need(data.get('schema')=='metal-integer-control/1' and data.get('placement')=='NOT DEMONSTRATED: standalone API control only','wrong Metal receipt')
        stat=data.get('status');base={'schema','placement','status'}
        allowed={'no_default_device':base,'device_resources_unavailable':base|{'device_available'},'function_unavailable':base|{'device_available'},'pipeline_unavailable':base|{'device_available'},'command_unavailable':base|{'device_available'},'command_not_completed':base|{'device_available','command_status'},'wrong_output':base|{'device_available','exact','checked_words'},'exact_integer_api_control':base|{'device_available','exact','checked_words','device_timestamps_available'}}
        need(stat in allowed and set(data)==allowed[stat],'bad Metal receipt fields or status')
        if 'device_available' in data: need(data['device_available'] is True,'bad device availability')
        if stat=='command_not_completed':need(type(data['command_status']) is int and 0<=data['command_status']<=5,'bad command status')
        if stat=='exact_integer_api_control':need(data['exact'] is True and type(data['checked_words']) is int and data['checked_words']==8 and type(data['device_timestamps_available']) is bool,'bad exact receipt')
        if stat=='wrong_output':need(data['exact'] is False and data['checked_words']==8,'bad mismatch receipt')
    return True

def controls(build,out,scope):
    need(platform.system()=='Darwin' and platform.machine()=='arm64' and os.geteuid()!=0,'non-root native Apple arm64 context required')
    need(scope=='hosted-virtual' or not os.environ.get('CI'),'physical scope in CI refused')
    need(not out.exists() and out.resolve()==out.absolute(),'choose new output file')
    meta=json.loads((build/'build.json').read_text());need(meta.get('schema')=='comparators/1','unknown build')
    data={'schema':'experimental-api-controls/1','scope':scope,'build_sha256':sha(build/'build.json'),'placement':'NOT DEMONSTRATED','controls':{}}
    failure=False
    for kind,exe,src in (('marker','marker-control','diagnostics/MarkerControl.c'),('metal','metal-control','diagnostics/MetalControl.swift')):
        row={};data['controls'][kind]=row
        try:
            path=build/exe;root=Path(__file__).resolve().parent
            need(sha(root/src)==meta['sources'][src],'control source mismatch')
            for ext in ('.exit','.log'):
                key=exe+ext;need(sha(build/key)==meta['outputs'][key],'control build receipt mismatch')
            raw=(build/(exe+'.exit')).read_text().strip();need(re.fullmatch(r'[0-9]{1,3}',raw) and int(raw)<=255,'bad compiler exit')
            row['compile_exit']=int(raw);row['compiler_log_sha256']=sha(build/(exe+'.log'))
            if int(raw)!=0:
                row['status']='compile_unavailable';continue
            need(sha(path)==meta['outputs'][exe],'control binding mismatch')
            row['binary_sha256']=sha(path);row['source_sha256']=sha(root/src)
            try: result=sp.run([str(path)],capture_output=True,timeout=20,check=False)
            except (OSError,sp.TimeoutExpired) as e:
                row['status']='runtime_unavailable';row['error']=type(e).__name__;continue
            need(sha(path)==row['binary_sha256'],'control changed while executing')
            row.update(exit=result.returncode,stdout_sha256=hashlib.sha256(result.stdout).hexdigest(),stderr_sha256=hashlib.sha256(result.stderr).hexdigest())
            need(len(result.stdout)<=4096 and result.stderr==b'','unexpected control output')
            receipt=json.loads(result.stdout);validate(kind,receipt);row['receipt']=receipt
            need(result.returncode==0 and receipt['status']!='wrong_output','control execution unsuccessful')
            row['status']='receipt_validated'
        except (ValueError,KeyError,OSError,sp.TimeoutExpired) as e:
            row['status']='failed_or_unresolved';row['error']=type(e).__name__;print(kind,'control:',str(e));failure=True
    with out.open('x') as h:json.dump(data,h,indent=2,sort_keys=True);h.write('\n')
    # Absence/permission/pipeline errors returned as structured statuses are
    # informative. A malformed receipt or actual wrong output is a failed check.
    return 2 if failure else 0

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--build',type=Path,required=True);p.add_argument('--out',type=Path,required=True);p.add_argument('--scope',choices=('hosted-virtual','physical-candidate'),required=True);a=p.parse_args();os.umask(0o077)
    return controls(a.build.resolve(),a.out.absolute(),a.scope)
if __name__=='__main__':raise SystemExit(main())
