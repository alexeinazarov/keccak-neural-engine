"""Experimental compiler-target selection study, separate from normal ARM comparator.
Public clang flags only. No private backend, no ANE, no measured performance claim.
Default is compile/macro inspection only. One optional synthetic CPU cohort (12 positive processes, 1 rejection)
requires positive kernel and explicit compiler evidence plus prior exact portable
comparator checks. Never substitutes for normal native gate or physical attribution.
"""
import re,argparse,hashlib,json,os,platform,signal,subprocess as sp,sys
from pathlib import Path
from arm_feature import KERNEL,verdict,parse_kernel,parse_compiler,observation,need
from check_built_native import binding,canonical_corpus,checked_execution,validate_case_records,opcode_census,json_file,sha
ROOT=Path(__file__).resolve().parent
# Do not choose an OS-specific or broad newer-architecture target. Probe fixed
# narrow documented upstream LLVM SHA3 modifiers; Apple-specific support unknown.
MODES={'native':'-mcpu=native','native_sha3':'-mcpu=native+sha3','baseline_sha3':'-march=armv8-a+sha3'}
SCHEMA='explicit-arm-target-probe/2'

def select(kernel, modes, execute):
    if kernel['state']!='supported':return None,'kernel_not_positive'
    if modes['native']['state']=='supported':return None,'native_already_positive'
    if modes['native']['state']!='unsupported':return None,'native_observation_unresolved'
    for key in ('native_sha3','baseline_sha3'):
        if modes[key]['state']=='supported':return (key,'one_controlled_execution_candidate') if execute else (key,'compile_only')
    return None,'no_explicit_target_positive'

def run_command(argv,out,key,timeout=30):
    # Full argv and logs are local to the private stage, never uploaded by the workflow.
    raw=out/(key+'.log');record={'argv':list(map(str,argv))}
    try:
        with raw.open('xb') as f:r=sp.run(argv,stdout=f,stderr=sp.STDOUT,timeout=timeout,check=False)
        record['exit']=r.returncode;record['status']='completed'
    except (OSError,sp.TimeoutExpired) as e:record['exit']=None;record['status']=type(e).__name__
    if raw.exists():record['sha256']=sha(raw);record['bytes']=raw.stat().st_size
    return record

def observe(rec,path,parser):
    if rec['status']!='completed' or not path.is_file() or path.stat().st_size>256*1024:
        return {'exit':rec.get('exit'),'state':'unknown','reason':rec['status'] if rec['status']!='completed' else 'missing_or_oversize','sha256':rec.get('sha256')}
    raw=path.read_bytes()
    if path.is_symlink() or len(raw)!=rec.get('bytes') or hashlib.sha256(raw).hexdigest()!=rec.get('sha256'):
        return {'state':'unknown','reason':'record_mismatch'}
    if parser is parse_compiler:
        # Validated envelope for the studied Apple clang listings. Additional
        # constraints reduce truncation risk. These are not source authentication.
        lines=raw.splitlines()
        required=(b'__LP64__',b'__clang__',b'__STDC__',b'__aarch64__')
        if (not raw.endswith(b'\n') or any(not x.startswith(b'#define ') for x in lines)
            or any(lines.count(b'#define '+x+b' 1')!=1 for x in required)
            or not any(re.fullmatch(rb'#define __ARM_ARCH [1-9]\d*',x) for x in lines)):
            return {'state':'unknown','reason':'unqualified_macro_stream'}
    return observation(rec['exit'],raw,parser)

def compile_argv(flag,exe):
    need(flag in MODES.values(),'unknown compiler mode')
    return ['xcrun','clang','-O3',flag,'-std=c11','-Wall','-Wextra','-Werror','-fno-lto',
            '-DUSE_ARM_SHA3',str(ROOT/'native/native.c'),str(ROOT/'native/kernel.c'),'-o',str(exe)]

def same_gate(b,r,k,native):
    return verdict(k,native)==b.get('build_gate')==r.get('execution_gate')

def execute_experiment(build,prior,corpus,out,scope,execute):
    need(platform.system()=='Darwin' and platform.machine()=='arm64' and os.geteuid()!=0,'non-root native Apple arm64 required')
    need(scope=='hosted-virtual' or not os.environ.get('CI'),'physical scope in CI refused')
    need(out.resolve()==out.absolute() and not out.exists(),'use new output directory')
    out.mkdir(mode=0o700)
    data={'schema':SCHEMA,'scope':scope,'placement':'NOT DEMONSTRATED','status':'started','commands':{},'modes':{}}
    def command(key,argv,timeout=30):
        q=run_command(argv,out,key,timeout);data['commands'][key]=q;return q
    code=0
    try:
        # Prior compatibility check is on the exact build and independently generated canonical corpus.
        b=binding(build);meta=json_file(build/'build.json');need(sha(ROOT/'explicit_target_probe.py')==meta['sources']['explicit_target_probe.py'],'experimental source differs from comparator build');c=canonical_corpus(corpus);r=json_file(prior)
        need(r.get('schema')=='built-native-oracle/1' and r.get('binding')==b and r.get('corpus')==c and r.get('scope')==scope and r.get('status')=='exact_available_cpu_comparators; no placement claim' and r.get('portable',{}).get('status')=='exact','prior exact comparator receipt required')
        validate_case_records(r['portable']['cases'],c,corpus)
        data.update(build_sha256=b['build_sha256'],prior_sha256=sha(prior),corpus=c,source_sha256={k:sha(ROOT/k) for k in ('native/native.c','native/kernel.c','explicit_target_probe.py')})
        q=command('kernel',KERNEL,15);k=observe(q,out/'kernel.log',parse_kernel);data['kernel']=k
        for key,flag in MODES.items():
            q=command(key,['xcrun','clang',flag,'-dM','-E','-x','c','/dev/null'],15)
            data['modes'][key]=observe(q,out/(key+'.log'),parse_compiler)
            # Current upstream clang advertises this command; installed Apple clang
            # may not. Record its own exit, not a feature denial or a prerequisite.
            command(key+'-extensions',['xcrun','clang',flag,'--print-enabled-extensions'],15)
        key,why=select(k,data['modes'],execute);data.update(selected=key,selection_reason=why)
        if key is None:
            data['status']='no_execution; compiler observations retained'
            if execute:code=2
        else:
            need(same_gate(b,r,k,data['modes']['native']),'prior, build and fresh native gates must agree')
            need(r.get('arm',{}).get('status')=='not_built','inconsistent prior ARM state')
            flag=MODES[key];exe=out/'experimental-arm'
            q=command('compile',compile_argv(flag,exe),60)
            if q['exit']!=0 or not exe.is_file() or exe.is_symlink():
                data['status']='compile_unavailable'
                code=2
            else:
                data['binary_sha256']=sha(exe);q=command('disasm',['xcrun','otool','-arch','arm64','-tvV',str(exe)],30)
                need(q['exit']==0 and (out/'disasm.log').stat().st_size<=32*1024**2,'disassembly unavailable')
                counts=opcode_census((out/'disasm.log').read_text());data['opcodes']=counts;need(all(counts.values()),'required opcodes not observed')
                need(sha(exe)==data['binary_sha256'] and binding(build)==b,'changed during inspection')
                if not execute:
                    data['status']='compiled_and_inspected_only'
                    return 0
                # A bare -march can inherit a CPU default not described by its macros.
                need(key=='native_sha3','baseline -march is a static comparison only')
                need(not os.environ.get('CI'),'no automatic execution in CI')
                q1=command('kernel-recheck',KERNEL,15);q2=command('selected-recheck',['xcrun','clang',flag,'-dM','-E','-x','c','/dev/null'],15)
                k2=observe(q1,out/'kernel-recheck.log',parse_kernel);c2=observe(q2,out/'selected-recheck.log',parse_compiler)
                data['execution_gate']={'kernel':k2,'compiler':c2};need(k2['state']==c2['state']=='supported','current gate not positive')
                q3=command('native-recheck',['xcrun','clang',MODES['native'],'-dM','-E','-x','c','/dev/null'],15)
                n2=observe(q3,out/'native-recheck.log',parse_compiler)
                data['execution_gate']['native']=n2
                need(same_gate(b,r,k2,n2) and c2==data['modes'][key],'feature evidence changed')
                need(binding(build)==b and sha(prior)==data['prior_sha256'] and canonical_corpus(corpus)==c,'preflight changed')
                rows=[];data['cases']=rows;data['status']='checking_actual_experimental_binary'
                checked_execution(exe,data['binary_sha256'],corpus,c,cases=rows);validate_case_records(rows,c,corpus)
                need(sha(exe)==data['binary_sha256'] and binding(build)==b,'source build or experimental binary changed')
                data['status']='exact_explicit_target_cpu_experiment'
    except (ValueError,KeyError,TypeError,AttributeError,OSError,json.JSONDecodeError,sp.TimeoutExpired) as e:
        rows=data.get('cases',[]);last=rows[-1] if rows else {}
        data['status']='illegal_instruction' if last.get('exit')==-signal.SIGILL else 'failed_or_unresolved'
        data['error_type']=type(e).__name__;print('Explicit CPU experiment stopped:',str(e),file=sys.stderr);code=2
    finally:
        with (out/'receipt.json').open('x') as h:json.dump(data,h,indent=2,sort_keys=True);h.write('\n')
    return code

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--build',type=Path,required=True);p.add_argument('--prior',type=Path,required=True);p.add_argument('--corpus',type=Path,required=True);p.add_argument('--out',type=Path,required=True);p.add_argument('--scope',choices=('hosted-virtual','physical-candidate'),required=True);p.add_argument('--execute',action='store_true',help='manual native+sha3 CPU cohort only (up to 13 subprocesses), never target ANE');a=p.parse_args();os.umask(0o077)
    return execute_experiment(a.build.absolute(),a.prior.absolute(),a.corpus.absolute(),a.out.absolute(),a.scope,a.execute)
if __name__=='__main__':raise SystemExit(main())
