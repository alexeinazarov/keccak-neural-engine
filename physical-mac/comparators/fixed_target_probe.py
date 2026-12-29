"""Static three-arm CPU comparator, distinct from the native-target benchmark.

A: generic/no SHA3, portable source; B: generic/SHA3, same source;
C: generic/SHA3, explicit intrinsics. No target execution, including on Darwin.
Unsupported compiler targets are observations, not permission to substitute.
"""
import argparse
import json
import os
import platform
from pathlib import Path
import sys
from arm_feature import parse_compiler, need
from explicit_target_probe import run_command, observe
from check_built_native import binding, sha
from sha3_macho_audit import audit, compare_primary_text

ROOT=Path(__file__).resolve().parent
ARMS=(
    ("negative", "-mcpu=generic+nosha3", False, "unsupported"),
    ("auto-positive", "-mcpu=generic+sha3", False, "supported"),
    ("intrinsic-positive", "-mcpu=generic+sha3", True, "supported"),
)

def compile_argv(flag,intrinsics,exe):
    need((flag,intrinsics) in {(f,i) for _,f,i,_ in ARMS},"unqualified compiler arm")
    return ["xcrun","clang","-O3",flag,"-std=c11","-Wall","-Wextra","-Werror","-fno-lto"]+(
        ["-DUSE_ARM_SHA3"] if intrinsics else [])+[str(ROOT/"native/native.c"),str(ROOT/"native/kernel.c"),"-o",str(exe)]

def run(build,out,scope):
    need(platform.system()=="Darwin" and platform.machine()=="arm64" and os.geteuid()!=0,"non-root Darwin arm64 required")
    need(scope=="hosted-virtual" or not os.environ.get("CI"),"physical scope in CI refused")
    need(out.resolve()==out.absolute() and not out.exists(),"use new canonical output directory")
    out.mkdir(mode=0o700)
    result={"schema":"fixed-cpu-static/1","scope":scope,"placement":"NOT DEMONSTRATED","status":"started","arms":{}}
    def command(key,argv,timeout=30):
        q=run_command(argv,out,key,timeout)
        # Exact arguments retained locally only; exported summary may remove them.
        return q
    code=0
    try:
        b=binding(build)
        meta=json.loads((build/"build.json").read_text())
        sources={s:sha(ROOT/s) for s in ("fixed_target_probe.py","sha3_macho_audit.py","native/native.c","native/kernel.c")}
        need(all(meta["sources"][k]==v for k,v in sources.items()),"source mismatch")
        result.update(build_sha256=b["build_sha256"],sources=sources)
        result["compiler_version"]=command("compiler-version",["xcrun","clang","--version"],15)
        for name,flag,intrinsics,expected in ARMS:
            row={"flag":flag,"intrinsics":intrinsics,"status":"started","commands":{}}
            result["arms"][name]=row
            key=name+"-macro"
            q=command(key,["xcrun","clang",flag,"-dM","-E","-x","c","/dev/null"],15)
            row["commands"]["macro"]=q
            obs=observe(q,out/(key+".log"),parse_compiler)
            row["macro"]=obs
            if obs["state"]!=expected:
                row["status"]="target_not_qualified"
                continue
            exe=out/name
            argv=compile_argv(flag,intrinsics,exe)
            row["commands"]["driver_plan"]=command(name+"-driver-plan",argv[:2]+["-###"]+argv[2:],30)
            q=command(name+"-compile",argv,60)
            row["commands"]["compile"]=q
            if q["exit"]!=0:
                row["status"]="compile_unavailable"
                continue
            digest=sha(exe);row["binary_sha256"]=digest
            r=audit(exe,digest)
            q=command(name+"-disasm",["xcrun","otool","-arch","arm64","-tvV",str(exe)])
            row["commands"]["disasm"]=q
            dis=out/(name+"-disasm.log")
            need(q["exit"]==0 and dis.stat().st_size<=32*1024**2 and sha(dis)==q["sha256"],"unqualified disassembly")
            r["primary_text_agreement_sites"]=compare_primary_text(r,dis.read_text())
            r["otool_sha256"]=sha(dis)
            row["word_scan"]=r
            if name=="negative":need(not any(r["counts"].values()),"SHA3 detected in fixed negative arm")
            if intrinsics:need(all(r["counts"].values()),"missing explicit SHA3 instruction class")
            need(sha(exe)==digest,"binary changed")
            row["status"]="compiled_and_inspected_only"
        need(binding(build)==b,"build changed")
        result["status"]="complete_static_comparison" if all(r["status"]=="compiled_and_inspected_only" for r in result["arms"].values()) else "partial_static_comparison"
    except (ValueError,KeyError,TypeError,OSError) as exc:
        result.update(status="failed_or_unresolved",error_type=type(exc).__name__)
        print("Fixed CPU experiment stopped:",str(exc),file=sys.stderr)
        code=2
    finally:
        with (out/"receipt.json").open("x") as f:json.dump(result,f,indent=2,sort_keys=True);f.write("\n")
    return code

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--build",type=Path,required=True);p.add_argument("--out",type=Path,required=True)
    p.add_argument("--scope",choices=("hosted-virtual","physical-candidate"),required=True)
    a=p.parse_args();os.umask(0o077)
    return run(a.build.absolute(),a.out.absolute(),a.scope)
if __name__=="__main__":raise SystemExit(main())
