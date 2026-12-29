import hashlib, json, pathlib, struct, sys, tempfile, unittest
from unittest.mock import patch
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"comparators"))
import sha3_macho_audit as a
import fixed_target_probe as f

WORDS=(0xce000000,0xce200000,0xce608c00,0xce800000)
def fixture(words=WORDS,flags=0x80000400,other_words=(),cpu=0x0100000c,prot=5):
    n=2 if other_words else 1
    length=a.SEGMENT.size+n*a.SECTION.size
    start=32+length
    data=struct.pack("<"+"I"*(len(words)+len(other_words)),*words,*other_words)
    vm=0x100000000
    header=a.HEADER.pack(0xfeedfacf,cpu,0,2,1,length,0,0)
    segment=a.SEGMENT.pack(0x19,length,b"__TEXT",vm,start+len(data),0,start+len(data),7,prot,n,0)
    sec=a.SECTION.pack(b"__text",b"__TEXT",vm+start,len(words)*4,start,2,0,0,flags,0,0,0)
    if other_words:
        off=start+4*len(words)
        sec+=a.SECTION.pack(b"__const",b"__TEXT",vm+off,len(other_words)*4,off,2,0,0,0,0,0,0)
    return header+segment+sec+data
class WordAudit(unittest.TestCase):
    def test_instruction_masks_and_reserved_fields(self):
        for name,mask,value in a.ENCODINGS:
            self.assertEqual(a.decode(value),name)
            self.assertEqual(a.decode(value | (~mask & 0xffffffff)),name)
        for word in (0xce008000,0xce208000,0xce608800,0xce609c00,0xd65f03c0,0):
            self.assertIsNone(a.decode(word))
    def test_no_data_section_false_positive_and_exact_site_agreement(self):
        r=a.scan(fixture(other_words=WORDS))
        self.assertEqual(r["counts"],dict.fromkeys(("eor3","bcax","rax1","xar"),1))
        s=r["sections"][0];self.assertEqual(len(r["sections"]),1)
        dis="\n".join(x["address"]+" "+x["mnemonic"]+" v0, v1, v2" for x in s["sites"])
        self.assertEqual(a.compare_primary_text(r,dis),4)
        with self.assertRaises(ValueError): a.compare_primary_text(r,dis.replace("eor3","eor"))
        with self.assertRaises(ValueError): a.compare_primary_text(r,dis+"\n"+dis)
    def test_malformed_fail_closed(self):
        raw=fixture()
        for bad in (raw[:-1],fixture(cpu=7),fixture(prot=3),fixture(words=()),raw[:36]+b"\x00"*4+raw[40:]):
            with self.subTest(length=len(bad)),self.assertRaises(ValueError):a.scan(bad)
        bad=bytearray(raw);struct.pack_into("<I",bad,32+a.SEGMENT.size+48,0)
        with self.assertRaises(ValueError):a.scan(bytes(bad))
    def test_pinned_input(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t)/"a";p.write_bytes(fixture());h=hashlib.sha256(p.read_bytes()).hexdigest()
            self.assertEqual(a.audit(p,h)["binary_sha256"],h)
            with self.assertRaises(ValueError):a.audit(p,"0"*64)
            q=p.with_name("link");q.symlink_to(p)
            with self.assertRaises(ValueError):a.audit(q,h)
class FixedStudy(unittest.TestCase):
    def test_flags_one_factor_at_a_time(self):
        groups=[f.compile_argv(flag,intrinsics,pathlib.Path("out")) for _,flag,intrinsics,_ in f.ARMS]
        self.assertEqual([x for x in groups[2] if x!="-DUSE_ARM_SHA3"],groups[1])
        self.assertEqual([x.replace("+nosha3","+sha3") for x in groups[0]],groups[1])
        with self.assertRaises(ValueError):f.compile_argv("-mcpu=native",True,pathlib.Path("out"))
    def test_non_darwin_refuses_execution(self):
        with patch.object(f.platform,"system",return_value="Linux"),patch.object(f,"run_command") as cmd:
            with self.assertRaises(ValueError):f.run(pathlib.Path("old"),pathlib.Path("new"),"hosted-virtual")
            cmd.assert_not_called()
    def test_three_arms_mocked_and_fail_closed(self):
        for fault in ("none","unsupported","negative-opcode","lost-intrinsic","wrong-disassembly"):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as t:
                root=pathlib.Path(t).resolve();build=root/"build";build.mkdir();out=root/"out"
                (build/"build.json").write_text(json.dumps({"sources":{s:f.sha(f.ROOT/s) for s in ("fixed_target_probe.py","sha3_macho_audit.py","native/native.c","native/kernel.c")}}))
                arch=b"#define __aarch64__ 1\n#define __LP64__ 1\n#define __clang__ 1\n#define __STDC__ 1\n#define __ARM_ARCH 8\n"
                def mock(argv,d,key,timeout=30):
                    if key.endswith("-macro"):
                        data=arch+(b"#define __ARM_FEATURE_SHA3 1\n" if not key.startswith("negative") and fault!="unsupported" else b"")
                    elif key=="compiler-version" or key.endswith("-driver-plan"):data=b"mock compiler diagnostics"
                    elif key.endswith("-compile"):
                        negative=key.startswith("negative")
                        words=WORDS if (not negative or fault=="negative-opcode") else (0xd65f03c0,)
                        if key.startswith("intrinsic") and fault=="lost-intrinsic":words=WORDS[:3]
                        pathlib.Path(argv[-1]).write_bytes(fixture(words));data=b""
                    else:
                        exe=pathlib.Path(argv[-1]);sites=a.scan(exe.read_bytes())["sections"][0]["sites"]
                        data="\n".join(x["address"]+" "+x["mnemonic"]+" v0, v1, v2" for x in sites).encode()
                        if not sites:data=(a.scan(exe.read_bytes())["sections"][0]["address"]+" ret\n").encode()
                        if fault=="wrong-disassembly" and not key.startswith("negative"):data=b""
                    p=d/(key+".log");p.write_bytes(data);return {"argv":argv,"exit":0,"status":"completed","bytes":len(data),"sha256":f.sha(p)}
                with patch.object(f.platform,"system",return_value="Darwin"),patch.object(f.platform,"machine",return_value="arm64"),patch.object(f.os,"geteuid",return_value=501),patch.object(f,"binding",return_value={"build_sha256":"a"*64}),patch.object(f,"run_command",side_effect=mock):
                    rc=f.run(build,out,"hosted-virtual")
                r=json.loads((out/"receipt.json").read_text())
                self.assertEqual(r["status"],"complete_static_comparison" if fault=="none" else "partial_static_comparison" if fault=="unsupported" else "failed_or_unresolved")
                self.assertEqual(rc,0 if fault in ("none","unsupported") else 2)
                self.assertEqual(r["placement"],"NOT DEMONSTRATED")
if __name__=="__main__":unittest.main()
