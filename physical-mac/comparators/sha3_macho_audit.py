"""Decode the four AArch64 FEAT_SHA3 instruction encodings in a pinned Mach-O.

Static evidence only. Section words can include embedded data. This does not
prove execution, exclude dependencies/JIT code, or identify ANE computation.
Based on Arm A64 cryptographic instruction encodings and LLVM AArch64InstrFormats.td.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct

# Fixed bits only; register and XAR immediate fields deliberately unmasked.
ENCODINGS = (
    ("eor3", 0xffe08000, 0xce000000),
    ("bcax", 0xffe08000, 0xce200000),
    ("rax1", 0xffe0fc00, 0xce608c00),
    ("xar", 0xffe00000, 0xce800000),
)
HEADER = struct.Struct("<8I")
SEGMENT = struct.Struct("<II16sQQQQiiII")
SECTION = struct.Struct("<16s16sQQIIIIIIII")
MAX_FILE = 64 * 1024**2

def need(ok, msg):
    if not ok:
        raise ValueError(msg)

def decode(word):
    return next((name for name, mask, value in ENCODINGS if word & mask == value), None)

def scan(raw):
    need(HEADER.size <= len(raw) <= MAX_FILE, "invalid file length")
    magic, cpu, subtype, filetype, ncmd, size, _, _ = HEADER.unpack_from(raw)
    need((magic,cpu,filetype)==(0xfeedfacf,0x0100000c,2) and subtype & 0x00ffffff in (0,1,2), "need thin ARM64 Mach-O executable")
    end = HEADER.size + size
    need(0 < ncmd <= 65536 and end <= len(raw), "invalid load command table")
    pos = HEADER.size
    sections=[]; ranges=[]; vranges=[]; names=set(); text_count=0
    for _ in range(ncmd):
        need(pos+8 <= end, "truncated load command")
        cmd, length = struct.unpack_from("<II", raw, pos)
        need(length >= 8 and length % 8 == 0 and pos+length <= end, "invalid load command size")
        if cmd == 0x19:
            need(length >= SEGMENT.size, "truncated segment")
            _,_,seg,vm,vsz,off,filesz,_,prot,nsect,_ = SEGMENT.unpack_from(raw,pos)
            need(length==SEGMENT.size+nsect*SECTION.size and off+filesz<=len(raw), "invalid segment extent")
            for i in range(nsect):
                name,sseg,addr,sz,fo,_,_,_,flags,_,_,_ = SECTION.unpack_from(raw,pos+SEGMENT.size+i*SECTION.size)
                need(sseg==seg, "section segment identity mismatch")
                is_text = seg.rstrip(b"\0")==b"__TEXT" and name.rstrip(b"\0")==b"__text"
                if not (is_text or flags & 0x80000400):
                    continue
                need(prot&4 and flags&0xff in (0,8) and sz>0 and sz%4==0 and addr%4==0 and fo%4==0, "invalid executable instruction section")
                need(end<=fo and off<=fo and fo+sz<=off+filesz and vm<=addr and addr+sz<=vm+vsz and addr+sz<=2**64, "invalid code extent")
                key=(seg,name)
                need(key not in names and all(fo+sz<=lo or fo>=hi for lo,hi in ranges) and all(addr+sz<=lo or addr>=hi for lo,hi in vranges), "overlapping or duplicate code section")
                names.add(key);ranges.append((fo,fo+sz));vranges.append((addr,addr+sz));text_count+=is_text
                sites=[]
                for j,(word,) in enumerate(struct.iter_unpack("<I",raw[fo:fo+sz])):
                    op=decode(word)
                    if op:
                        sites.append({"address":f"{addr+4*j:016x}","word":f"{word:08x}","mnemonic":op})
                sections.append({"segment":seg.rstrip(b"\0").decode("ascii"),"section":name.rstrip(b"\0").decode("ascii"),"address":f"{addr:016x}","bytes":sz,"sites":sites})
        pos += length
    need(pos==end and text_count==1, "missing or ambiguous primary text section")
    counts={n:0 for n,_,_ in ENCODINGS}
    for sec in sections:
        for site in sec["sites"]: counts[site["mnemonic"]]+=1
    return {"schema":"arm64-sha3-word-scan/1","scope":"static instruction-marked sections; no execution claim","binary_sha256":hashlib.sha256(raw).hexdigest(),"counts":counts,"sections":sections}

def audit(path, expected):
    need(re.fullmatch(r"[a-f0-9]{64}",expected) and path.is_file() and not path.is_symlink() and path.stat().st_size<=MAX_FILE, "unsafe binary input")
    raw=path.read_bytes()
    need(hashlib.sha256(raw).hexdigest()==expected, "binary digest mismatch")
    return scan(raw)

def text_sites(text):
    sites={}
    for line in text.splitlines():
        m=re.match(r"^\s*(?:0x)?([0-9a-fA-F]{8,16})\s+(?:[0-9a-fA-F]{8}\s+)?(eor3|bcax|rax1|xar)\b",line,re.I)
        if m:
            addr=int(m[1],16)
            need(addr not in sites, "ambiguous disassembly site")
            sites[addr]=m[2].lower()
    return sites

def compare_primary_text(receipt,text):
    primary=next(s for s in receipt["sections"] if (s["segment"],s["section"])==("__TEXT","__text"))
    start=int(primary["address"],16); end=start+primary["bytes"]
    actual={int(s["address"],16):s["mnemonic"] for s in primary["sites"]}
    # A missing/truncated non-code listing is not independent confirmation of zero.
    seen=set()
    for line in text.splitlines():
        m=re.match(r"^\s*(?:0x)?([0-9a-fA-F]{8,16})\s+(?:[0-9a-fA-F]{8}\s+)?([a-zA-Z][a-zA-Z0-9_.]*)\b",line)
        if m and start<=int(m[1],16)<end: seen.add(int(m[1],16))
    need(start in seen and end-4 in seen,"primary text boundaries missing from disassembly")
    other={a:m for a,m in text_sites(text).items() if start<=a<end}
    need(actual==other,"raw-word and disassembler SHA3 site disagreement")
    return len(actual)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("binary",type=Path);p.add_argument("sha256")
    p.add_argument("output",type=Path);p.add_argument("--otool-text",type=Path)
    a=p.parse_args()
    receipt=audit(a.binary,a.sha256)
    if a.otool_text:
        need(a.otool_text.is_file() and not a.otool_text.is_symlink() and a.otool_text.stat().st_size<=32*1024**2,"unsafe disassembly")
        raw=a.otool_text.read_bytes()
        receipt["otool_sha256"]=hashlib.sha256(raw).hexdigest()
        receipt["primary_text_agreement_sites"]=compare_primary_text(receipt,raw.decode())
    with a.output.open("x") as f: json.dump(receipt,f,indent=2,sort_keys=True);f.write("\n")
if __name__=="__main__":main()
