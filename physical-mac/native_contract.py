"""Generate and run a synthetic Swift contract from the exact current sources.
No Instruments recording, app launch, ML model loading, or GPU dispatch. Only
fixed status categories, source digests and compiler source locations leave the
private temporary build directory.
"""
from pathlib import Path
import argparse
import hashlib
import json
import os
import platform
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent
SOURCES = ("MacControl.swift", "runtime/mac/Probe.swift", "known.metal")
STAGES = ("GENERATE", "APP_TYPECHECK", "HELPER_TYPECHECK", "METAL_COMPILE",
          "METAL_LINK", "FIXTURE_COMPILE", "FIXTURE_RUN")
SUCCESS = b"PASS synthetic structure only\n"


def fragment(source, start, end):
    if source.count(start) != 1 or source.count(end) != 1:
        raise ValueError("unrecognized source boundaries")
    return source[source.index(start):source.index(end, source.index(start))]


def harness(app, helper):
    f = lambda a, b: fragment(app, a, b)
    g = lambda a, b: fragment(helper, a, b)
    # Use the actual implementation of the parser, selector, admission budget,
    # receipt checks and filesystem checkpoint. Only tool invocation, disk
    # admission and cancellation are local stand-ins in the export fixture.
    return ("import Foundation\nimport CryptoKit\nimport Darwin\n"
            "typealias Obj = [String:Any]\nlet fm=FileManager.default\n"
            + f("enum Stop: Error", "func uniqueOutput(")
            + f("final class Tables:", "final class Cancellation:")
            + f("func profileKey(", "func devices(")
            + f("final class XMLScreen:", "// Supplementary measurements run after the workload.")
            + g("enum Issue: Error", "let args = CommandLine.arguments")
            + g("struct RunTicket {", "// In the paired diagnostic only.")
            + g("func deltaCPU(", "func knownControl(")
            + DOUBLES + FIXTURES)


DOUBLES = r'''
struct LocalCancellation {func check() throws {}}
let cancellation=LocalCancellation()
func profile()->Obj{return [:]}
func freeSpace(_ d:URL) throws {}
var sampleMessages=Set<String>()
var fixtureMode="clean"
var exported=0
let plainTags=["id":"11111111111111111111111111111111",
    "cpu":"22222222222222222222222222222222","ne":"33333333333333333333333333333333",
    "gpu":"44444444444444444444444444444444"]
let recordTags=["id":"55555555555555555555555555555555",
    "cpu":"66666666666666666666666666666666","ne":"77777777777777777777777777777777",
    "gpu":"88888888888888888888888888888888"]
let session=String(repeating:"9",count:32)
func tool(_ exe:URL,_ args:[String],_ log:URL,_ seconds:Int) throws {
    // All trace bytes in this fixture are synthetic. Do not execute exe.
    guard let name=args.last,seconds>=1 else {throw Stop.invalid}
    let path=URL(fileURLWithPath:name)
    let xml:String
    if args.contains("--toc") {
        let extra=fixtureMode=="extra" || fixtureMode=="split" ? "<table schema=\"os-signpost-arg\"/>" : ""
        let skipped=fixtureMode.hasPrefix("position") ? "<table schema=\"omitted\"/>" : ""
        xml="<trace-toc><run number=\"1\"><data>"+skipped+"<table schema=\"os-signpost\"/><table schema=\"coreml-os-signpost\"/>"+extra+"</data></run></trace-toc>"
    } else {
        guard let i=args.firstIndex(of:"--xpath") else {throw Stop.invalid}
        exported+=1
        let selector=args[i+1].replacingOccurrences(of:"\"",with:"&quot;")
        let sorted=sampleMessages.sorted()
        var values=[String]()
        let core=selector.contains("coreml-os-signpost")
        if core {
            if fixtureMode != "emptyCore" {values=[fixtureMode=="staleLabel" ? plainTags["cpu"]! : recordTags["cpu"]!]}
            if fixtureMode=="interrupted" {throw Stop.cancelled}
        } else if selector.contains("os-signpost-arg") {
            if fixtureMode=="split" {values=Array(sorted.dropFirst(8))}
        } else {
            values=fixtureMode=="split" ? Array(sorted.prefix(8)):sorted
        }
        let rows=values.map{"<row><message>"+$0+"</message></row>"}.joined()
        let echo=fixtureMode=="missingEcho" && core ? "" : " xpath=\""+selector+"\""
        if fixtureMode.hasPrefix("position") {
            let n=core ? 3 : (fixtureMode=="positionShift" ? 1:2)
            let path="//trace-toc[1]/run[1]/data[1]/table[\(n)]"
            let name=core && fixtureMode != "positionForeign" ? "coreml-os-signpost":"os-signpost"
            var declaration="<schema name=\""+name+"\"/>"
            if core && fixtureMode=="positionMissing" {declaration=""}
            if core && fixtureMode=="positionDuplicate" {declaration+=declaration}
            var body=(core && fixtureMode=="positionBlank") ? "<row/>":rows
            if core && fixtureMode=="positionOpaque" {body="<row><string ref=\"1\"/></row>"}
            if !core && fixtureMode=="positionOK" {body+="<row><string ref=\"1\"/></row>"}
            xml="<trace-query-result><node xpath=\""+path+"\">"+declaration+body+"</node></trace-query-result>"
        } else {xml="<node"+echo+">"+rows+"</node>"}
    }
    try Data(xml.utf8).write(to:path,options:.withoutOverwriting)
}
'''


FIXTURES = r'''
func checkpointTest(_ root:URL) throws {
    let dir=root.appendingPathComponent("checkpoint")
    try folder(dir)
    var stage="START"
    try checkpoint(dir,"XML_BIND",&stage,["ordinal":1])
    try checkpoint(dir,"XML_BIND",&stage,["ordinal":2])
    let names=try fm.contentsOfDirectory(atPath:dir.path)
    try require(Set(names)==Set(["private-progress.json","profile-XML_BIND-t1.json","profile-XML_BIND-t2.json"]))
    var stopped=false
    do {try checkpoint(dir,"XML_BIND",&stage,["ordinal":2])}
    catch {stopped=(error as NSError).domain==NSCocoaErrorDomain && (error as NSError).code==CocoaError.Code.fileWriteFileExists.rawValue}
    try require(stopped)
}
func receiptFixture()->Obj {
    var o:Obj=["capture":String(repeating:"d",count:32),"producer_pid":12,
               "producer_first_uptime_ns":UInt64(1),"producer_last_uptime_ns":UInt64(99999),
               "schema":"paired-calibration/1"]
    var ctrls=[String:[Obj]](),i=0
    for (m,k) in [("cpu","a"),("gpu","b"),("predict","d")] {
        var rows=[Obj]()
        for n in 0..<(m=="predict" ? 32:2) {
            i+=1
            let a=UInt64(i*100)
            let z=a+20
            let before:Obj=["lo":a-3,"hi":a-1,"cpu":a,"wall":a+10000]
            let after:Obj=["lo":z+1,"hi":z+3,"cpu":z,"wall":z+10004]
            let row:Obj=["iteration":n,"token":String(repeating:k,count:32),"signpost_id":String(i),
                "enabled":true,"enabled_end":true,"outer_begin":a,"outer_end":z,"start_ns":a+1,
                "end_ns":z-1,"before":before,"after":after]
            rows.append(row)
        }
        if m=="predict"{o["calls"]=rows}else{ctrls[m]=rows}
    }
    o["controls"]=ctrls
    return o
}
func screen(_ body:String,_ wanted:Set<String>,_ x:String="ok")->Bool {
    let v=XMLScreen("ok",wanted)
    let p=XMLParser(data:Data(("<node xpath=\""+x+"\">"+body+"</node>").utf8))
    p.delegate=v;p.shouldResolveExternalEntities=false
    guard p.parse(),p.parserError==nil,v.complete,v.echo,v.ambiguous==0 else {return false}
    let texts=v.loc.compactMap{$0["literal"] as? String}
    return texts.count==wanted.count && Set(texts)==wanted
}
func fixtureExport(_ root:URL,_ mode:String,_ expectedStage:String) throws {
    fixtureMode=mode;exported=0
    let d=root.appendingPathComponent(mode)
    try folder(d)
    let w=d.appendingPathComponent("work")
    try folder(w)
    try save(w.appendingPathComponent("order.json"),["passes":["plain":plainTags,"record":recordTags]])
    var stage="FIRST"
    var failed=false
    do {try exportTables(d,d,d,&stage,sampleMessages)}
    catch {failed=true}
    let good = mode=="clean" || mode=="extra" || mode=="positionOK"
    try require(good != failed && stage==expectedStage)
    if mode=="interrupted" {
        let index=try object(d.appendingPathComponent("tables.json"))
        guard let rows=index["tables"] as? [Obj] else {throw Stop.invalid}
        try require(rows.first?["status"] as? String=="exported" && rows.last?["status"] as? String=="planned")
        return
    }
    let report=try object(d.appendingPathComponent("private-xml-screen.json"))
    try require(report["placement"] as? String=="UNRESOLVED")
    if mode=="split" {
        try require(report["marker_tables_with_literals"] as? Int==2)
        try require(report["missing_literals"] as? Int==0 && report["duplicate_literals"] as? Int==0)
    }
    if mode=="missingEcho" {try require(report["selector_gap"] as? Bool==true)}
    if mode=="emptyCore" {try require(report["coreml_rows"] as? Int==0)}
    if mode=="staleLabel" {try require(report["distinct_plain_model_labels"] as? Int==1)}
    if good {
        try require(report["marker_tables_with_literals"] as? Int==1)
        let count=mode=="extra" ? 3:2
        try require(exported==count)
        for i in 1...count {
            let ordinal=mode=="positionOK" ? i+1:i
            let item=d.appendingPathComponent("profile-XML_BIND-t"+String(ordinal)+".json")
            try require(fm.fileExists(atPath:item.path))
        }
    }
}
func runFixture(_ root:URL) throws {
    try checkpointTest(root)
    let cases:[(Double?,Double,Int,String)]=[
        (nil,1,40,"PER_TABLE"),(nil,100,40,"GLOBAL"),(nil,139,1,"GLOBAL"),
        (nil,139.25,0,"GLOBAL"),(80,51,29,"OPTIONAL"),(80,79.25,0,"OPTIONAL"),
        (150,139,1,"GLOBAL"),(140,139,1,"GLOBAL_AND_OPTIONAL")]
    for (aux,t,n,c) in cases {
        let x=ExportAllowance(start:0,optionalUntil:aux,at:t)
        try require(x.limit==n && x.cap==c)
    }
    let doc=receiptFixture()
    let wanted=try validatedMessages(doc)
    try require(wanted.count==72)
    let vals=wanted.sorted()
    let fields=vals.map{"<message>"+$0+"</message>"}
    let rows=fields.map{"<row>"+$0+"</row>"}
    let ok=rows.joined()
    try require(screen(ok,wanted))
    let clash="<row><message fmt=\""+vals[1]+"\">"+vals[0]+"</message></row>"+rows.dropFirst().joined()
    try require(!screen(clash,wanted))
    try require(screen(rows.reversed().joined(),wanted)) // counts only
    try require(!screen(rows.dropLast().joined(),wanted))
    try require(!screen(ok+rows[0],wanted))
    try require(!screen("<row>"+fields.joined()+"</row>",wanted))
    try require(!screen("<meta>"+vals.joined(separator:" ")+"</meta>",wanted))
    try require(!screen(ok,wanted,"wrong"))
    for field in ["enabled_end","token","before","signpost_id","end_ns"] {
        var m=doc
        var c=m["calls"] as! [Obj]
        c[3].removeValue(forKey:field)
        m["calls"]=c
        try require((try? validatedMessages(m))==nil)
    }
    // Real exportTables uses the real checkpoint and XML parser for each mocked
    // table, including the second and third successful exports.
    sampleMessages=wanted
    for (m,s) in [("clean","COREML_ROWS"),("extra","COREML_ROWS"),
        ("split","MARKER_PROVENANCE"),("missingEcho","XML_SELECTOR"),
        ("staleLabel","MARKER_PROVENANCE"),("emptyCore","COREML_ROWS"),
        ("positionOK","COREML_ROWS"),("positionShift","TABLE_COVERAGE"),
        ("positionForeign","TABLE_COVERAGE"),("positionMissing","TABLE_COVERAGE"),
        ("positionDuplicate","TABLE_COVERAGE"),("positionBlank","TABLE_COVERAGE"),
        ("positionOpaque","COREML_ROWS"),
        ("interrupted","TABLE_EXPORT")] {
        try fixtureExport(root,m,s)
    }
    let ticket:Obj=["telemetry":"private-control/3","session":session,
        "passes":["plain":plainTags,"record":recordTags]]
    let a=try RunTicket(ticket,false),b=try RunTicket(ticket,true)
    try require(a?.cpuTag==plainTags["cpu"] && b?.cpuTag==recordTags["cpu"])
    var broken=ticket
    broken["session"]=recordTags["id"]
    var rejected=false
    do {_=try RunTicket(broken,true)} catch {rejected=true}
    try require(rejected)
    let ordinaryKeys=Set(["iteration","start_ns","end_ns","exact","route"])
    let ordinary=controlRow("gpu",2,100,200,false,110,190,"test",(1.0,2.0),(1.2,1.8))
    try require(Set(ordinary.keys)==ordinaryKeys)
    try require(ordinary["route"] as? String=="gpu" && ordinary["exact"] as? Bool==true)
    let extended=controlRow("gpu",2,100,200,true,110,190,"test",(1.0,2.0),(1.2,1.8))
    try require(Set(extended.keys)==ordinaryKeys.union(["completed","commit_before_ns","wait_return_ns",
        "command_label","schedule_cpu_start_host_s","schedule_cpu_end_host_s","gpu_start_host_s","gpu_end_host_s"]))
    try require(extended["command_label"] as? String=="test-2" && extended["completed"] as? Bool==true
        && extended["commit_before_ns"] as? UInt64==110 && extended["wait_return_ns"] as? UInt64==190)
    let noCounters=controlRow("gpu",2,100,200,true,110,190,nil,nil,nil)
    try require(Set(noCounters.keys)==ordinaryKeys.union(["completed","commit_before_ns","wait_return_ns"]))
    let cpuControl=controlRow("cpu",2,100,200,true,110,190,"test",(1.0,2.0),(1.2,1.8))
    try require(Set(cpuControl.keys)==ordinaryKeys)
    let cpu=deltaCPU(["lo":1,"hi":3,"process":5,"thread":2],["lo":7,"hi":9,"process":8,"thread":4])
    try require(cpu["status"] as? String=="SAMPLED" && cpu["process_ns"] as? UInt64==3 &&
        cpu["thread_ns"] as? UInt64==2 && cpu["elapsed_lower_ns"] as? UInt64==4 &&
        cpu["elapsed_upper_ns"] as? UInt64==8)
    try require(deltaCPU(["lo":1,"hi":3,"process":5,"thread":2],
        ["lo":2,"hi":9,"process":8,"thread":4])["status"] as? String=="UNKNOWN")
}
do {
    guard CommandLine.arguments.count==2 else {throw Stop.invalid}
    try runFixture(URL(fileURLWithPath:CommandLine.arguments[1]))
    print("PASS synthetic structure only")
} catch {
    // No raw exception or path on the diagnostic channel.
    if let stop=error as? Stop {print("FAIL "+String(describing:stop))}
    else {print("FAIL IO_OR_FORMAT")}
    exit(2)
}
'''


def compiler_locations(log):
    """Bounded fixed metadata; no compiler messages, source snippets or paths."""
    pattern = re.compile(rb"(?:^|/)(MacControl\.swift|Probe\.swift|known\.metal|main\.swift):(\d{1,6}):(\d{1,6}):\s*(error|warning):")
    result = []
    with log.open("rb") as f:
        for line in f:
            match = pattern.search(line)
            if match:
                file, row, column, kind = match.groups()
                value = dict(file=file.decode(), line=int(row), column=int(column), kind=kind.decode())
                if value not in result:
                    result.append(value)
                    if len(result) == 16:
                        break
    return result


def native(root, receipt):
    if platform.system() != "Darwin" or platform.machine() != "arm64":
        raise ValueError("native Apple Silicon Mac required")
    if receipt.exists() or receipt.is_symlink() or not receipt.parent.is_dir():
        raise ValueError("fresh receipt outside the build required")
    data = dict(schema="native-contract/1", scope="SYNTHETIC_STRUCTURE_ONLY",
                placement="UNRESOLVED", hardware_calls=0, status="INCOMPLETE",
                source_sha256={s:hashlib.sha256((root/s).read_bytes()).hexdigest() for s in SOURCES},
                stages=[])
    def save():
        tmp = receipt.with_suffix(".next")
        with tmp.open("w") as f:
            json.dump(data, f, sort_keys=True, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, receipt)
    def stage(name):
        item = dict(stage=name, status="RUNNING")
        data["stages"].append(item)
        save()
        return item
    os.umask(0o077)
    save()
    with tempfile.TemporaryDirectory(prefix="native-contract-") as work:
        d=Path(work)
        item=stage("GENERATE")
        try:
            src = harness(*( (root/s).read_text() for s in SOURCES[:2]))
            if any(raw in src for raw in ("import CoreML", "import AppKit", "Process()", "/usr/bin/")):
                raise ValueError("unexpected external boundary")
            (d/"main.swift").write_text(src)
            data["fixture_sha256"]=hashlib.sha256(src.encode()).hexdigest()
        except (OSError,ValueError):
            item["status"]="FAILED";data["status"]="STOPPED";save();return 2
        item["status"]="PASS";save()
        swift=["/usr/bin/xcrun","--sdk","macosx","swiftc","-swift-version","5","-target","arm64-apple-macos15.0"]
        metal=["/usr/bin/xcrun","--sdk","macosx"]
        calls=[
            ("APP_TYPECHECK",swift+["-typecheck",str(root/"MacControl.swift")],120),
            ("HELPER_TYPECHECK",swift+["-typecheck",str(root/"runtime/mac/Probe.swift")],120),
            ("METAL_COMPILE",metal+["metal","-c",str(root/"known.metal"),"-o","known.air"],90),
            ("METAL_LINK",metal+["metallib","known.air","-o","known.metallib"],90),
            ("FIXTURE_COMPILE",swift+["main.swift","-o","fixture"],120),
            ("FIXTURE_RUN",[str(d/"fixture"),str(d)],30),
        ]
        for name,command,limit in calls:
            item=stage(name)
            log=d/(name+".log")
            try:
                with log.open("xb") as f:
                    r=subprocess.run(command,cwd=d,stdout=f,stderr=subprocess.STDOUT,
                                     timeout=limit,check=False)
                item["exit"]=r.returncode
                item["status"]="PASS" if r.returncode==0 else "FAILED"
                if name=="FIXTURE_RUN" and log.read_bytes()!=SUCCESS:
                    item["status"]="FAILED"
                if name=="METAL_LINK" and not (d/"known.metallib").stat().st_size:
                    item["status"]="FAILED"
                if item["status"]!="PASS":
                    item["source_locations"]=compiler_locations(log)
            except subprocess.TimeoutExpired:
                item["status"]="TIMEOUT"
            except OSError:
                item["status"]="IO_OR_SPAWN_FAILURE"
            if item["status"]!="PASS":
                data["status"]="STOPPED";save();return 2
            save()
    data["status"]="PASS";save()
    return 0


if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    mode=p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--emit",action="store_true",help="emit generated source only")
    mode.add_argument("--native",type=Path,metavar="RECEIPT",help="native development-host synthetic checks")
    args=p.parse_args()
    if args.emit:
        print(harness(*((ROOT/s).read_text() for s in SOURCES[:2])),end="")
    else:
        raise SystemExit(native(ROOT,args.native.resolve()))
