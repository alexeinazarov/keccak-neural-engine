// Local, control-only app. Never a source of placement verdicts or authorization.
import AppKit
import Foundation
import CryptoKit
import Darwin

typealias Obj = [String: Any]
let fm = FileManager.default
let recordingBuild = Bundle.main.url(forResource:"combined",withExtension:"tracetemplate") != nil
enum Stop: Error { case input, hardware, approval, blocked, operation, timeout, invalid, observer, storage }
func require(_ v: Bool, _ why: Stop = .invalid) throws { if !v { throw why } }
func hex(_ u: URL) throws -> String {
    var hash=SHA256()
    let h=try FileHandle(forReadingFrom:u)
    defer { try? h.close() }
    while let data=try h.read(upToCount:1048576), !data.isEmpty { hash.update(data:data) }
    return hash.finalize().map { String(format:"%02x",$0) }.joined()
}
func object(_ u: URL) throws -> Obj {
    guard let o=try JSONSerialization.jsonObject(with:Data(contentsOf:u)) as? Obj else { throw Stop.invalid }
    return o
}
func save(_ u:URL, _ o:Any) throws {
    let b=try JSONSerialization.data(withJSONObject:o,options:[.sortedKeys,.prettyPrinted])
    try b.write(to:u,options:.withoutOverwriting)
}
func folder(_ u:URL) throws {
    try fm.createDirectory(at:u,withIntermediateDirectories:false,attributes:[.posixPermissions:0o700])
}
func uniqueOutput(_ u:URL) throws -> FileHandle {
    let fd=Darwin.open(u.path,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0o600)
    guard fd >= 0 else { throw Stop.storage }
    return FileHandle(fileDescriptor:fd,closeOnDealloc:true)
}
func inventory(_ root:URL) throws -> [String:String] {
    var answer=[String:String]()
    let keys:[URLResourceKey]=[.isSymbolicLinkKey,.isRegularFileKey,.isDirectoryKey]
    for f in try fm.contentsOfDirectory(at:root,includingPropertiesForKeys:keys) {
        let v=try f.resourceValues(forKeys:Set(keys))
        try require(v.isSymbolicLink != true)
        if v.isDirectory == true {
            for (p,h) in try inventory(f) { answer[f.lastPathComponent+"/"+p]=h }
        } else {
            try require(v.isRegularFile == true)
            answer[f.lastPathComponent]=try hex(f)
        }
    }
    return answer
}
func freeSpace(_ d:URL) throws {
    let info=try fm.attributesOfFileSystem(forPath:d.path)
    guard let n=info[.systemFreeSize] as? NSNumber, n.uint64Value>2_147_483_648 else { throw Stop.storage }
}
func tool(_ exe:URL,_ args:[String],_ log:URL,_ seconds:Int) throws {
    let proc=Process(),handle=try uniqueOutput(log)
    defer {try? handle.close()}
    proc.executableURL=exe;proc.arguments=args;proc.standardOutput=handle;proc.standardError=handle
    proc.standardInput=FileHandle.nullDevice
    let done=DispatchSemaphore(value:0)
    proc.terminationHandler={ _ in done.signal() }
    try proc.run()
    if done.wait(timeout:.now() + .seconds(seconds)) == .timedOut {
        if proc.isRunning {proc.interrupt()}
        if done.wait(timeout:.now() + .seconds(4)) == .timedOut && proc.isRunning {proc.terminate()}
        throw Stop.timeout
    }
    try require(proc.terminationStatus==0,.operation)
}
func profile() -> Obj {
    let p=ProcessInfo.processInfo
    return ["uptime_s":p.systemUptime,"system":p.operatingSystemVersionString,
            "logical":p.processorCount,"active":p.activeProcessorCount,
            "thermal":p.thermalState.rawValue,"low_power":p.isLowPowerModeEnabled,
            "memory_bytes":p.physicalMemory]
}
func observe(_ dir:URL) throws -> (Process,FileHandle,FileHandle) {
    let p=Process(),o=try uniqueOutput(dir.appendingPathComponent("observer.ndjson"))
    let e=try uniqueOutput(dir.appendingPathComponent("observer.stderr"))
    p.executableURL=URL(fileURLWithPath:"/usr/bin/log")
    p.arguments=["stream","--signpost","--style","ndjson","--predicate",
                 "subsystem == \"org.keccak.study\" AND category == \"Permutation\""]
    p.standardInput=FileHandle.nullDevice;p.standardOutput=o;p.standardError=e
    try p.run()
    return (p,o,e)
}
func token() -> String { UUID().uuidString.replacingOccurrences(of:"-",with:"").lowercased() }
func readLines(_ path:URL) throws -> [Obj] {
    let meta=try fm.attributesOfItem(atPath:path.path)
    try require(((meta[.size] as? NSNumber)?.intValue ?? Int.max) < 64*1024*1024,.storage)
    return try String(contentsOf:path,encoding:.utf8).split(separator:"\n").compactMap {
        guard let d=$0.data(using:.utf8),let r=(try? JSONSerialization.jsonObject(with:d)) as? Obj,
              r["subsystem"] as? String=="org.keccak.study",r["category"] as? String=="Permutation" else {return nil}
        return r
    }
}
func checkMarkers(_ lines:[Obj],_ t:String,_ kind:String,_ count:Int,_ pid:Int?=nil) -> Bool {
    var actual=[String]()
    let expected=(0..<count).flatMap { i in ["B","E"].map { "v2 cap=\(t) call=\(i) mode=\(kind) phase=\($0)" } }
    let name=kind=="ping" ? "Ready" : (kind=="predict" ? "Prediction" : "KnownControl")
    for item in lines {
        guard let msg=item["eventMessage"] as? String,msg.hasPrefix("v2 cap="+t+" ") else {continue}
        if item["signpostName"] as? String != name || item["eventType"] as? String != "signpostEvent" {return false}
        if let n=pid, item["processID"] as? Int != n {return false}
        actual.append(msg)
    }
    return actual==expected
}
func ping(_ dir:URL,_ probe:URL,_ stage:String,_ observer:Process) throws -> String {
    try require(observer.isRunning,.observer)
    let t=token()
    try tool(probe,["--signpost-ping",t],dir.appendingPathComponent(stage+".txt"),6)
    for _ in 0..<20 {
        Thread.sleep(forTimeInterval:0.1)
        if checkMarkers(try readLines(dir.appendingPathComponent("observer.ndjson")),t,"ping",1) {return t}
    }
    throw Stop.observer
}
final class Tables: NSObject, XMLParserDelegate {
    var current:String?
    var list=[(String,String)]()
    func parser(_ parser:XMLParser,didStartElement tag:String,namespaceURI:String?,
                qualifiedName:String?,attributes attrs:[String:String]) {
        if tag=="run" {current=attrs["number"]}
        if tag=="table", let run=current, let type=attrs["schema"] {list.append((run,type))}
    }
    func parser(_ parser:XMLParser,didEndElement tag:String,namespaceURI:String?,qualifiedName:String?) {
        if tag=="run" {current=nil}
    }
}
func exportTables(_ d:URL,_ trace:URL,_ xcrun:URL) throws {
    let toc=d.appendingPathComponent("toc.xml")
    let base=["xctrace","export","--input",trace.path]
    try tool(xcrun,base+["--toc","--output",toc.path],d.appendingPathComponent("toc.log"),40)
    let tables=Tables()
    guard let xml=XMLParser(contentsOf:toc) else { throw Stop.invalid }
    xml.shouldResolveExternalEntities=false;xml.delegate=tables
    try require(xml.parse() && !tables.list.isEmpty)
    var counts=[String:Int](),rows=[Obj]()
    let until=ProcessInfo.processInfo.systemUptime+180
    for (i,pair) in tables.list.enumerated() {
        let (rid,name)=pair
        let key=rid+"/"+name
        counts[key,default:0]+=1
        let pos=counts[key]!
        var item:Obj=["ordinal":i,"instance":pos,"schema":name,"run":rid,"status":"outside_filter"]
        if ["signpost","coreml","core-ml","metal","neural","ane-","gpu","process","cpu","compute","loss","lost","time-profile","request","segment","partition","operation","memory","energy","power","drop","thread"].contains(where:{name.lowercased().contains($0)}) {
            try require(rid.range(of:"^[0-9]+$",options:.regularExpression) != nil &&
                        name.range(of:"^[a-zA-Z0-9._-]+$",options:.regularExpression) != nil)
            try freeSpace(d)
            try require(ProcessInfo.processInfo.systemUptime<until,.timeout)
            let xpath="/trace-toc/run[@number=\"\(rid)\"]/data/table[@schema=\"\(name)\"][\(pos)]"
            let path=d.appendingPathComponent("table-\(i).xml")
            try tool(xcrun,base+["--xpath",xpath,"--output",path.path],d.appendingPathComponent("table-\(i).log"),35)
            item["status"]="exported";item["sha256"]=try hex(path);item["xpath"]=xpath
        }
        rows.append(item)
    }
    try save(d.appendingPathComponent("tables.json"),rows)
}
func measurement(_ d:URL, _ test:Bool, _ stage:inout String) throws {
    let traceRequested = recordingBuild && !test
    guard let res=Bundle.main.resourceURL,let helpers=Bundle.main.executableURL?.deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("Helpers") else {throw Stop.input}
    let src=res.appendingPathComponent("inputs"),probe=helpers.appendingPathComponent("probe")
    let meta=try object(res.appendingPathComponent("manifest.json"))
    let probeHash=try hex(probe),sourceFiles=try inventory(src)
    try require(meta["probe"] as? String==probeHash && meta["files"] as? [String:String]==sourceFiles)
    try require(geteuid() != 0,.hardware)
    let dir=d.appendingPathComponent("work")
    try fm.copyItem(at:src,to:dir)
    let input=try inventory(dir)
    try require(input==sourceFiles)
    let receipt=d.appendingPathComponent("calls.json")
    let mode=test ? "predict" : "paired"
    let xcrun=URL(fileURLWithPath:"/usr/bin/xcrun")
    if !test {
        stage="HOST"
        try require(meta["link_observed"] as? Bool == true,.hardware)
        let check=d.appendingPathComponent("virtual.txt")
        try tool(URL(fileURLWithPath:"/usr/sbin/sysctl"),["-n","kern.hv_vmm_present"],check,5)
        let vm=try String(contentsOf:check,encoding:.utf8).trimmingCharacters(in:.whitespacesAndNewlines)
        try require(vm=="0" && ProcessInfo.processInfo.environment["CI"]==nil,.hardware)
        try require(ProcessInfo.processInfo.thermalState == .nominal && !ProcessInfo.processInfo.isLowPowerModeEnabled,.hardware)
        try tool(URL(fileURLWithPath:"/usr/sbin/sysctl"),["hw.model","machdep.cpu.brand_string","hw.logicalcpu","hw.memsize"],d.appendingPathComponent("host.txt"),5)
        try tool(URL(fileURLWithPath:"/usr/bin/pmset"),["-g","batt"],d.appendingPathComponent("power.txt"),5)
        let power=try String(contentsOf:d.appendingPathComponent("power.txt"),encoding:.utf8)
        try require(power.contains("AC Power"),.hardware)
    }
    let first=(0..<8).map { _ in Int.random(in:0...1) }
    let order=first+first.map {1-$0}
    let orderFile=dir.appendingPathComponent("order.json")
    try save(orderFile,["cpu_first":order])
    let orderHash=try hex(orderFile)
    try save(d.appendingPathComponent("commitment.json"),["order":orderHash,"probe":probeHash,"source":meta["source"] as? String ?? "unknown"])
    let cmd=[mode,dir.path,receipt.path,traceRequested ? "trace" : "plain",test ? "8" : "32"]
    try save(d.appendingPathComponent("before.json"),profile())
    if !traceRequested {
        stage=test ? "CPU_PACKAGE_CHECK" : "PLAIN_CONTROLS"
        try tool(probe,cmd,d.appendingPathComponent("plain.log"),120)
    } else {
        stage="TEMPLATE"
        let template=res.appendingPathComponent("combined.tracetemplate")
        guard let expected=meta["template"] as? String else {throw Stop.input}
        let actual=try hex(template)
        try require(expected==actual)
        for (i,args) in [["xcodebuild","-version"],["xctrace","list","templates"],["xctrace","list","instruments"],["xctrace","help","record"],["xctrace","help","export"]].enumerated() {
            try tool(xcrun,args,d.appendingPathComponent("tool-\(i).txt"),30)
        }
        stage="SETTLE"
        Thread.sleep(forTimeInterval:60)
        try freeSpace(d)
        let trace=d.appendingPathComponent("session.trace")
        stage="OBSERVER"
        let (obs,out,err)=try observe(d)
        defer {if obs.isRunning {obs.interrupt()};try? out.close();try? err.close()}
        Thread.sleep(forTimeInterval:1)
        let pre=try ping(d,probe,"pre",obs)
        stage="RECORD"
        try tool(xcrun,["xctrace","record","--template",template.path,"--output",trace.path,"--time-limit","60s","--launch","--",probe.path]+cmd,d.appendingPathComponent("record.log"),100)
        stage="TAIL"
        let post=try ping(d,probe,"post",obs)
        try require(pre != post && obs.isRunning,.observer)
        obs.interrupt()
        for _ in 0..<40 {
            if !obs.isRunning {break}
            Thread.sleep(forTimeInterval:0.1)
        }
        try require(!obs.isRunning,.observer)
        try save(d.appendingPathComponent("pings.json"),["pre":pre,"post":post])
        stage="EXPORT"
        try exportTables(d,trace,xcrun)
    }
    stage="OUTPUT_CHECK"
    let doc=try object(receipt)
    let binding=try hex(dir.appendingPathComponent("binding.json"))
    guard let rows=doc["calls"] as? [Obj],rows.count==(test ? 8:32),doc["binding"] as? String==binding,
          doc["traced"] as? Bool == traceRequested, doc["mode"] as? String=="predict" else {throw Stop.invalid}
    let expected=try JSONSerialization.jsonObject(with:Data(contentsOf:dir.appendingPathComponent("vectors/expected.json"))) as? [Obj]
    guard let vectors=expected,vectors.count==8 else {throw Stop.invalid}
    var table=[Obj]()
    for (i,row) in rows.enumerated() {
        let j=test ? i : (i/2)%8
        guard row["iteration"] as? Int==i,row["vector"] as? Int==j,row["exact"] as? Bool==true,
              let x=row["input"] as? String,let y=row["actual"] as? String,
              x==vectors[j]["input"] as? String,y==vectors[j]["expected"] as? String,
              let ns=row["predict_ns"] as? UInt64,ns>0 else {throw Stop.invalid}
        if !test {
            let policy=(i%2==order[i/2]) ? "CPU_AND_NE" : "CPU_ONLY"
            try require(row["policy"] as? String==policy)
            if traceRequested {
                try require(row["enabled"] as? Bool==true && row["enabled_end"] as? Bool==true)
            }
            table.append(["call":i,"fixture":j,"policy":policy,"predict_ns":ns])
        }
    }
    if !test {
        guard doc["order_sha256"] as? String==orderHash,let controls=doc["controls"] as? [String:[Obj]] else {throw Stop.invalid}
        for kind in ["cpu","gpu"] {
            guard let c=controls[kind],c.count==2,
                  c.allSatisfy({$0["route"] as? String==kind && $0["exact"] as? Bool==true}) else {throw Stop.invalid}
        }
        try save(d.appendingPathComponent("private-review-table.json"),table)
    }
    if traceRequested {
        stage="OBSERVER_REPLAY"
        guard let tok=doc["capture"] as? String,let pid=doc["producer_pid"] as? Int,pid>0,
              doc["order_sha256"] as? String==orderHash,let controls=doc["controls"] as? [String:[Obj]] else {throw Stop.invalid}
        let lines=try readLines(d.appendingPathComponent("observer.ndjson"))
        try require(checkMarkers(lines,tok,"predict",32,pid),.observer)
        for kind in ["cpu","gpu"] {
            guard let c=controls[kind],c.count==2,let unique=c[0]["token"] as? String,
                  c.allSatisfy({$0["route"] as? String==kind && $0["exact"] as? Bool==true}) else {throw Stop.invalid}
            try require(checkMarkers(lines,unique,kind,2,pid),.observer)
        }
    }
    stage="SEAL"
    let postProbe=try hex(probe)
    try require(postProbe==probeHash)
    var final=try inventory(dir)
    try require(final.removeValue(forKey:"order.json")==orderHash && final==sourceFiles)
    try save(d.appendingPathComponent("after.json"),profile())
    try save(d.appendingPathComponent("private-inventory.json"),inventory(d))
}
func perform(_ dir:URL,_ test:Bool) -> String {
    var stage="PREFLIGHT"
    var status="STOPPED"
    do {
        try freeSpace(dir)
        try measurement(dir,test,&stage)
        status=test ? "PACKAGE_CPU_EXACT" : (recordingBuild ? "CAPTURE_REQUIRES_REVIEW" : "UNTRACED_CONTROL_OUTPUTS_EXACT")
    } catch {
        try? save(dir.appendingPathComponent("private-error.json"),["stage":stage,"error":String(describing:error)])
    }
    do {
        try save(dir.appendingPathComponent("return.json"),["schema":"native-control/1","status":status,"stage":stage,"target_calls":0,"placement":"UNRESOLVED"])
    } catch {return "STOPPED"}
    return status
}
func fresh() throws -> URL {
    let base=fm.homeDirectoryForCurrentUser.resolvingSymlinksInPath()
    var cursor=base
    while true {
        try require(!fm.fileExists(atPath:cursor.appendingPathComponent(".git").path),.storage)
        if cursor.path=="/" {break}
        cursor=cursor.deletingLastPathComponent()
    }
    let path=base.appendingPathComponent("Mac-controls-"+token())
    try folder(path)
    return path
}
umask(0o077)
if CommandLine.arguments.count==2 && CommandLine.arguments[1]=="--package-test" {
    let destination=try fresh()
    let status=perform(destination,true)
    print(status)
    exit(status=="PACKAGE_CPU_EXACT" ? 0:2)
}
let app=NSApplication.shared
app.setActivationPolicy(.regular)
app.activate(ignoringOtherApps:true)
let ask=NSAlert()
ask.messageText=recordingBuild ? "Record one private control session?" : "Check control outputs without recording?"
ask.informativeText="Research preview. Proceed only with approval. No target models or uploads. Save work and use AC power. " + (recordingBuild ? "The trace may include unrelated activity. About 1 min settling, up to 60 s recording, then export." : "This build has no recording template. It tests control output only and cannot measure execution placement.")
ask.addButton(withTitle:"Cancel")
ask.addButton(withTitle:recordingBuild ? "Record controls" : "Check only")
if ask.runModal() != .alertSecondButtonReturn {exit(0)}
let output=try fresh()
let window=NSWindow(contentRect:NSRect(x:0,y:0,width:500,height:110),styleMask:[.titled],backing:.buffered,defer:false)
window.title="Mac Control • private diagnostic"
let label=NSTextField(labelWithString:"Checking prerequisites and running controls. No upload.")
label.frame=NSRect(x:22,y:40,width:460,height:28)
window.contentView?.addSubview(label);window.center();window.makeKeyAndOrderFront(nil)
DispatchQueue.global(qos:.userInitiated).async {
    let status=perform(output,false)
    DispatchQueue.main.async {
        window.orderOut(nil)
        let info=NSAlert()
        info.messageText=status=="STOPPED" ? "Stopped. No automatic retry." : (recordingBuild ? "Control capture ready for independent review." : "Control outputs matched. No trace recorded.")
        info.informativeText="No device placement is certified. Share only return.json after review. Keep raw logs private."
        info.runModal()
        NSWorkspace.shared.activateFileViewerSelecting([output.appendingPathComponent("return.json")])
        app.terminate(nil)
    }
}
app.run()
