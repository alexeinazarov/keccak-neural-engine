// Local, control-only app. Never a source of placement verdicts or authorization.
import AppKit
import CoreML
import Metal
import Foundation
import CryptoKit
import Darwin

typealias Obj = [String: Any]
let fm = FileManager.default
let recordingBuild = Bundle.main.url(forResource:"combined",withExtension:"tracetemplate") != nil
enum Stop: Error { case input, hardware, approval, blocked, operation, timeout, invalid, observer, storage, cancelled, unreaped, noTools, sentinelDisabled }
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
    try cancellation.check()
    try proc.run()
    let deadline=ProcessInfo.processInfo.systemUptime+Double(seconds)
    while done.wait(timeout:.now() + .milliseconds(200)) == .timedOut {
        do {
            try cancellation.check()
            if ProcessInfo.processInfo.systemUptime>=deadline { throw Stop.timeout }
            if exe.lastPathComponent=="xcrun" && args.first=="xctrace" {
                try freeSpace(log.deletingLastPathComponent())
            }
        } catch {
            if proc.isRunning {proc.interrupt()}
            if done.wait(timeout:.now() + .seconds(4)) == .timedOut {
                if proc.isRunning {proc.terminate()}
                if done.wait(timeout:.now() + .seconds(4)) == .timedOut {throw Stop.unreaped}
            }
            throw error
        }
    }
    if proc.terminationStatus==78 && args.first=="--signpost-ping" {throw Stop.sentinelDisabled}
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
func readLines(_ path:URL,_ strict:Bool=false) throws -> [Obj] {
    let meta=try fm.attributesOfItem(atPath:path.path)
    try require(((meta[.size] as? NSNumber)?.intValue ?? Int.max) < 64*1024*1024,.storage)
    return try String(contentsOf:path,encoding:.utf8).split(separator:"\n").compactMap {
        guard let d=$0.data(using:.utf8),let r=(try? JSONSerialization.jsonObject(with:d)) as? Obj else {
            if strict {throw Stop.observer}
            return nil
        }
        guard r["subsystem"] as? String=="org.keccak.study",r["category"] as? String=="Permutation" else {return nil}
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
    private var current:String?
    private var path=[String](),dataSeen=false,failed=false
    private(set) var runs=Set<String>()
    private(set) var list=[(String,String)]()
    var complete:Bool {!failed && path.isEmpty && runs.count==1 && dataSeen && !list.isEmpty}
    private func reject(_ parser:XMLParser) {failed=true;parser.abortParsing()}
    func parser(_ parser:XMLParser,didStartElement tag:String,namespaceURI:String?,
                qualifiedName:String?,attributes attrs:[String:String]) {
        guard path.count<256,!tag.contains(":"),namespaceURI==nil,
              !attrs.keys.contains(where:{$0=="xmlns" || $0.contains(":")}),
              (path.isEmpty == (tag=="trace-toc")) else {reject(parser);return}
        if tag=="run" {
            guard path==["trace-toc"],runs.isEmpty,let id=attrs["number"],
                  id.range(of:"^[0-9]{1,9}\\z",options:.regularExpression) != nil else {reject(parser);return}
            current=id;runs.insert(id)
        }
        if tag=="data" {
            guard path==["trace-toc","run"],!dataSeen else {reject(parser);return}
            dataSeen=true
        }
        if tag=="table" {
            guard path==["trace-toc","run","data"],let run=current,let name=attrs["schema"],
                  !name.isEmpty,list.count<512 else {reject(parser);return}
            list.append((run,name))
        }
        path.append(tag)
    }
    func parser(_ parser:XMLParser,didEndElement tag:String,namespaceURI:String?,qualifiedName:String?) {
        guard path.popLast()==tag else {reject(parser);return}
        if tag=="run" {current=nil}
    }
    // Position is among ALL direct table siblings, including those outside the filter.
    func binding(_ i:Int, _ request:String)->(position:String,name:String)? {
        guard complete,list.indices.contains(i) else {return nil}
        let (run,name)=list[i]
        guard name.range(of:"^[a-zA-Z0-9._-]+\\z",options:.regularExpression) != nil else {return nil}
        let siblings=list.indices.filter{list[$0].1==name}
        guard let rank=siblings.firstIndex(of:i) else {return nil}
        let suffix=siblings.count>1 ? "[\(rank+1)]" : ""
        let planned="/trace-toc/run[@number=\"\(run)\"]/data/table[@schema=\"\(name)\"]"+suffix
        guard request.utf8.elementsEqual(planned.utf8) else {return nil}
        return ("//trace-toc[1]/run[1]/data[1]/table[\(i+1)]",name)
    }
}
final class Cancellation:NSObject {
    private let lock=NSLock()
    private var stopped=false
    @objc func request(_ sender: Any?) { lock.lock();stopped=true;lock.unlock() }
    func check() throws {
        lock.lock();defer {lock.unlock()}
        if stopped {throw Stop.cancelled}
    }
}
let cancellation=Cancellation()
func storageSummary(_ d:URL) throws ->Obj {
    let keys:[URLResourceKey]=[.fileSizeKey,.isRegularFileKey,.isSymbolicLinkKey]
    var trace=0,xml=0,all=0,n=0
    var readError=false
    guard let walker=fm.enumerator(at:d,includingPropertiesForKeys:keys,options:[],errorHandler:{_,_ in readError=true;return false}) else {throw Stop.storage}
    for case let file as URL in walker {
        let v=try file.resourceValues(forKeys:Set(keys))
        if v.isSymbolicLink==true {throw Stop.storage}
        if v.isRegularFile==true {
            guard let size=v.fileSize,size>=0,size<=Int.max-all else {throw Stop.storage}
            n+=1;all+=size
            if file.path.hasPrefix(d.appendingPathComponent("session.trace").path+"/") {trace+=size}
            if file.pathExtension=="xml" {xml+=size}
        }
    }
    try require(!readError,.storage)
    return ["files":n,"logical_bytes":all,"trace_logical_bytes":trace,"xml_logical_bytes":xml,
            "stage":"BEFORE_FINAL_LEDGER","domain":"FILES_ONLY"]
}
func profileKey(_ name:String,_ extra:Obj)->String {
    let suffix=(extra["ordinal"] as? Int).map{"-t"+String($0)} ?? ""
    return "profile-"+name+suffix+".json"
}
func checkpoint(_ d:URL,_ name:String,_ stage:inout String,_ extra:Obj=[:]) throws {
    stage=name
    var report=extra
    report["stage"]=name
    report["state"]="INCOMPLETE"
    if let stats=try? fm.attributesOfFileSystem(forPath:d.path) {
        report["free_bytes"]=stats[.systemFreeSize]
    }
    report["uptime_ns"]=DispatchTime.now().uptimeNanoseconds
    try JSONSerialization.data(withJSONObject:report,options:[.sortedKeys])
        .write(to:d.appendingPathComponent("private-progress.json"),options:.atomic)
    if !name.hasPrefix("TABLE") && name != "INDEX_WRITE" {
        var sample=profile()
        sample["free_bytes"]=report["free_bytes"]
        sample["uptime_ns"]=report["uptime_ns"]
        let k=profileKey(name,extra)
        try save(d.appendingPathComponent(k),sample)
    }
    try cancellation.check()
}
func devices(_ list:[MLComputeDevice])->[String] {
    list.map { device in
        switch device {
        case .cpu(_):return "CPU"
        case .gpu(_):return "GPU"
        case .neuralEngine(_):return "ANE"
        @unknown default:return "OTHER"
        }
    }.sorted()
}
func small(_ file:URL) throws ->String {
    try String(contentsOf:file,encoding:.utf8).trimmingCharacters(in:.whitespacesAndNewlines)
}
// Counts are structural. Literal fields cannot certify event identity or chronology.
final class XMLScreen:NSObject, XMLParserDelegate {
    let selector:String
    let wanted:Set<String>
    private var binding:(position:String,name:String)?
    private var root="",positional=false,declared=false,failed=false,content=false
    private var reference=false,referenceDepth=0
    private(set) var hasContent=false
    var complete:Bool {!failed && depth==0 && nodes==1 && (!positional || declared)}
    private func reject(_ p:XMLParser) {failed=true;p.abortParsing()}
    convenience init?(_ x:String,_ messages:Set<String>,toc:Tables,index:Int) {
        guard let expected=toc.binding(index,x) else {return nil}
        self.init(x,messages)
        binding=expected
    }
    var nodes=0,depth=0,node=0,row=0,rows=0,column=0,ambiguous=0
    var value="",format="",eligible=false,echo=false
    var loc=[Obj]()
    var labels=Set<String>()
    var echoes=[Obj]()
    private var matchedPrefixes=Set<String>()
    private var leafText="",leafFormat=""
    private var leafDepth=0,leafTooLong=false
    init(_ x:String,_ messages:Set<String>){
        selector=x;wanted=messages;super.init()
        for item in messages {
            if let range=item.range(of:" call=") {matchedPrefixes.insert(String(item[..<range.lowerBound]))}
        }
    }
    func parser(_ p:XMLParser,didStartElement tag:String,namespaceURI:String?,qualifiedName:String?,attributes attrs:[String:String]) {
        guard depth<256,!tag.contains(":"),namespaceURI==nil,
              !attrs.keys.contains(where:{$0=="xmlns" || $0.contains(":")}) else {reject(p);return}
        depth+=1
        if referenceDepth>0 {reject(p);return}
        if depth==1 {root=tag}
        if root=="trace-query-result" && depth==2 && tag != "node" {reject(p);return}
        leafDepth=depth;leafText="";leafTooLong=false;leafFormat=attrs["fmt"] ?? ""
        if tag=="node" {
            nodes+=1;node=depth
            guard nodes==1 && (depth==1 || (depth==2 && root=="trace-query-result"))
                else {reject(p);return}
            if let x=attrs["xpath"] {
                if x.utf8.elementsEqual(selector.utf8) {echo=true}
                else if let expected=binding,depth==2,x.utf8.elementsEqual(expected.position.utf8) {
                    positional=true // not confirmed until the direct declaration is checked
                } else {reject(p);return}
            }
        }
        if tag=="schema" {
            guard node>0,depth==node+1,!declared,rows==0,let expected=binding,
                  let name=attrs["name"],name.utf8.elementsEqual(expected.name.utf8)
                  else {reject(p);return}
            declared=true
            if positional {echo=true}
        }
        if tag=="row" {
            guard node>0,depth==node+1,row==0,!positional || declared else {reject(p);return}
            content=false;reference=false
            row=depth;rows+=1;column=0
        } else if row>0 && depth==row+1 {
            column+=1;value="";format=attrs["fmt"] ?? ""
            eligible=["message","eventMessage","argument","data","payload"].contains(tag)
        } else if row>0 && depth>row+1 {eligible=false}
        if row>0 && depth>row {
            if let ref=attrs["ref"] {
                guard attrs.count==1,!ref.isEmpty else {reject(p);return}
                reference=true;referenceDepth=depth;eligible=false
            } else if let f=attrs["fmt"],!f.trimmingCharacters(in:.whitespacesAndNewlines).isEmpty {
                content=true
            }
        }
    }
    func parser(_ p:XMLParser,foundCharacters s:String) {
        if row>0 && depth>row && !s.trimmingCharacters(in:.whitespacesAndNewlines).isEmpty {
            guard referenceDepth==0 else {reject(p);return}
            content=true
        }
        if row>0 && leafDepth==depth && !leafTooLong {
            if leafText.utf8.count+s.utf8.count<=256 {leafText+=s} else {leafTooLong=true}
        }
        if eligible && depth==row+1 {
            if value.utf8.count+s.utf8.count>256 {eligible=false;return}
            value+=s
        }
    }
    func parser(_ p:XMLParser,didEndElement tag:String,namespaceURI:String?,qualifiedName:String?) {
        if row>0 && depth>row && depth==leafDepth && !leafTooLong {
            let ids=Set([leafText,leafFormat]).intersection(labels)
            for x in ids.sorted() where echoes.count<256 {
                echoes.append(["row":rows,"column":column,"depth":depth-row,"tag":x])
            }
        }
        leafDepth=0
        if referenceDepth==depth {referenceDepth=0}
        if row>0 && depth==row+1 && eligible {
            let variants=Set([value,format])
            let hits=variants.intersection(wanted)
            if hits.count>1 || (hits.count==1 && variants.filter({$0.contains("v2 cap=")}).count>1)
                || variants.contains(where:{v in !wanted.contains(v) && matchedPrefixes.contains(where:{v.contains($0)})})
                {ambiguous+=1}
            if hits.count==1,let text=hits.first {
                if loc.last?["row"] as? Int==rows {ambiguous+=1}
                if loc.count>=1024 {reject(p);return}
                loc.append(["row":rows,"column":column,"literal":text])
            }
        }
        if tag=="row" {
            // Reference-only rows are opaque. Do not invent literal or Core ML evidence.
            guard content || reference else {reject(p);return}
            if content {hasContent=true}
            row=0;eligible=false
        }
        if tag=="node"{node=0}
        depth-=1
    }
}
func validatedMessages(_ receipt:Obj) throws ->Set<String> {
    guard let controls=receipt["controls"] as? [String:[Obj]],let calls=receipt["calls"] as? [Obj],
          let token=receipt["capture"] as? String,let pid=receipt["producer_pid"] as? Int,pid>0,
          let first=receipt["producer_first_uptime_ns"] as? UInt64,let last=receipt["producer_last_uptime_ns"] as? UInt64,
          receipt["schema"] as? String=="paired-calibration/1",calls.count==32 else {throw Stop.invalid}
    var previous=first,previousCPU:UInt64=0,lower=Int64.min,upper=Int64.max
    var wanted=Set<String>(),ids=Set<String>(),tokens=Set<String>()
    for kind in ["cpu","gpu","predict"] {
        let series=kind=="predict" ? calls : (controls[kind] ?? [])
        guard series.count==(kind=="predict" ? 32:2),let t=series.first?["token"] as? String,
              tokens.insert(t).inserted,t.range(of:"^[0-9a-f]{32}$",options:.regularExpression) != nil,
              kind=="predict" ? t==token : true else {throw Stop.invalid}
        for (i,c) in series.enumerated() {
            guard c["enabled"] as? Bool==true,c["enabled_end"] as? Bool==true,
                  c["iteration"] as? Int==i,c["token"] as? String==t,
                  let sid=c["signpost_id"] as? String,let id=UInt64(sid),id>0,ids.insert(sid).inserted,
                  let a=c["outer_begin"] as? UInt64,let b=c["start_ns"] as? UInt64,
                  let y=c["end_ns"] as? UInt64,let z=c["outer_end"] as? UInt64,
                  a<=b,b<y,y<=z else {throw Stop.invalid}
            for side in ["before","after"] {
                guard let r=c[side] as? Obj,let l=r["lo"] as? UInt64,let h=r["hi"] as? UInt64,
                      let w=r["wall"] as? UInt64,let cpu=r["cpu"] as? UInt64,
                      previous<=l,l<=h,h<=w,w<=UInt64(Int64.max),cpu>=previousCPU,
                      side=="before" ? h<=a : z<=l else {throw Stop.invalid}
                lower=max(lower,Int64(w-h));upper=min(upper,Int64(w-l))
                previous=h;previousCPU=cpu
            }
            for ph in ["B","E"] {wanted.insert("v2 cap=\(t) call=\(i) mode=\(kind) phase=\(ph)")}
        }
    }
    try require(previous<=last && lower-upper<=1_000_000 && wanted.count==72)
    return wanted
}
// This is an admission and child wait budget, never a hard wall-time guarantee.
struct ExportAllowance {
    let globalMS:Int,optionalMS:Int?,limit:Int,cap:String
    init(start:Double,optionalUntil:Double?,at:Double) {
        let global=start+140
        let deadline=min(global,optionalUntil ?? global)
        globalMS=Int(((global-at)*1000).rounded(.down))
        optionalMS=optionalUntil.map{Int((($0-at)*1000).rounded(.down))}
        let left=deadline-at
        limit=max(0,min(40,Int(left.rounded(.down))))
        if left>40 {cap="PER_TABLE"}
        else if let other=optionalUntil,other<global {cap="OPTIONAL"}
        else if optionalUntil==global {cap="GLOBAL_AND_OPTIONAL"}
        else {cap="GLOBAL"}
    }
    var evidence:Obj {
        var o:Obj=["global_ms":globalMS,"limit_s":limit,"limiting_rule":cap]
        if let n=optionalMS {o["optional_ms"]=n}
        return o
    }
}
func exportTables(_ d:URL,_ trace:URL,_ xcrun:URL,_ stage:inout String,_ wanted:Set<String>) throws {
    let toc=d.appendingPathComponent("toc.xml")
    let base=["xctrace","export","--input",trace.path]
    let start=ProcessInfo.processInfo.systemUptime
    try checkpoint(d,"TOC_EXPORT",&stage)
    try tool(xcrun,base+["--toc","--output",toc.path],d.appendingPathComponent("toc.log"),30)
    try checkpoint(d,"TOC_PARSE",&stage)
    let tocStats=try fm.attributesOfItem(atPath:toc.path)
    try require(((tocStats[.size] as? NSNumber)?.int64Value ?? Int64.max) <= 16_777_216,.storage)
    let stamp=try hex(toc)
    let tables=Tables()
    guard let xml=XMLParser(contentsOf:toc) else { throw Stop.invalid }
    xml.shouldResolveExternalEntities=false;xml.delegate=tables
    try require(xml.parse() && xml.parserError==nil && tables.complete)
    try checkpoint(d,"TOC_ENUM",&stage)
    try require(tables.runs.count==1 && Set(tables.list.map{$0.0}).count==1)
    let primary=["os-signpost","ossignpostintervals","os-signpost-intervals","os-signpost-arg",
                 "coreml-os-signpost","core-ml-os-signpost"]
    let lens=Dictionary(grouping:tables.list,by:{$0.0+"/"+$0.1})
    var counts=[String:Int](),rows=[Obj]()
    func persist() throws {
        let index:Obj=["toc_sha256":stamp,"tables":rows,"binding":"NOT_DECODED",
            "global_s":140,"optional_s":30,"per_table_s":40,
            "elapsed_at_index_ms":Int((ProcessInfo.processInfo.systemUptime-start)*1000)]
        try JSONSerialization.data(withJSONObject:index,options:[.sortedKeys])
            .write(to:d.appendingPathComponent("tables.json"),options:.atomic)
    }
    for (i,pair) in tables.list.enumerated() {
        let (rid,name)=pair
        let key=rid+"/"+name
        counts[key,default:0]+=1
        let pos=counts[key] ?? 0
        var item:Obj=["ordinal":i+1,"instance":pos,"schema":name,"run":rid,"status":"outside_filter"]
        if rid.range(of:"^[0-9]+$",options:.regularExpression)==nil ||
           name.range(of:"^[a-zA-Z0-9._-]+$",options:.regularExpression)==nil {
            item["status"]="unrecognized_schema"
        } else if ["signpost","coreml","core-ml","metal","neural","ane-","gpu","process","cpu","compute","loss","lost","time-profile","time-info","request","segment","partition","operation","memory","energy","power","drop","thread"].contains(where:{name.lowercased().contains($0)}) {
            let suffix=(lens[key]?.count ?? 0)>1 ? "[\(pos)]" : ""
            item["xpath"]="/trace-toc/run[@number=\"\(rid)\"]/data/table[@schema=\"\(name)\"]"+suffix
            item["status"]="planned"
        }
        rows.append(item)
    }
    try persist()
    let order=try object(d.appendingPathComponent("work/order.json"))
    guard let passes=order["passes"] as? [String:[String:String]],let keys=passes["record"],
          let plain=passes["plain"],let cpu=keys["cpu"],let ne=keys["ne"],let gpu=keys["gpu"],
          let oldCPU=plain["cpu"],let oldNE=plain["ne"] else {throw Stop.invalid}
    let tags:Set<String>=[cpu,ne,gpu+"-0",gpu+"-1",oldCPU,oldNE]
    var echoes=Set<String>(),markerInstances=0
    var found=[String](),ambiguity=0
    var selectorGap=false,coreContent=false
    let selected=tables.list.indices.filter { rows[$0]["xpath"] != nil }
    let urgent=selected.sorted { a,b in
        func rank(_ n:Int)->Int {
            let name=tables.list[n].1.lowercased()
            if primary.contains(name) {return 0}
            if ["process-info","time-info","lost","loss","dropped","ane-","neural","request","segment","partition","operation","metal-gpu-interval","completed"].contains(where:{name.contains($0)}) {return 1}
            return 2
        }
        let x=rank(a),y=rank(b)
        return x==y ? a<b : x<y
    }.filter { i in
        let name=tables.list[i].1.lowercased()
        return primary.contains(name) || ["process-info","time-info","lost","loss","dropped","ane-","neural","request","segment","partition","operation","metal-gpu-interval","completed"].contains(where:{name.contains($0)})
    }
    var optionalUntil:Double?
    for i in urgent+selected.filter({!urgent.contains($0)}) {
        try checkpoint(d,"TABLE_ADMISSION",&stage,["ordinal":i+1])
        let begin=ProcessInfo.processInfo.systemUptime
        let aux = !urgent.contains(i)
        if aux && optionalUntil==nil {optionalUntil=begin+30}
        let entry=ExportAllowance(start:start,optionalUntil:optionalUntil,at:begin)
        rows[i]["admission"]=entry.evidence
        if entry.limit<1 {rows[i]["status"]="time_omitted";try persist();continue}
        do {try freeSpace(d)}
        catch Stop.storage {rows[i]["status"]="disk_omitted";try persist();continue}
        let path=d.appendingPathComponent("table-\(i).xml")
        guard let xpath=rows[i]["xpath"] as? String else {throw Stop.invalid}
        try checkpoint(d,"TABLE_EXPORT",&stage,["ordinal":i+1])
        let issued=ProcessInfo.processInfo.systemUptime
        let issue=ExportAllowance(start:start,optionalUntil:optionalUntil,at:issued)
        rows[i]["dispatch"]=issue.evidence
        if issue.limit<1 {rows[i]["status"]="time_omitted";try persist();continue}
        rows[i]["limit_s"]=issue.limit
        do {
            try tool(xcrun,base+["--xpath",xpath,"--output",path.path],d.appendingPathComponent("table-\(i).log"),issue.limit)
            rows[i]["status"]="exported"
        } catch Stop.timeout {rows[i]["status"]="export_timeout"}
          catch Stop.operation {rows[i]["status"]="export_failed"}
        let completed=ProcessInfo.processInfo.systemUptime
        rows[i]["elapsed_ms"]=Int((completed-begin)*1000)
        rows[i]["tool_ms"]=Int((completed-issued)*1000)
        rows[i]["over_global_at_return"]=completed>start+140
        rows[i]["before_hash_ms"]=Int((completed-start)*1000)
        if rows[i]["status"] as? String=="exported" {
            try checkpoint(d,"TABLE_HASH",&stage,["ordinal":i+1])
            rows[i]["bytes"]=try fm.attributesOfItem(atPath:path.path)[.size] as? NSNumber
            if ((rows[i]["bytes"] as? NSNumber)?.int64Value ?? Int64.max)>268435456 {
                rows[i]["status"]="oversize"
            } else {
                rows[i]["sha256"]=try hex(path)
                try checkpoint(d,"XML_BIND",&stage,["ordinal":i+1])
                let markers=primary.prefix(4).contains(tables.list[i].1.lowercased())
                guard let screen=XMLScreen(xpath,markers ? wanted:Set<String>(),toc:tables,index:i)
                    else {throw Stop.invalid}
                screen.labels=tags
                if let p=XMLParser(contentsOf:path) {
                    p.delegate=screen;p.shouldResolveExternalEntities=false
                    if p.parse() && p.parserError==nil && screen.complete {
                        rows[i]["rows"]=screen.rows
                        if primary.suffix(2).contains(tables.list[i].1.lowercased()) && screen.hasContent {
                            coreContent=true
                        }
                        rows[i]["selector_echo"]=screen.echo
                        if !screen.echo {selectorGap=true}
                        let hits=screen.echoes.compactMap{$0["tag"] as? String}
                        echoes.formUnion(hits)
                        rows[i]["label_hits"]=screen.echoes
                        rows[i]["label_limit_reached"]=screen.echoes.count>=256
                        if markers {
                            if !screen.loc.isEmpty {markerInstances+=1}
                            rows[i]["field_locations"]=screen.loc
                            ambiguity+=screen.ambiguous
                            found+=screen.loc.compactMap{$0["literal"] as? String}
                        }
                    } else {rows[i]["status"]="parse_or_selector_failure"}
                } else {rows[i]["status"]="xml_open_failed"}
            }
        }
        rows[i]["post_tool_ms"]=Int((ProcessInfo.processInfo.systemUptime-completed)*1000)
        try checkpoint(d,"INDEX_WRITE",&stage,["ordinal":i+1])
        try persist()
    }
    try checkpoint(d,"TOC_DIGEST",&stage)
    let finalTOC=try hex(toc)
    try require(finalTOC==stamp)
    let missing=wanted.subtracting(Set(found)).count
    let extra=found.count-Set(found).count
    let coreRows=urgent.filter{primary.suffix(2).contains(tables.list[$0].1.lowercased())}
        .reduce(0){$0+(rows[$1]["rows"] as? Int ?? 0)}
    let verdict:Obj=["marker_tables_with_literals":markerInstances,
        "distinct_record_model_labels":echoes.intersection([cpu,ne]).count,
        "distinct_plain_model_labels":echoes.intersection([oldCPU,oldNE]).count,
        "distinct_control_buffer_labels":echoes.intersection([gpu+"-0",gpu+"-1"]).count,
        "label_meaning":"DISPLAY_TEXT_ONLY","missing_literals":missing,"duplicate_literals":extra,"ambiguous":ambiguity,
        "coreml_rows":coreRows,"selector_gap":selectorGap,"binding":"LITERALS_ONLY",
        "event_loss":"UNKNOWN","request_device_join":"UNVERIFIED","placement":"UNRESOLVED"]
    try save(d.appendingPathComponent("private-xml-screen.json"),verdict)
    try checkpoint(d,"TABLE_COVERAGE",&stage)
    try require(rows.allSatisfy{["outside_filter","exported"].contains($0["status"] as? String ?? "")})
    let names=urgent.map{tables.list[$0].1.lowercased()}
    try require(names.contains{primary.prefix(4).contains($0)} && names.contains{primary.suffix(2).contains($0)})
    try checkpoint(d,"XML_SELECTOR",&stage)
    try require(!selectorGap)
    try checkpoint(d,"ROW_SCREEN",&stage)
    try require(missing==0 && extra==0 && ambiguity==0)
    try checkpoint(d,"MARKER_PROVENANCE",&stage)
    // A union across multiple projections needs a qualified decoder.
    try require(markerInstances==1 && echoes.isDisjoint(with:[oldCPU,oldNE]))
    try checkpoint(d,"COREML_ROWS",&stage)
    try require(coreRows>0 && coreContent)
    // The local reviewer must rebind the actual XML. No event assertion here.
}
// Supplementary measurements run after the workload. No performance report is synthesized.
final class PlanResult: @unchecked Sendable {
    private let lock=NSLock()
    private var result:Obj = ["status":"PENDING"]
    func set(_ o:Obj){lock.lock();result=o;lock.unlock()}
    func get()->Obj{lock.lock();defer{lock.unlock()};return result}
}
func staticPlan(_ model:URL,_ allowNE:Bool) throws ->Obj {
    let box=PlanResult(),done=DispatchSemaphore(value:0)
    let task=Task.detached(priority:.utility) {
        defer { done.signal() }
        do {
            let config=MLModelConfiguration()
            config.computeUnits=allowNE ? .cpuAndNeuralEngine : .cpuOnly
            let plan=try await MLComputePlan.load(contentsOf:model,configuration:config)
            guard case let .program(program)=plan.modelStructure else {
                box.set(["status":"NOT_PROGRAM"]);return
            }
            var entries=[Obj]()
            func walk(_ block:MLModelStructure.Program.Block,_ path:[Int],_ function:String) throws {
                guard path.count<128 else {throw Stop.invalid}
                for (i,op) in block.operations.enumerated() {
                    try Task.checkCancellation()
                    guard entries.count<100000 else {throw Stop.storage}
                    var row:Obj=["function":function,"path":path+[i],"type":op.operatorName,
                        "outputs":op.outputs.map{$0.name},"preferred":"UNKNOWN","supported":[String]()]
                    if let use=plan.deviceUsage(for:op) {
                        row["preferred"]=devices([use.preferred]).first
                        row["supported"]=devices(use.supported)
                    }
                    if let cost=plan.estimatedCost(of:op),cost.weight.isFinite {
                        row["estimated_weight"]=cost.weight
                    }
                    entries.append(row)
                    for (n,nested) in op.blocks.enumerated(){try walk(nested,path+[i,n],function)}
                }
            }
            for key in program.functions.keys.sorted() {
                if let f=program.functions[key] {try walk(f.block,[],key)}
            }
            box.set(["status":"PREDICTION_ONLY","entries":entries])
        } catch {box.set(["status":"PLAN_FAILED"])}
    }
    for _ in 0..<300 {
        if done.wait(timeout:.now() + .milliseconds(100)) == .success {return box.get()}
        do {try cancellation.check()} catch {task.cancel();throw error}
    }
    task.cancel()
    throw Stop.timeout
}
// Private integrity and timing ledger. Timing units are host nanoseconds.
func newPass()->[String:String] {
    ["id":token(),"cpu":token(),"ne":token(),"gpu":token()]
}
func checkTiming(_ b:Obj,_ dir:URL,_ d:URL,_ traced:Bool) throws {
    let order=try object(dir.appendingPathComponent("order.json"))
    let step=traced ? "record":"plain"
    let hash=try hex(dir.appendingPathComponent("order.json"))
    guard let session=order["session"] as? String,order["telemetry"] as? String=="private-control/3",
          let schedule=order["cpu_first"] as? [Int],schedule.count==16,
          let passes=order["passes"] as? [String:[String:String]],let pass=passes[step],
          let pid=pass["id"],let cpu=pass["cpu"],let ne=pass["ne"],let gpu=pass["gpu"],
          let rows=b["calls"] as? [Obj],rows.count==32,b["traced"] as? Bool==traced,
          b["session"] as? String==session,b["pass_id"] as? String==pid,
          b["order_sha256"] as? String==hash,
          let s=b["producer_first_uptime_ns"] as? UInt64,let e=b["producer_last_uptime_ns"] as? UInt64,s<e,
          let controls=b["controls"] as? [String:[Obj]],let g=controls["gpu"],g.count==2
          else {throw Stop.invalid}
    if traced {
        let baseline=try object(d.appendingPathComponent("plain.json"))
        guard let last=baseline["producer_last_uptime_ns"] as? UInt64,last<=s else {throw Stop.invalid}
    }
    for (i,c) in g.enumerated() {
        guard c["command_label"] as? String==gpu+"-"+String(i),c["completed"] as? Bool==true,
              let a=c["start_ns"] as? UInt64,let z=c["end_ns"] as? UInt64,
              let submit=c["commit_before_ns"] as? UInt64,let finish=c["wait_return_ns"] as? UInt64,
              s<=a,a<=submit,submit<=finish,finish<=z,z<=e else {throw Stop.invalid}
    }
    let post=["after_call_ns","read_ns","compare_ns","digest_ns"]
    let pre=["between_ns","pack_ns","provider_ns","pacing_window_ns","before_call_ns"]
    var first:UInt64=0,last:UInt64=0,total:UInt64=0,gapTotal:UInt64=0
    var tagReadbacks=0,thermalFlags=0,cpuSamples=0,gapSamples=0
    var largest:UInt64=0,largestAfter=0
    var requestedTotal:UInt64=0,gapValues=[UInt64](),phaseTotals=[String:UInt64]()
    var largestParts=[String:UInt64]()
    for (i,r) in rows.enumerated() {
        let useNE=i%2==schedule[i/2]
        let policy=useNE ? "CPU_AND_NE":"CPU_ONLY"
        let modelTag=useNE ? ne:cpu
        guard let rowBinding=r["cell_binding"] as? String,b["binding"] as? String==rowBinding,
              r["model_tag"] as? String==modelTag,r["policy"] as? String==policy,
              r["loaded_policy"] as? String==policy,
              let readback=r["model_tag_readback"] as? String,
              readback==modelTag || readback=="UNAVAILABLE" || readback=="OTHER",
              let a=r["start_ns"] as? UInt64,let z=r["end_ns"] as? UInt64,
              s<=a,last<=a,a<z,z<=e,
              let t=r["predict_ns"] as? UInt64,t==z-a else {throw Stop.invalid}
        let n=i/2
        let planned:UInt64=traced && [2,5,11,12].contains(n) ? UInt64(1+n%4)*700_000:0
        guard let requested=r["pacing_request_ns"] as? UInt64,requested==planned,
              let pace=r["pacing_window_ns"] as? UInt64,traced || pace==0 else {throw Stop.invalid}
        requestedTotal+=requested
        if readback==modelTag {tagReadbacks+=1}
        if (r["prediction_cpu"] as? Obj)?["status"] as? String=="SAMPLED" {cpuSamples+=1}
        for side in ["host_before","host_after"] {
            if let h=r[side] as? Obj,let x=h["thermal"] as? Int,x != ProcessInfo.ThermalState.nominal.rawValue {
                thermalFlags+=1
            }
        }
        total+=t
        if i==0 {
            guard r["gap_before_ns"]==nil && r["gap_cpu"]==nil else {throw Stop.invalid}
            first=a
        } else {
            guard let gap=r["gap_before_ns"] as? UInt64,a-last==gap else {throw Stop.invalid}
            var remain=gap
            gapValues.append(gap)
            var parts=[String:UInt64]()
            for key in post+pre {
                let v=post.contains(key) ? rows[i-1]:r
                guard let duration=v[key] as? UInt64,duration<=remain else {throw Stop.invalid}
                remain-=duration
                parts[key]=duration
                phaseTotals[key,default:0]+=duration
            }
            guard remain==0 else {throw Stop.invalid}
            if i==1 || gap>largest {largest=gap;largestAfter=i-1;largestParts=parts}
            gapTotal+=gap
            if (r["gap_cpu"] as? Obj)?["status"] as? String=="SAMPLED" {gapSamples+=1}
        }
        last=z
    }
    guard total+gapTotal==last-first else {throw Stop.invalid}
    let summary:Obj=["calls":32,"gaps":31,"prediction_ns":total,"gaps_ns":gapTotal,"span_ns":last-first,
        "pacing_requested_ns":requestedTotal,"gap_phase_totals_ns":phaseTotals,"gap_median_ns":gapValues.sorted()[15],
        "max_gap_parts_ns":largestParts,"prediction_before_max_gap_ns":rows[largestAfter]["predict_ns"] as? UInt64 ?? 0,
        "max_gap_ns":largest,"max_gap_after":largestAfter,"model_tag_readbacks":tagReadbacks,
        "non_nominal_samples":thermalFlags,"prediction_cpu_samples":cpuSamples,"gap_cpu_samples":gapSamples,
        "policy_source":"LOADED_CONFIGURATION_ONLY","device_attribution":"UNRESOLVED"]
    try save(d.appendingPathComponent("private-timing-"+step+".json"),summary)
}

func verifyBaseline(_ file:URL,_ dir:URL,_ order:[Int],_ key:String) throws {
    let b=try object(file)
    let binding=try hex(dir.appendingPathComponent("binding.json"))
    let fixtures=try Data(contentsOf:dir.appendingPathComponent("vectors/expected.json"))
    guard b["binding"] as? String==binding,b["order_sha256"] as? String==key,
          b["traced"] as? Bool==false,b["mode"] as? String=="predict",
          b["schema"] as? String=="paired-calibration/1",
          let v=try JSONSerialization.jsonObject(with:fixtures) as? [Obj],v.count==8,
          let rows=b["calls"] as? [Obj],rows.count==32,
          let c=b["controls"] as? [String:[Obj]] else {throw Stop.invalid}
    var last:UInt64=0
    for name in ["cpu","gpu"] {
        guard let tests=c[name],tests.count==2 else {throw Stop.invalid}
        for (i,x) in tests.enumerated() {
            guard x["iteration"] as? Int==i,x["route"] as? String==name,x["exact"] as? Bool==true,
                  let a=x["start_ns"] as? UInt64,let z=x["end_ns"] as? UInt64,last<=a,a<z else {throw Stop.invalid}
            last=z
        }
    }
    for (i,r) in rows.enumerated() {
        let j=(i/2)%8
        let policy=(i%2==order[i/2]) ? "CPU_AND_NE" : "CPU_ONLY"
        guard r["iteration"] as? Int==i,r["vector"] as? Int==j,r["policy"] as? String==policy,
              r["exact"] as? Bool==true,let x=r["input"] as? String,let y=r["actual"] as? String,
              x==v[j]["input"] as? String,y==v[j]["expected"] as? String,
              let a=r["start_ns"] as? UInt64,let z=r["end_ns"] as? UInt64,last<=a,a<z,
              r["predict_ns"] as? UInt64==z-a else {throw Stop.invalid}
        last=z
    }
}
func deviceInventory()->Obj {
    let available=MLModel.availableComputeDevices
    let cores=available.compactMap{ d ->Int? in
        if case let .neuralEngine(n)=d { return n.totalCoreCount };return nil
    }
    var out:Obj=["available":devices(available),"inventory":devices(MLComputeDevice.allComputeDevices),
                 "ane_cores_advertised":cores,"gpu_counter_access":"NOT_MEASURED"]
    if let m=MTLCreateSystemDefaultDevice() {
        out["metal_working_set_recommended_bytes"]=m.recommendedMaxWorkingSetSize
        out["supervisor_metal_allocated_bytes"]=m.currentAllocatedSize
        out["metal_counter_sets_advertised"]=m.counterSets?.map{$0.name}
    }
    return out
}

func measurement(_ d:URL, _ test:Bool, _ stage:inout String) throws {
    let traceRequested = recordingBuild && !test
    guard let res=Bundle.main.resourceURL,let helpers=Bundle.main.executableURL?.deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("Helpers") else {throw Stop.input}
    let src=res.appendingPathComponent("inputs"),probe=helpers.appendingPathComponent("probe")
    let meta=try object(res.appendingPathComponent("manifest.json"))
    let probeHash=try hex(probe),sourceFiles=try inventory(src)
    guard meta["profile"] as? String == (recordingBuild ? "RECORD":"CHECK"),
          (meta["template"] != nil)==recordingBuild,let srcID=meta["source"] as? String,
          srcID.range(of:"^[0-9a-f]{40}$",options:.regularExpression) != nil,
          let metal=sourceFiles["known.metallib"] else {throw Stop.input}
    let contract=try object(src.appendingPathComponent("binding.json"))
    try require(contract["metal_sha256"] as? String==metal && contract["label"] as? String=="ANEControl")
    try save(d.appendingPathComponent("private-identity.json"),meta)
    try fm.copyItem(at:res.appendingPathComponent("manifest.json"),to:d.appendingPathComponent("private-manifest.bin"))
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
        try checkpoint(d,"HOST",&stage)
        try require(meta["link_observed"] as? Bool == true,.hardware)
        let check=d.appendingPathComponent("virtual.txt")
        try tool(URL(fileURLWithPath:"/usr/sbin/sysctl"),["-n","kern.hv_vmm_present"],check,5)
        let vm=try String(contentsOf:check,encoding:.utf8).trimmingCharacters(in:.whitespacesAndNewlines)
        try require(vm=="0" && ProcessInfo.processInfo.environment["CI"]==nil,.hardware)
        try require(ProcessInfo.processInfo.environment["GITHUB_ACTIONS"]==nil,.hardware)
        let chip=d.appendingPathComponent("chip.txt")
        try tool(URL(fileURLWithPath:"/usr/sbin/sysctl"),["-n","machdep.cpu.brand_string"],chip,5)
        let current=devices(MLModel.availableComputeDevices)
        let all=devices(MLComputeDevice.allComputeDevices)
        try save(d.appendingPathComponent("private-devices.json"),deviceInventory())
        let chipValue=try small(chip)
        try require(chipValue=="Apple M5 Pro" && current.contains("ANE") && current.contains("CPU") && all.contains("GPU"),.hardware)
        try require(ProcessInfo.processInfo.thermalState == .nominal && !ProcessInfo.processInfo.isLowPowerModeEnabled,.hardware)
        try tool(URL(fileURLWithPath:"/usr/sbin/sysctl"),["hw.model","machdep.cpu.brand_string","hw.logicalcpu","hw.memsize"],d.appendingPathComponent("host.txt"),5)
        try tool(URL(fileURLWithPath:"/usr/bin/pmset"),["-g","batt"],d.appendingPathComponent("power.txt"),5)
        let power=try String(contentsOf:d.appendingPathComponent("power.txt"),encoding:.utf8)
        try require(power.contains("AC Power"),.hardware)
    }
    let first=(0..<8).map { _ in Int.random(in:0...1) }
    let order=first+first.map {1-$0}
    let orderFile=dir.appendingPathComponent("order.json")
    let session=token()
    let passes=["record":newPass(),"plain":newPass()]
    let allIDs=[session]+passes.values.flatMap{Array($0.values)}
    try require(allIDs.count==9 && Set(allIDs).count==9)
    let ticket:Obj=["cpu_first":order,"telemetry":"private-control/3","session":session,"passes":passes]
    try save(orderFile,ticket)
    let orderHash=try hex(orderFile)
    try save(d.appendingPathComponent("commitment.json"),["session":session,"order":orderHash,"probe":probeHash,"source":meta["source"] as? String ?? "unknown"])
    let cmd=[mode,dir.path,receipt.path,traceRequested ? "trace" : "plain",test ? "8" : "32"]
    try save(d.appendingPathComponent("before.json"),profile())
    if !test {
        let limits:Obj=["version":1,"control":"ANEControl","paired_baselines":1,
            "trace_requested":traceRequested,"host_clocks":"BRACKETED","device_clocks":"UNALIGNED",
            "device_completion":"UNRESOLVED","loss":"UNKNOWN","saturation":"UNAVAILABLE_NO_CALIBRATED_COUNTER",
            "ane_bytes":"UNAVAILABLE_NO_CALIBRATED_COUNTER","ane_joules":"UNAVAILABLE_NO_CALIBRATED_COUNTER",
            "processor_trace":"SEPARATE_PROFILE_NOT_REQUESTED","execution_partition":"UNDECODED",
            "scope":"CONTROL_ONLY","raw_tables":traceRequested ? "SEE_INDEX":"NO_TRACE"]
        try save(d.appendingPathComponent("measurement-status.json"),limits)
    }
    var missedTail=false
    if !traceRequested {
        try checkpoint(d,test ? "CPU_PACKAGE_CHECK" : "PLAIN_CONTROLS",&stage)
        try tool(probe,cmd,d.appendingPathComponent("plain.log"),120)
    } else {
        try checkpoint(d,"TEMPLATE",&stage)
        let selected=d.appendingPathComponent("developer.txt")
        try tool(URL(fileURLWithPath:"/usr/bin/xcode-select"),["-p"],selected,5)
        let developer=try small(selected)
        try require(developer.hasSuffix(".app/Contents/Developer") && ProcessInfo.processInfo.environment["DEVELOPER_DIR"]==nil,.noTools)
        try tool(URL(fileURLWithPath:"/usr/bin/sw_vers"),["-buildVersion"],d.appendingPathComponent("build.txt"),5)
        let template=res.appendingPathComponent("combined.tracetemplate")
        guard let expected=meta["template"] as? String else {throw Stop.input}
        let actual=try hex(template)
        try require(expected==actual)
        for (i,args) in [["xcodebuild","-version"],["xctrace","list","templates"],["xctrace","list","instruments"],["xctrace","help","record"],["xctrace","help","export"]].enumerated() {
            try tool(xcrun,args,d.appendingPathComponent("tool-\(i).txt"),30)
        }
        let toolchain=try small(d.appendingPathComponent("tool-0.txt"))
        let build=try small(d.appendingPathComponent("build.txt"))
        try require(meta["toolchain"] as? String==toolchain && meta["os_build"] as? String==build,.noTools)
        try checkpoint(d,"BASELINE",&stage)
        let baseline=d.appendingPathComponent("plain.json")
        try tool(probe,["paired",dir.path,baseline.path,"plain","32"],d.appendingPathComponent("plain.log"),120)
        try checkpoint(d,"BASELINE_VERIFY",&stage)
        try verifyBaseline(baseline,dir,order,orderHash)
        try checkTiming(try object(baseline),dir,d,false)
        try save(d.appendingPathComponent("pre-settle.json"),profile())
        try checkpoint(d,"SETTLE",&stage)
        for _ in 0..<240 {try cancellation.check();Thread.sleep(forTimeInterval:0.25)}
        try require(ProcessInfo.processInfo.thermalState == .nominal && !ProcessInfo.processInfo.isLowPowerModeEnabled,.hardware)
        try freeSpace(d)
        let trace=d.appendingPathComponent("session.trace")
        try checkpoint(d,"OBSERVER",&stage)
        let (obs,out,err)=try observe(d)
        defer {if obs.isRunning {obs.interrupt()};try? out.close();try? err.close()}
        Thread.sleep(forTimeInterval:1)
        let pre=try ping(d,probe,"pre",obs)
        try checkpoint(d,"RECORD",&stage)
        try tool(xcrun,["xctrace","record","--template",template.path,"--output",trace.path,"--time-limit","60s","--launch","--",probe.path]+cmd,d.appendingPathComponent("record.log"),100)
        try checkpoint(d,"TAIL",&stage)
        var post:String?
        do {post=try ping(d,probe,"post",obs)}
        catch Stop.observer {missedTail=true}
        catch Stop.sentinelDisabled {missedTail=true}
        catch Stop.operation {missedTail=true}
        catch Stop.timeout {missedTail=true}
        if post==pre || !obs.isRunning {missedTail=true}
        if obs.isRunning {obs.interrupt()}
        for _ in 0..<40 {
            if !obs.isRunning {break}
            Thread.sleep(forTimeInterval:0.1)
        }
        try require(!obs.isRunning,.observer)
        var pings:Obj=["pre":pre,"tail_observed":!missedTail]
        if let result=post {pings["post"]=result}
        try save(d.appendingPathComponent("pings.json"),pings)
    }
    try checkpoint(d,"OUTPUT_CHECK",&stage)
    if !test && !traceRequested {try verifyBaseline(receipt,dir,order,orderHash)}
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
              let lo=row["start_ns"] as? UInt64,let hi=row["end_ns"] as? UInt64,lo<hi,
              let ns=row["predict_ns"] as? UInt64,ns==hi-lo else {throw Stop.invalid}
        if !test {
            let policy=(i%2==order[i/2]) ? "CPU_AND_NE" : "CPU_ONLY"
            try require(row["policy"] as? String==policy)
            if traceRequested {
                try require(row["token"] as? String==doc["capture"] as? String && row["signpost_id"] is String)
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
    try save(d.appendingPathComponent("private-output-check.json"),["exact_calls":rows.count])
    if !test {
        try checkpoint(d,"TIMING_RECONCILE",&stage)
        try checkTiming(doc,dir,d,traceRequested)
    }
    var planTimeout=false
    if !test {
        try save(d.appendingPathComponent("post-work-devices.json"),deviceInventory())
        for allow in [false,true] {
            let key=allow ? "PLAN_CPU_NE":"PLAN_CPU"
            try checkpoint(d,key,&stage)
            do {
                let result=try staticPlan(dir.appendingPathComponent("model.mlmodelc"),allow)
                try save(d.appendingPathComponent(key+".json"),result)
            } catch Stop.timeout {
                try save(d.appendingPathComponent(key+".json"),["status":"PLAN_TIMEOUT"])
                planTimeout=true
                break
            }
        }
    }
    var replayError:Error?
    if traceRequested {
        try checkpoint(d,"CLOCK_AND_IDENTITIES",&stage)
        let wanted=try validatedMessages(doc)
        do {
        try checkpoint(d,"OBSERVER_REPLAY",&stage)
        if missedTail { throw Stop.observer }
        guard let tok=doc["capture"] as? String,let pid=doc["producer_pid"] as? Int,pid>0,
              doc["order_sha256"] as? String==orderHash,let controls=doc["controls"] as? [String:[Obj]] else {throw Stop.invalid}
        let lines=try readLines(d.appendingPathComponent("observer.ndjson"),true)
        let pings=try object(d.appendingPathComponent("pings.json"))
        guard let pre=pings["pre"] as? String,let post=pings["post"] as? String,
              let cpu=controls["cpu"]?.first?["token"] as? String,
              let gpu=controls["gpu"]?.first?["token"] as? String,
              Set([pre,cpu,gpu,tok,post]).count==5 else {throw Stop.observer}
        let tokens=[pre,cpu,gpu,tok,post]
        let sequence=lines.compactMap { row -> String? in
            guard let msg=row["eventMessage"] as? String else {return nil}
            return tokens.first(where:{ msg.hasPrefix("v2 cap="+$0+" ") })
        }
        let expectedTokens:[String]=zip(tokens,[2,4,4,64,2]).flatMap{ pair in
            Array(repeating:pair.0,count:pair.1)
        }
        try require(sequence==expectedTokens && checkMarkers(lines,pre,"ping",1) && checkMarkers(lines,post,"ping",1),.observer)
        try require(checkMarkers(lines,tok,"predict",32,pid),.observer)
        for kind in ["cpu","gpu"] {
            guard let c=controls[kind],c.count==2,let unique=c[0]["token"] as? String,
                  c.allSatisfy({$0["route"] as? String==kind && $0["exact"] as? Bool==true && $0["token"] as? String==unique}) else {throw Stop.observer}
            try require(checkMarkers(lines,unique,kind,2,pid),.observer)
        }
        } catch Stop.observer {
            replayError=Stop.observer
            try save(d.appendingPathComponent("observer-failure.json"),["status":"OBSERVER_REPLAY_FAILED"])
        }
        try exportTables(d,d.appendingPathComponent("session.trace"),xcrun,&stage,wanted)
        if let prior=replayError {stage=missedTail ? "TAIL":"OBSERVER_REPLAY";throw prior}
    }
    if planTimeout {stage="PLAN_TIMEOUT";throw Stop.timeout}
    try checkpoint(d,"SEAL",&stage)
    let postProbe=try hex(probe)
    try require(postProbe==probeHash)
    var final=try inventory(dir)
    try require(final.removeValue(forKey:"order.json")==orderHash && final==sourceFiles)
    try save(d.appendingPathComponent("after.json"),profile())
    if !test {
        try require(ProcessInfo.processInfo.thermalState == .nominal && !ProcessInfo.processInfo.isLowPowerModeEnabled,.hardware)
        let powerEnd=d.appendingPathComponent("power-end.txt")
        try tool(URL(fileURLWithPath:"/usr/bin/pmset"),["-g","batt"],powerEnd,5)
        let endText=try small(powerEnd)
        try require(endText.contains("AC Power"),.hardware)
    }
    try save(d.appendingPathComponent("private-sizes.json"),storageSummary(d))
    try save(d.appendingPathComponent("private-inventory.json"),inventory(d))
}
func perform(_ dir:URL,_ test:Bool) -> String {
    var stage="PREFLIGHT"
    var status="STOPPED"
    var reason="NONE"
    let identity=Bundle.main.url(forResource:"manifest",withExtension:"json")
    let commitment=identity.flatMap { try? hex($0) } ?? "UNAVAILABLE"
    do {
        try checkpoint(dir,"PREFLIGHT",&stage)
        try freeSpace(dir)
        try measurement(dir,test,&stage)
        status=test ? "PACKAGE_CPU_EXACT" : (recordingBuild ? "CAPTURE_REQUIRES_REVIEW" : "UNTRACED_CONTROL_OUTPUTS_EXACT")
    } catch {
        if let stop=error as? Stop {reason=String(describing:stop)} else {reason="IO_OR_FORMAT"}
        if reason != "cancelled" && reason != "unreaped" && reason != "storage" {
            try? save(dir.appendingPathComponent("private-sizes.json"),storageSummary(dir))
        }
        try? save(dir.appendingPathComponent("private-error.json"),["stage":stage,"error":String(describing:error)])
    }
    do {
        let finished=(try? object(dir.appendingPathComponent("private-output-check.json"))) ?? [:]
        let screening=(try? object(dir.appendingPathComponent("private-xml-screen.json"))) ?? [:]
        let index=(try? object(dir.appendingPathComponent("tables.json"))) ?? [:]
        let rows=index["tables"] as? [Obj] ?? []
        var coverage=[String:Int]()
        for x in rows {
            guard let code=x["status"] as? String,["planned","outside_filter","exported","time_omitted",
            "disk_omitted","oversize","parse_or_selector_failure","xml_open_failed","unrecognized_schema",
            "export_failed","export_timeout"].contains(code) else {continue}
            coverage[code,default:0]+=1
        }
        try save(dir.appendingPathComponent("return.json"),["schema":"native-control/3","status":status,"stage":stage,"reason":reason,
            "manifest_sha256":commitment,"mode":test ? "PACKAGE":(recordingBuild ? "RECORD":"CHECK"),
            "target_calls":0,"exact_calls":finished["exact_calls"] as? Int ?? -1,
            "event_loss":"UNKNOWN","xml":"UNREVIEWED",
            "literal_missing":screening["missing_literals"] as? Int ?? -1,
            "literal_duplicates":screening["duplicate_literals"] as? Int ?? -1,
            "coreml_rows":screening["coreml_rows"] as? Int ?? -1,"table_status_counts":coverage,"placement":"UNRESOLVED"] as Obj)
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
ask.informativeText="Research preview. Proceed only with approval. No target models or uploads. Save work and use AC power. " + (recordingBuild ? "The trace may include unrelated activity. About 1 min settling, up to 60 s recording, then automatic export and two static plans. A separate plain control pass precedes the trace." : "One plain pass with CPU, GPU and paired model controls, host samples and static plans. No trace or execution attribution.")
ask.addButton(withTitle:"Cancel")
ask.addButton(withTitle:recordingBuild ? "Record controls" : "Check only")
if ask.runModal() != .alertSecondButtonReturn {exit(0)}
let output=try fresh()
let window=NSWindow(contentRect:NSRect(x:0,y:0,width:500,height:110),styleMask:[.titled],backing:.buffered,defer:false)
window.title="Mac Control • private diagnostic"
let label=NSTextField(labelWithString:"Checking prerequisites and running controls. No upload.")
label.frame=NSRect(x:22,y:40,width:460,height:28)
let cancelButton=NSButton(title:"Stop",target:cancellation,action:#selector(Cancellation.request(_:)))
cancelButton.frame=NSRect(x:405,y:5,width:85,height:30)
window.contentView?.addSubview(cancelButton)
window.contentView?.addSubview(label);window.center();window.makeKeyAndOrderFront(nil)
DispatchQueue.global(qos:.userInitiated).async {
    let status=perform(output,false)
    DispatchQueue.main.async {
        window.orderOut(nil)
        let info=NSAlert()
        info.messageText=status=="STOPPED" ? "Stopped. No automatic retry." : (recordingBuild ? "Control capture ready for independent review." : "Control outputs matched. No trace recorded.")
        info.informativeText="No placement is certified. Keep this folder private. No retry or upload."
        info.runModal()
        NSWorkspace.shared.activateFileViewerSelecting([output.appendingPathComponent("return.json")])
        app.terminate(nil)
    }
}
app.run()
