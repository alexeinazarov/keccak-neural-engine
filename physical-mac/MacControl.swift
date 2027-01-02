// Local, control-only app. Never a source of placement verdicts or authorization.
import AppKit
import CoreML
import Metal
import Foundation
import CoreFoundation
import CryptoKit
import Darwin

typealias Obj = [String: Any]
let fm = FileManager.default
let recordingBuild = Bundle.main.url(forResource:"combined",withExtension:"tracetemplate") != nil
enum Stop: Error { case surveySize, input, hardware, approval, blocked, operation, timeout, invalid, observer, storage, cancelled, unreaped, noTools, sentinelDisabled }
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
func tool(_ exe:URL,_ args:[String],_ log:URL,_ seconds:Int,watch:URL?=nil,limit:Int=0) throws {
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
                if let path=watch {
                    for u in [path,log] {
                        if let attrs=try? fm.attributesOfItem(atPath:u.path),
                           let bytes=attrs[.size] as? NSNumber,bytes.intValue>limit {throw Stop.surveySize}
                    }
                }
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
func checkMarkers(_ lines:[Obj],_ t:String,_ kind:String,_ count:Int,_ pid:Int?=nil,readinessOnly:Bool=false) -> Bool {
    // A live sentinel only establishes readiness. Strict replay also requires
    // both edges of each ping to share a positive, integer process ID.
    guard (kind=="ping" && pid==nil) || (!readinessOnly && (pid ?? 0)>0) else {return false}
    var expectedPID=pid
    var actual=[String]()
    let expected=(0..<count).flatMap { i in ["B","E"].map { "v2 cap=\(t) call=\(i) mode=\(kind) phase=\($0)" } }
    let name=kind=="ping" ? "Ready" : (kind=="predict" ? "Prediction" : "KnownControl")
    for item in lines {
        guard let msg=item["eventMessage"] as? String,msg.hasPrefix("v2 cap="+t+" ") else {continue}
        if item["signpostName"] as? String != name || item["eventType"] as? String != "signpostEvent" {return false}
        if !readinessOnly {
            guard let actualPID=observerNumber(item["processID"]), actualPID>0 else {return false}
            if let n=expectedPID, actualPID != n {return false}
            expectedPID=actualPID
        }
        actual.append(msg)
    }
    return actual==expected
}
// Local, diagnostic-only scan. Never supplies input to the strict replay.
// Foundation's JSON parser is not an independent duplicate-key audit.
func observerNumber(_ value:Any?) -> Int? {
    guard let n=value as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID(),
          !["d","f"].contains(String(cString:n.objCType)) else {return nil}
    return Int(n.stringValue)
}

func observerValueKind(_ value:Any) -> String {
    if let n=observerNumber(value) {
        if n==0 {return "ZERO"}
        if n==1 {return "ONE"}
        if n==76 {return "ROSTER_SIZE"}
        return n>0 ? "POSITIVE_INTEGER":"NEGATIVE_INTEGER"
    }
    if let n=value as? NSNumber {
        return CFGetTypeID(n)==CFBooleanGetTypeID() ? "BOOLEAN":"OTHER_NUMBER"
    }
    if value is String {return "STRING"}
    if value is NSNull {return "NULL"}
    if value is [Any] {return "ARRAY"}
    if value is Obj {return "OBJECT"}
    return "UNKNOWN"
}

func observerFailure(_ dir:URL,_ doc:Obj,_ missedTail:Bool,_ replayKind:String) -> Obj {
    var report:Obj=["status":"OBSERVER_REPLAY_FAILED","schema":"standalone-observer-failure/1",
                    "scope":"RETAINED_STREAM_DIAGNOSTIC_ONLY","loss":"UNKNOWN","placement":"UNRESOLVED",
                    "tail_observed":!missedTail,"state":"UNAVAILABLE","scan_reason":"STREAM_FILE_UNAVAILABLE","expected_endpoints":76,
                    "json_basis":"FOUNDATION_OBJECTS_NOT_DUPLICATE_KEY_AUDIT",
                    "replay_reason":replayKind=="STRICT_OBSERVER" ? "STRICT_OBSERVER":"OTHER_REPLAY_ERROR"]
    let path=dir.appendingPathComponent("observer.ndjson")
    do {
        let v=try path.resourceValues(forKeys:[.isRegularFileKey,.isSymbolicLinkKey,.fileSizeKey])
        guard v.isRegularFile==true,v.isSymbolicLink != true,let size=v.fileSize else {return report}
        if size>2*1024*1024 {report["state"]="SCOPE_LIMIT";report["scan_reason"]="BYTE_CAP";return report}
        let f=try FileHandle(forReadingFrom:path)
        defer {try? f.close()}
        let data=try f.read(upToCount:2*1024*1024+1) ?? Data()
        guard data.count<=2*1024*1024 else {report["state"]="SCOPE_LIMIT";report["scan_reason"]="BYTE_CAP";return report}
        guard data.count==size else {report["scan_reason"]="SIZE_CHANGED_OR_SHORT_READ";return report}
        let pieces=data.split(separator:10,omittingEmptySubsequences:false)
        guard pieces.count<=8193 else {report["state"]="SCOPE_LIMIT";report["scan_reason"]="LINE_CAP";return report}
        let terminated=data.last==10
        let lines=terminated ? Array(pieces.dropLast()):pieces
        report["state"]="SCANNED"
        report["scan_reason"]="NONE"
        report["total_lines"]=lines.count
        report["final_lf"]=terminated
        let pingPath=dir.appendingPathComponent("pings.json")
        var pings=Obj()
        if let pv=try? pingPath.resourceValues(forKeys:[.isRegularFileKey,.isSymbolicLinkKey,.fileSizeKey]),
           pv.isRegularFile==true,pv.isSymbolicLink != true,(pv.fileSize ?? Int.max)<=4096 {
            pings=(try? object(pingPath)) ?? [:]
        }
        let controls=doc["controls"] as? [String:[Obj]]
        let roles=["PRE","CPU","GPU","PREDICT","POST"]
        let counts=[1,2,2,32,1]
        let modes=["ping","cpu","gpu","predict","ping"]
        let names=["Ready","KnownControl","KnownControl","Prediction","Ready"]
        let tokens:[String?]=[pings["pre"] as? String,controls?["cpu"]?.first?["token"] as? String,
                             controls?["gpu"]?.first?["token"] as? String,doc["capture"] as? String,pings["post"] as? String]
        func tokenOK(_ t:String) -> Bool {
            t.utf8.count==32 && t.utf8.allSatisfy{(48...57).contains($0) || (97...102).contains($0)}
        }
        let known=tokens.compactMap{$0}.filter{tokenOK($0)}
        let distinct=Set(known).count==known.count
        report["roster_basis"]=distinct && known.count==5 ? "COMPLETE_TOKEN_SET":"INCOMPLETE_OR_CONFLICTING_TOKENS"
        var markers=[String:(Int,Int)]()
        var nextOrdinal=0
        var available=[Bool]()
        var groups=[[String:Int]]()
        for i in roles.indices {
            let present=distinct && (tokens[i].map{tokenOK($0)} ?? false)
            available.append(present)
            groups.append(["expected":2*counts[i],"matched":0,"absent":0,"duplicates":0,
                           "metadata_mismatch":0,"metadata_unresolved":0,"pid_mismatch":0,
                           "pid_unresolved":0,"other_own_message":0])
            if let t=tokens[i],present {
                for call in 0..<counts[i] {
                    for phase in ["B","E"] {
                        let m="v2 cap=\(t) call=\(call) mode=\(modes[i]) phase=\(phase)"
                        markers[m]=(i,nextOrdinal);nextOrdinal+=1
                    }
                }
            }
        }
        var seen=[String:Int](),valid=Set<String>(),sequence=[Int](),issues=[String:Int]()
        var examples=[Obj](),first:Int?,last:Int?,strictFault:Int?
        var pingPids=[Int:Int]()
        let pid=observerNumber(doc["producer_pid"])
        let volume=["count","total","events","signposts"],loss=["dropped","lost","loss","droppedEvents","lossCount"]
        let allowed=["finished"]+volume+loss
        var footer:Obj=["state":"NOT_IDENTIFIED","loss_fields":"NOT_ESTABLISHED"]
        var header="NOT_IDENTIFIED"
        func issue(_ index:Int,_ kind:String) {
            issues[kind,default:0]+=1
            if examples.count<16 {examples.append(["line":index,"kind":kind])}
        }
        for (i,piece) in lines.enumerated() {
            let number=i+1
            guard let text=String(data:piece,encoding:.utf8) else {
                if strictFault==nil {strictFault=number}
                issue(number,"BAD_UTF8");continue
            }
            if text.trimmingCharacters(in:.whitespacesAndNewlines).isEmpty {
                if !text.isEmpty && strictFault==nil {strictFault=number}
                issue(number,"BLANK");continue
            }
            if i==0 && text.hasPrefix("Filtering the log data using ") {header="FILTER_LIKE"}
            if text.hasPrefix("Filtering the log data using ") {
                if strictFault==nil {strictFault=number}
                issue(number,"FILTER_LIKE");continue
            }
            guard let value=try? JSONSerialization.jsonObject(with:Data(piece),options:[.fragmentsAllowed]) else {
                if strictFault==nil {strictFault=number}
                issue(number,"NON_JSON");continue
            }
            guard let row=value as? Obj else {
                if strictFault==nil {strictFault=number}
                issue(number,"NON_OBJECT");continue
            }
            if i==lines.count-1 && !["eventMessage","eventType","subsystem","processID"].contains(where:{row[$0] != nil}) {
                var fields=[String:String]()
                for k in allowed {if let val=row[k] {fields[k]=observerValueKind(val)}}
                if !fields.isEmpty {
                    footer=["state":"OBJECT_TRAILER_CANDIDATE","known_fields":fields,"other_keys":row.count-fields.count,
                            "loss_fields":loss.contains(where:{fields[$0] != nil}) ? "PRESENT_UNQUALIFIED":"NOT_REPORTED"]
                    issue(number,"TRAILER_CANDIDATE");continue
                }
            }
            guard let msg=row["eventMessage"] as? String else {
                issue(number,row["eventMessage"]==nil ? "NO_MESSAGE":"MESSAGE_TYPE");continue
            }
            guard let (group,ordinal)=markers[msg] else {
                if let role=roles.indices.first(where:{j in
                    available[j] && msg.contains("v2 cap="+tokens[j]!)
                }) {
                    groups[role]["other_own_message",default:0]+=1;issue(number,"OWN_OTHER")
                } else {issue(number,msg.contains("v2 cap=") ? "OTHER_CAPTURE":"OTHER_MESSAGE")}
                continue
            }
            first=first ?? number;last=number
            sequence.append(ordinal);seen[msg,default:0]+=1
            if seen[msg,default:0]>1 {issue(number,"DUPLICATE_ENDPOINT")}
            var metadataGood=true
            let checks=[("subsystem","SUBSYSTEM","org.keccak.study"),("category","CATEGORY","Permutation"),
                        ("signpostName","SIGNPOST_NAME",names[group]),("eventType","EVENT_TYPE","signpostEvent")]
            for (key,code,wanted) in checks {
                if let found=row[key] as? String {
                    if found != wanted {metadataGood=false;groups[group]["metadata_mismatch",default:0]+=1;issue(number,code+"_MISMATCH")}
                } else {
                    metadataGood=false;groups[group]["metadata_unresolved",default:0]+=1
                    issue(number,code+(row[key]==nil ? "_MISSING":"_NON_STRING"))
                }
            }
            var pidGood=false
            if let found=observerNumber(row["processID"]),found>0 {
                if group==0 || group==4 {
                    let prior=pingPids[group] ?? found;pingPids[group]=prior
                    pidGood=found==prior
                } else if let wanted=pid,wanted>0 {pidGood=found==wanted}
                if !pidGood {
                    let kind=(group != 0 && group != 4 && (pid ?? 0)<=0) ? "pid_unresolved":"pid_mismatch"
                    groups[group][kind,default:0]+=1;issue(number,kind=="pid_mismatch" ? "PID_MISMATCH":"PID_UNRESOLVED")
                }
            } else {groups[group]["pid_unresolved",default:0]+=1;issue(number,"PID_UNRESOLVED")}
            if pidGood && metadataGood {valid.insert(msg)}
        }
        for (msg,(group,_)) in markers {
            let n=seen[msg,default:0]
            groups[group]["duplicates",default:0]+=max(0,n-1)
            groups[group]["absent",default:0]+=n==0 ? 1:0
            groups[group]["matched",default:0]+=valid.contains(msg) ? 1:0
        }
        var summary=[String:Obj]()
        for i in roles.indices {
            var g=groups[i].mapValues{$0 as Any}
            g["token_basis"]=available[i] ? "AVAILABLE":"UNAVAILABLE"
            if !available[i] {g.removeValue(forKey:"absent");g.removeValue(forKey:"matched")}
            summary[roles[i]]=g
        }
        report["metadata_count_scope"]="FIELD_OCCURRENCES_NOT_ROWS"
        report["groups"]=summary
        report["header"]=header
        report["footer"]=footer
        report["issues"]=issues
        // Preserve first 16 problem locations only. Counts include all scanned lines.
        report["locations"]=examples
        report["location_cap"]=16
        if let n=first {report["first_endpoint_line"]=n}
        if let n=last {report["last_endpoint_line"]=n}
        if let n=strictFault {report["first_non_object_or_unreadable_line"]=n}
        report["observed_own_rows"]=sequence.count
        report["distinct_valid_endpoints"]=valid.count
        report["order"]=available.allSatisfy{$0} && sequence.count==76 && Set(sequence).count==76 ?
            (sequence==Array(0..<76) ? "AS_EXPECTED":"REORDERED"):"INDETERMINATE"
        return report
    } catch {report["scan_reason"]="READ_IO_ERROR";return report}
}

// Local failure diagnostics must never replace a primary stop. Preserve a
// bounded in-memory warning even if the entire output directory is unwritable.
final class DiagnosticWrites {
    enum Kind:String { case observer, export, details, sizes, receipt, verbose, trace }
    private(set) var saved=Set<Kind>()
    private(set) var attempted=Set<Kind>()
    private(set) var issues=[String]()
    var validatedSetup:[String]?
    private(set) var surveySetup:[String]?
    func receiptSaved(_ reason:String) {
        guard !["cancelled","storage","unreaped"].contains(reason),
              !issues.contains(where:{$0.hasPrefix("receipt:")}) else {return}
        surveySetup=validatedSetup
    }
    func failed(_ kind:Kind,_ error:Error) {
        let why:String
        switch (error as? CocoaError)?.code {
        case .fileWriteFileExists: why="ALREADY_EXISTS"
        case .fileWriteOutOfSpace: why="OUT_OF_SPACE"
        case .fileWriteNoPermission: why="PERMISSION"
        default: why="IO_OR_FORMAT"
        }
        issues.append(kind.rawValue+":"+why)
    }
    func checked(_ kind:Kind,_ operation:() throws -> Void) throws {
        attempted.insert(kind)
        do {try operation();saved.insert(kind)} catch {failed(kind,error);throw error}
    }
    func attempt(_ kind:Kind,_ operation:() throws -> Void) {
        // checked has already recorded the failure. Preserve the caller's stop.
        do {try checked(kind,operation)} catch {return}
    }
    var warning:String {
        issues.isEmpty ? "" : " Incomplete local diagnostics: "+issues.joined(separator:", ")+"."
    }
}

// Exercise the same ordering, strict reader and recovery path with real files
// in the native contract. Only the checkpoint and Instruments are injected.
func replayAndExport(_ d:URL,_ doc:Obj,_ orderHash:String,_ missedTail:Bool,
                     _ stage:inout String,_ diagnostics:DiagnosticWrites,
                     begin:(inout String) throws -> Void,
                     export:(inout String) throws -> Void) throws {
    var replayError:Error?
    do {
        try begin(&stage)
        if missedTail { throw Stop.observer }
        guard let tok=doc["capture"] as? String,let pid=observerNumber(doc["producer_pid"]),pid>0,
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
    } catch {
        if let stop=error as? Stop, stop == .cancelled || stop == .unreaped {throw error}
        replayError=error
        let reason=(error as? Stop)==Stop.observer ? "STRICT_OBSERVER":"OTHER_REPLAY_ERROR"
        diagnostics.attempt(.observer) {
            try save(d.appendingPathComponent("observer-failure.json"),observerFailure(d,doc,missedTail,reason))
        }
    }
    do {
        try export(&stage)
    } catch {
        diagnostics.attempt(.export) {
            try save(d.appendingPathComponent("private-export-failure.json"),
                     ["stage":stage,"error":String(describing:error)])
        }
        if let stop=error as? Stop, stop == .cancelled || stop == .unreaped {throw error}
        if replayError==nil {throw error}
    }
    if let prior=replayError {stage=missedTail ? "TAIL":"OBSERVER_REPLAY";throw prior}
}

func ping(_ dir:URL,_ probe:URL,_ stage:String,_ observer:Process) throws -> String {
    try require(observer.isRunning,.observer)
    let t=token()
    try tool(probe,["--signpost-ping",t],dir.appendingPathComponent(stage+".txt"),6)
    for _ in 0..<20 {
        Thread.sleep(forTimeInterval:0.1)
        if checkMarkers(try readLines(dir.appendingPathComponent("observer.ndjson")),t,"ping",1,readinessOnly:true) {return t}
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
// Verbose mode only: spelling hints from declared names and XML shape, not an Apple decoder.
let verboseHints:[String:[String]]=[
    "scheduler":["scheduler","scheduling","schedule","context-switch","contextswitch"],
    "thread_state":["thread-state","thread-status","run-state","threadstate"],
    "wait":["wait","waiting","wait-reason","blocked","block-reason","wakeup","wake-up"],
    "backtrace":["backtrace","stacktrace","call-stack","callstack","stack"],
    "process":["process","pid","processid","process-id"],
    "thread":["thread","tid","threadid","thread-id"]
]
func verboseKinds(_ name:String)->Set<String> {
    guard name.utf8.count<=128 else {return []}
    let normalized=name.lowercased().split(whereSeparator:{!$0.isASCII || (!$0.isLetter && !$0.isNumber)}).joined(separator:"-")
    let bounded="-"+normalized+"-"
    return Set(verboseHints.keys.filter{key in
        verboseHints[key]!.contains(where:{bounded.contains("-"+$0+"-")})
    })
}
// Collect counts only. Schema/column spellings and values are never emitted.
final class VerboseColumns {
    private var schema=0,col=0,mnemonic=0
    private var text="",long=false
    private var columns=[Set<String>](),seen=[Bool]()
    private var slots=Set<String>(),refs=Set<String>(),fmts=Set<String>(),texts=Set<String>()
    private var direct=Set<String>(),directDepth=0
    private var slotCounts=[String:Int](),refCounts=[String:Int](),fmtCounts=[String:Int](),textCounts=[String:Int]()
    private var overflow=false,mismatch=false
    func start(_ tag:String,_ d:Int,_ node:Int,_ row:Int,_ field:Int,_ attrs:[String:String]) {
        if tag=="schema" && d==node+1 {schema=d}
        else if schema>0 && d==schema+1 && tag=="col" {
            if columns.count>=128 {overflow=true;return}
            columns.append([]);seen.append(false);col=d
        } else if col>0 && d==col+1 && tag=="mnemonic" {
            if seen.last==true {mismatch=true}
            mnemonic=d;text="";long=false
        }
        if mnemonic>0 && d>mnemonic {mismatch=true}
        if row>0 && d==row && tag=="row" {slots=[];refs=[];fmts=[];texts=[]}
        else if row>0 && d==row+1 && field>0 && field<=columns.count {
            let kinds=columns[field-1]
            direct=kinds;directDepth=d
            slots.formUnion(kinds)
            if attrs["ref"] != nil {refs.formUnion(kinds)}
            if let fmt=attrs["fmt"],!fmt.isEmpty {fmts.formUnion(kinds)}
        }
    }
    func characters(_ value:String,_ depth:Int) {
        if directDepth==depth && depth>0 && !direct.isEmpty &&
            !value.trimmingCharacters(in:.whitespacesAndNewlines).isEmpty {texts.formUnion(direct)}
        if mnemonic==depth && mnemonic>0 && !long {
            if text.utf8.count+value.utf8.count<=128 {text+=value}
            else {long=true;text=""}
        }
    }
    func end(_ tag:String,_ d:Int,_ row:Int,_ field:Int) {
        if directDepth==d {directDepth=0;direct=[]}
        if mnemonic==d && tag=="mnemonic" {
            if !columns.isEmpty && !long {columns[columns.count-1]=verboseKinds(text);seen[seen.count-1]=true}
            else {mismatch=true}
            mnemonic=0;text=""
        }
        if col==d && tag=="col" {col=0}
        if schema==d && tag=="schema" {schema=0}
        if row>0 && d==row && tag=="row" {
            if field != columns.count {mismatch=true}
            for k in slots {slotCounts[k,default:0]+=1}
            for k in refs {refCounts[k,default:0]+=1}
            for k in fmts {fmtCounts[k,default:0]+=1}
            for k in texts {textCounts[k,default:0]+=1}
        }
    }
    var evidence:Obj {
        guard !overflow,!columns.isEmpty,!mismatch,seen.allSatisfy({$0}) else {
            return ["state":overflow ? "COLUMN_LIMIT":(columns.isEmpty ? "NO_DECLARED_MNEMONICS":"LAYOUT_UNRESOLVED")]
        }
        var counts=[String:Obj]()
        for key in verboseHints.keys {
            let n=columns.filter{$0.contains(key)}.count
            if n>0 {
                counts[key]=["declared_columns":n,"rows_with_column_slot":slotCounts[key,default:0],
                             "rows_with_direct_ref":refCounts[key,default:0],"rows_with_direct_fmt":fmtCounts[key,default:0],
                             "rows_with_direct_text":textCounts[key,default:0]]
            }
        }
        return ["state":"STRUCTURE_ONLY","hints":counts]
    }
}
// Exact candidate declaration and direct row slots, not a semantic decoder.
// Only attached to an already selected ordinary export. No payload is reported.
final class ANECandidateShape {
    static let name="ane-hw-intervals-internal"
    private static let mnemonics=["start","duration","channel-name","event-depth","event-label","state","color"]
    private static let types=["start-time","duration","ane-event-name","metal-nesting-level","formatted-label","gpu-state","render-buffer-depth"]
    private var declaration=false,invalid=false
    private var col=0,child=0,textDepth=0,text=""
    func start(_ tag:String,_ d:Int,_ node:Int,_ row:Int,_ field:Int,_ attrs:[String:String]) {
        if node==0 {return}
        if d==node+1 {
            if tag=="schema" && attrs["name"]==Self.name && !declaration {declaration=true}
            else if tag != "row" {invalid=true}
            else if col != 7 {invalid=true}
        } else if row==0 {
            if d==node+2 {
                if tag != "col" || col>=7 {invalid=true}
                col+=1;child=0
            } else if d==node+3 {
                let fields=["mnemonic","name","engineering-type"]
                if child>=fields.count || tag != fields[child] {invalid=true}
                child+=1
                if tag=="mnemonic" || tag=="engineering-type" {textDepth=d;text=""}
            } else if d>node+3 {invalid=true}
        } else if d==row+1 {
            if field<1 || field>7 || tag != Self.types[field-1] {invalid=true}
        }
    }
    func characters(_ value:String,_ depth:Int) {
        if textDepth>0 && textDepth==depth {
            if text.utf8.count+value.utf8.count<=128 {text+=value}
            else {invalid=true;textDepth=0;text=""}
        }
    }
    func end(_ tag:String,_ d:Int,_ node:Int,_ row:Int,_ field:Int) {
        if textDepth==d {
            if col<1 || col>7 {invalid=true}
            else if text != (tag=="mnemonic" ? Self.mnemonics[col-1]:Self.types[col-1]) {invalid=true}
            textDepth=0;text=""
        }
        if node>0 && row==0 && d==node+2 && tag=="col" && child != 3 {invalid=true}
        if row>0 && d==row && field != 7 {invalid=true}
    }
    var recognized:Bool {declaration && col==7 && !invalid}
}
func verboseTrace(_ rows:[Obj],_ columns:[Int:Obj],_ returned:Set<Int>,_ reconciled:Bool,_ aneShapes:[Int:Bool]=[:])->Obj {
    let exported=rows.filter{$0["status"] as? String=="exported"}
    let bound=exported.filter{$0["selector_echo"] as? Bool==true && $0["rows"] is Int}
    var families=[String:Obj]()
    for key in verboseHints.keys.sorted() {
        let advertised=rows.indices.filter{verboseKinds(rows[$0]["schema"] as? String ?? "").contains(key)}
        let selected=advertised.filter{rows[$0]["xpath"] is String}
        let parsed=advertised.filter{rows[$0]["status"] as? String=="exported" && rows[$0]["rows"] is Int}
        let candidates=parsed.filter{rows[$0]["selector_echo"] as? Bool==true}
        var states=[String:Int]()
        let known=["planned","outside_filter","exported","time_omitted","disk_omitted","oversize",
                   "parse_or_selector_failure","xml_open_failed","unrecognized_schema","export_failed","export_timeout"]
        for i in advertised {
            let code=rows[i]["status"] as? String ?? ""
            states[known.contains(code) ? code:"UNKNOWN",default:0]+=1
        }
        var fieldTables=0,fieldCols=0,fieldSlots=0,fieldRefs=0,fieldFmts=0,fieldTexts=0
        for (i,detail) in columns where rows.indices.contains(i) &&
            rows[i]["status"] as? String=="exported" && rows[i]["selector_echo"] as? Bool==true {
            guard let h=detail["hints"] as? [String:Obj],let values=h[key] else {continue}
            fieldTables+=1;fieldCols+=values["declared_columns"] as? Int ?? 0
            fieldSlots+=values["rows_with_column_slot"] as? Int ?? 0
            fieldRefs+=values["rows_with_direct_ref"] as? Int ?? 0
            fieldFmts+=values["rows_with_direct_fmt"] as? Int ?? 0
            fieldTexts+=values["rows_with_direct_text"] as? Int ?? 0
        }
        families[key]=["toc_name_hint_tables":advertised.count,"selected_name_hint_tables":selected.count,
                       "diagnostic_only_name_hint_tables":selected.filter{rows[$0]["diagnostic_only"] as? Bool==true}.count,
                       "tool_success_name_hint_tables":advertised.filter{returned.contains($0)}.count,
                       "parsed_name_hint_tables":parsed.count,"selector_echo_name_hint_tables":candidates.count,
                       "empty_name_hint_tables":candidates.filter{rows[$0]["rows"] as? Int==0}.count,
                       "nonempty_name_hint_tables":candidates.filter{(rows[$0]["rows"] as? Int ?? 0)>0}.count,
                       "row_elements_in_echo_name_hint_tables":candidates.reduce(0){$0+(rows[$1]["rows"] as? Int ?? 0)},
                       "name_hint_status_counts":states,
                       "tables_with_mnemonic_hint":fieldTables,"declared_mnemonic_hint_columns":fieldCols,
                       "row_slots_in_mnemonic_hint_tables":fieldSlots,
                       "rows_with_direct_ref_in_hint_fields":fieldRefs,"rows_with_direct_fmt_in_hint_fields":fieldFmts,
                       "rows_with_direct_text_in_hint_fields":fieldTexts]
    }
    var columnStates=[String:Int]()
    for (i,v) in columns where rows.indices.contains(i) && rows[i]["selector_echo"] as? Bool==true {
        let state=v["state"] as? String ?? ""
        columnStates[["STRUCTURE_ONLY","COLUMN_LIMIT","NO_DECLARED_MNEMONICS","LAYOUT_UNRESOLVED"].contains(state) ? state:"UNKNOWN",default:0]+=1
    }
    var aneCounts=["RECOGNIZED_ROWS_OWNERSHIP_UNKNOWN":0,"RECOGNIZED_EMPTY":0,"UNRECOGNIZED_STRUCTURE":0,"UNAVAILABLE":0]
    var candidateRows=0,advertisedANE=0
    for i in rows.indices where rows[i]["schema"] as? String==ANECandidateShape.name {
        advertisedANE+=1
        if rows[i]["status"] as? String=="exported",rows[i]["selector_echo"] as? Bool==true,
           let n=rows[i]["rows"] as? Int,let shape=aneShapes[i] {
            if shape {
                aneCounts[n>0 ? "RECOGNIZED_ROWS_OWNERSHIP_UNKNOWN":"RECOGNIZED_EMPTY",default:0]+=1
                candidateRows+=n
            } else {aneCounts["UNRECOGNIZED_STRUCTURE",default:0]+=1}
        } else {aneCounts["UNAVAILABLE",default:0]+=1}
    }
    let aneCandidate:Obj=["advertised_tables":advertisedANE,"table_states":aneCounts,
                          "recognized_row_elements":candidateRows,"scope":"SHAPE_ONLY",
                          "ownership":"UNKNOWN","operation_mapping":"UNESTABLISHED","placement":"UNRESOLVED"]
    return ["toc_reconciled":reconciled,"toc_table_instances":rows.count,
            "tool_success_instances":returned.count,"parsed_export_instances":exported.filter{$0["rows"] is Int}.count,
            "selector_echo_instances":bound.count,"column_scan_status_counts":columnStates,
            "hints_overlap":true,"counts_mean":"XML_STRUCTURE_AND_NAME_HINTS_ONLY",
            "hints":families,"ane_interval_candidate":aneCandidate,"request_device_join":"UNVERIFIED","placement":"UNRESOLVED","event_loss":"UNKNOWN",
            "limitation":"Counts are provisional until toc_reconciled is true. Not a semantic decoder. Empty, absent, unselected, timed-out or rejected tables do not prove missing activity. References are opaque. Rows may describe unrelated processes or repeated projections."]
}
struct ControlOptions {
    let package:Bool,verbose:Bool
    static func parse(_ args:[String])->ControlOptions? {
        if args.isEmpty {return ControlOptions(package:false,verbose:false)}
        if args==["--package-test"] {return ControlOptions(package:true,verbose:false)}
        if args==["--vvv"] {return ControlOptions(package:false,verbose:true)}
        if args==["--vvv","--package-test"] || args==["--package-test","--vvv"] {
            return ControlOptions(package:true,verbose:true)
        }
        return nil
    }
}
func verboseHost(_ flag:Int32?)->String {
    flag==1 ? "HYPERVISOR_FLAG_SET":(flag==0 ? "HYPERVISOR_FLAG_CLEAR":"HYPERVISOR_STATUS_UNAVAILABLE")
}
// No coercion of JSON booleans, floating point, negatives or out-of-range values.
func verboseUInt(_ value:Any?)->UInt64? {
    guard let n=value as? NSNumber,CFGetTypeID(n) != CFBooleanGetTypeID(),
          ["c","C","s","S","i","I","l","L","q","Q"].contains(String(cString:n.objCType))
          else {return nil}
    return UInt64(n.stringValue)
}
func verboseTrue(_ value:Any?)->Bool {
    guard let n=value as? NSNumber,CFGetTypeID(n)==CFBooleanGetTypeID() else {return false}
    return n.boolValue
}
func verboseGapCPU(_ value:Any?,_ wall:UInt64)->Obj {
    guard let sample=value as? Obj,sample["status"] as? String=="SAMPLED",
          let lower=verboseUInt(sample["elapsed_lower_ns"]),let upper=verboseUInt(sample["elapsed_upper_ns"]),
          let process=verboseUInt(sample["process_ns"]),let caller=verboseUInt(sample["thread_ns"]),
          lower<=upper,upper<=wall,caller<=upper else {
        return ["status":"UNKNOWN"]
    }
    return ["status":"SAMPLED","process_ns":process,"caller_ns":caller,
            "elapsed_lower_ns":lower,"elapsed_upper_ns":upper,
            "process_exceeds_wall":process>wall,"flat_is_not_zero_work":true]
}
let verboseCounterKeys:[String:String]=[
    "voluntary_switches":"voluntary_switches_raw","involuntary_switches":"involuntary_switches_raw",
    "minor_faults":"minor_faults_raw","major_faults":"major_faults_raw"
]
func verboseCounters(_ rows:[Obj],_ first:UInt64,_ last:UInt64)->Obj {
    var samples=[Obj](),previous=first,problem="NONE"
    for r in rows {
        guard let a=verboseUInt(r["start_ns"]),let z=verboseUInt(r["end_ns"]),first<=a,a<z,z<=last else {
            problem="SAMPLE_CLOCK_UNRESOLVED";break
        }
        for side in ["host_before","host_after"] {
            guard let h=r[side] as? Obj,verboseTrue(h["rusage_ok"]),
                  let lo=verboseUInt(h["lo_ns"]),let hi=verboseUInt(h["hi_ns"]) else {
                problem="MISSING_OR_INVALID_SAMPLE";break
            }
            guard previous<=lo,lo<=hi,hi<=last,side=="host_before" ? hi<=a:lo>=z else {
                problem="SAMPLE_CLOCK_UNRESOLVED";break
            }
            previous=hi;samples.append(h)
        }
        if problem != "NONE" {break}
    }
    let complete=rows.count==32 && samples.count==64 && problem=="NONE"
    var counters=[String:Obj]()
    for (name,key) in verboseCounterKeys {
        let sequence=samples.compactMap{verboseUInt($0[key])}
        guard complete,sequence.count==64 else {
            counters[name]=["status":"INCOMPLETE","valid_counter_values":sequence.count]
            continue
        }
        guard let lo=sequence.first,let hi=sequence.last else {continue}
        var increments=[UInt64](),valid=true
        for (a,b) in zip(sequence,sequence.dropFirst()) {
            if b<a {valid=false;break}
            increments.append(b-a)
        }
        guard valid,hi>=lo,let smallest=increments.min(),let largest=increments.max() else {
            counters[name]=["status":"UNKNOWN_NONMONOTONE","valid_counter_values":64]
            continue
        }
        let change=hi-lo
        counters[name]=["status":change==0 ? "FLAT_UNINFORMATIVE":"CHANGED","valid_counter_values":64,
                         "min_variation_from_first":UInt64(0),"max_variation_from_first":change,
                         "min_adjacent_delta":smallest,"max_adjacent_delta":largest]
    }
    return ["scope":"PROCESS_WIDE_GETRUSAGE_SELF","expected_samples":64,
            "valid_prefix_samples":samples.count,"sample_state":complete ? "COMPLETE":(problem=="NONE" ? "INCOMPLETE":problem),
            "counters":counters,"limitation":"Cumulative process-wide counters, not a caller or per-gap event trace. Flat, incomplete, or unknown cannot establish zero switches or faults."]
}
final class VerboseTiming {
    private var passes=[String:Obj]()
    func accept(_ step:String,_ rows:[Obj],_ first:UInt64,_ last:UInt64,
                _ after:Int,_ wall:UInt64,_ pacingTotal:UInt64,_ parts:[String:UInt64]) {
        guard step=="plain" || step=="record" else {return}
        if passes[step] != nil {passes[step]=["status":"DUPLICATE_RECONCILIATION"];return}
        guard rows.count==32,after>=0,after<31,
              let request=verboseUInt(rows[after+1]["pacing_request_ns"]),
              let pace=parts["pacing_window_ns"] else {
            passes[step]=["status":"UNRESOLVED"];return
        }
        let gap:Obj=["after_call_zero_based":after,"before_call_zero_based":after+1,"wall_ns":wall,
                     "pacing_requested_ns":request,"pacing_window_ns":pace,
                     "cpu":verboseGapCPU(rows[after+1]["gap_cpu"],wall)]
        passes[step]=["status":"TIMING_RECONCILED","calls":32,"largest_gap":gap,
                      "total_requested_pacing_ns":pacingTotal,
                      "process_counter_variation":verboseCounters(rows,first,last),
                      "limitation":"Gap CPU is an interior, bracketed sample, not the entire gap. Process CPU may exceed wall on multiple cores. Caller CPU and the explicit pacing window do not establish device work, blocking, or scheduler causes."]
    }
    var evidence:Obj {
        ["plain":passes["plain"] ?? ["status":"NOT_RECONCILED"],
         "record":passes["record"] ?? ["status":"NOT_RECONCILED"]]
    }
}
func verboseReport(_ state:String,_ host:String,_ stage:String,_ trace:Obj?,_ timing:VerboseTiming?=nil)->Obj {
    ["schema":"native-verbose/1","scope":"CONTROL_ONLY","mode":state,"host":host,"stopped_or_finished_at":stage,
     "recording_scope":trace==nil ? (state=="PACKAGE" ? "PACKAGE_TEST_NO_TRACE":(state=="CHECK" ? "NO_RECORDING_TEMPLATE":"NO_TRACE_REPORT")):"SAME_CONTROL_TRACE_ONLY",
     "trace":trace ?? ["status":"NOT_INSPECTED"],
     "host_timing":timing?.evidence ?? VerboseTiming().evidence,
     "placement":"UNRESOLVED","event_loss":"UNKNOWN","request_device_join":"UNVERIFIED",
     "host_limit":"A virtualized guest may not expose physical scheduler or accelerator telemetry. The hypervisor flag does not establish missing hardware features. No trace in package-test mode; do not treat it as a physical measurement.",
     "capture_limit":"No extra recording, permissions, capture profile or export budget. Verbose mode prioritizes candidate names within the optional export budget; candidate-only exports may compete for time but never satisfy strict gates. Table names, row counts, and mnemonic spellings are not event or process attribution."]
}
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
    var surveyDeadline:Double?
    var verboseColumns:VerboseColumns?
    var aneShape:ANECandidateShape?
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
        if let end=surveyDeadline, ProcessInfo.processInfo.systemUptime>=end || (try? cancellation.check())==nil {
            reject(p);return
        }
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
        verboseColumns?.start(tag,depth,node,row,column,attrs)
        aneShape?.start(tag,depth,node,row,column,attrs)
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
        verboseColumns?.characters(s,depth)
        aneShape?.characters(s,depth)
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
        verboseColumns?.end(tag,depth,row,column)
        aneShape?.end(tag,depth,node,row,column)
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
          let token=receipt["capture"] as? String,let pid=observerNumber(receipt["producer_pid"]),pid>0,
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
func exportTables(_ d:URL,_ trace:URL,_ xcrun:URL,_ stage:inout String,_ wanted:Set<String>,verbose:Bool=false,diagnostics:DiagnosticWrites=DiagnosticWrites()) throws {
    var rows=[Obj](),columnEvidence=[Int:Obj](),reconciled=false
    var returned=Set<Int>()
    var aneShapes=[Int:Bool]()
    defer {
        if verbose {
            diagnostics.attempt(.trace) {
                try save(d.appendingPathComponent("private-verbose-trace.json"),verboseTrace(rows,columnEvidence,returned,reconciled,aneShapes))
            }
        }
    }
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
    var counts=[String:Int]()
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
    // First establish the original mandatory and optional set. Additional verbose candidates
    // are diagnostics only and use the exact same saved trace and existing export budget.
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
    var candidates=[Int]()
    let optional=selected.filter{!urgent.contains($0)}
    if verbose {
        for i in tables.list.indices where !urgent.contains(i) {
            let (rid,name)=tables.list[i]
            guard !verboseKinds(name).isEmpty else {continue}
            if optional.contains(i) {candidates.append(i)}
            else if rows[i]["status"] as? String=="outside_filter",
                    let pos=rows[i]["instance"] as? Int {
                let key=rid+"/"+name
                let suffix=(lens[key]?.count ?? 0)>1 ? "[\(pos)]":""
                rows[i]["xpath"]="/trace-toc/run[@number=\"\(rid)\"]/data/table[@schema=\"\(name)\"]"+suffix
                rows[i]["status"]="planned";rows[i]["diagnostic_only"]=true
                candidates.append(i)
            }
        }
        try persist()
    }
    var optionalUntil:Double?
    for i in urgent+candidates+optional.filter({!candidates.contains($0)}) {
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
            if verbose {returned.insert(i)}
        } catch Stop.timeout {rows[i]["status"]="export_timeout"}
          catch Stop.operation {rows[i]["status"]="export_failed"}
        let completed=ProcessInfo.processInfo.systemUptime
        rows[i]["elapsed_ms"]=Int((completed-begin)*1000)
        rows[i]["tool_ms"]=Int((completed-issued)*1000)
        rows[i]["over_global_at_return"]=completed>start+140
        rows[i]["before_hash_ms"]=Int((completed-start)*1000)
        if rows[i]["status"] as? String=="exported" {
            if rows[i]["diagnostic_only"] as? Bool==true && !fm.fileExists(atPath:path.path) {
                rows[i]["status"]="xml_open_failed";try persist();continue
            }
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
                if verbose {
                    screen.verboseColumns=VerboseColumns()
                    if tables.list[i].1==ANECandidateShape.name {screen.aneShape=ANECandidateShape()}
                }
                if let p=XMLParser(contentsOf:path) {
                    p.delegate=screen;p.shouldResolveExternalEntities=false
                    if p.parse() && p.parserError==nil && screen.complete {
                        rows[i]["rows"]=screen.rows
                        if primary.suffix(2).contains(tables.list[i].1.lowercased()) && screen.hasContent {
                            coreContent=true
                        }
                        rows[i]["selector_echo"]=screen.echo
                        if let detail=screen.verboseColumns {columnEvidence[i]=detail.evidence}
                        if let shape=screen.aneShape {aneShapes[i]=shape.recognized}
                        if !screen.echo && rows[i]["diagnostic_only"] as? Bool != true {selectorGap=true}
                        let hits=screen.echoes.compactMap{$0["tag"] as? String}
                        if rows[i]["diagnostic_only"] as? Bool != true {echoes.formUnion(hits)}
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
    reconciled=true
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
    try require(rows.allSatisfy{$0["diagnostic_only"] as? Bool==true ||
        ["outside_filter","exported"].contains($0["status"] as? String ?? "")})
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
// Diagnostic only. Called after the strict receipt has been finalized.
// The claim is local and exclusive: a partial attempt is not silently retried.
func surveyOnce(_ d:URL,_ claim:URL,_ xcrun:URL,seconds:Double=360,limit:Int=64*1024*1024) throws ->String {
    let toc=d.appendingPathComponent("toc.xml")
    let source=d.appendingPathComponent("tables.json")
    let trace=d.appendingPathComponent("session.trace")
    let info=try fm.attributesOfItem(atPath:source.path)
    let traceInfo=try fm.attributesOfItem(atPath:trace.path)
    try require(info[.type] as? FileAttributeType == .typeRegular &&
                traceInfo[.type] as? FileAttributeType == .typeDirectory)
    let index=try object(source)
    let until=ProcessInfo.processInfo.systemUptime+seconds
    let tables=Tables()
    guard fm.fileExists(atPath:trace.path),
          let attrs=try? fm.attributesOfItem(atPath:toc.path),attrs[.type] as? FileAttributeType == .typeRegular,
          (attrs[.size] as? NSNumber)?.intValue ?? Int.max <= 16_777_216,
          let prior=index["tables"] as? [Obj],
          let stamp=index["toc_sha256"] as? String,
          try hex(toc)==stamp,let xml=XMLParser(contentsOf:toc) else {throw Stop.invalid}
    xml.delegate=tables;xml.shouldResolveExternalEntities=false
    try require(xml.parse() && xml.parserError==nil && tables.complete && prior.count==tables.list.count)
    for (i,pair) in tables.list.enumerated() {
        try require(prior[i]["ordinal"] as? Int==i+1 && prior[i]["schema"] as? String==pair.1 &&
                    prior[i]["run"] as? String==pair.0)
    }
    try cancellation.check()
    try freeSpace(d)
    do {try save(claim,["schema":"control-survey-claim/1"])}
    catch {if fm.fileExists(atPath:claim.path) {return "ALREADY_CLAIMED"};throw error}
    var result=[Obj](),halt:String?
    var counts=[String:Int]()
    let totals=Dictionary(grouping:tables.list,by:{$0.1})
    func scan(_ i:Int,_ xpath:String,_ row:inout Obj)throws->String {
        let scratch=d.appendingPathComponent("survey-"+UUID().uuidString)
        try folder(scratch)
        let fd=open(scratch.path,O_RDONLY|O_DIRECTORY|O_NOFOLLOW)
        guard fd>=0 else {throw Stop.storage}
        let path=scratch.appendingPathComponent("sample.xml")
        let log=scratch.appendingPathComponent("sample.log")
        defer {
            // Never recurse into an unexpected directory or follow a replaced path.
            for u in [path,log] {
                if unlinkat(fd,u.lastPathComponent,0) != 0 && errno != ENOENT {halt="CLEANUP_FAILED"}
            }
            _=close(fd)
            if rmdir(scratch.path) != 0 {halt="CLEANUP_FAILED"}
        }
        let remaining=min(30,Int(until-ProcessInfo.processInfo.systemUptime))
        guard remaining>=1 else {halt="TIME_BUDGET";return "TIME_BUDGET"}
        let args=["xctrace","export","--input",trace.path,"--xpath",xpath,"--output",path.path]
        try tool(xcrun,args,log,remaining,watch:path,limit:limit)
        guard let meta=try? fm.attributesOfItem(atPath:path.path),meta[.type] as? FileAttributeType == .typeRegular,
              let bytes=meta[.size] as? NSNumber else {return "OUTPUT_UNAVAILABLE"}
        row["bytes"]=bytes
        guard bytes.intValue<=limit else {return "SIZE_LIMIT"}
        guard let p=XMLParser(contentsOf:path),let s=XMLScreen(xpath,[],toc:tables,index:i) else {return "OPEN_FAILED"}
        s.verboseColumns=VerboseColumns();s.surveyDeadline=until
        p.delegate=s;p.shouldResolveExternalEntities=false
        let parsed=p.parse()
        try cancellation.check()
        if ProcessInfo.processInfo.systemUptime>=until {halt="TIME_BUDGET";return "PARSE_TIMEOUT"}
        guard parsed,p.parserError==nil,s.complete else {return "XML_OR_BINDING_FAILED"}
        guard s.echo else {return "SELECTOR_MISSING"}
        row["rows"]=s.rows
        row["columns"]=s.verboseColumns?.evidence
        return s.rows==0 ? "EMPTY":"NONEMPTY"
    }
    for (i,pair) in tables.list.enumerated() {
        let (run,name)=pair
        counts[name,default:0]+=1
        let instance=counts[name] ?? 0
        var item:Obj=["ordinal":i+1,"instance":instance,"hints":verboseKinds(name).sorted()]
        let previous=prior[i]["status"] as? String ?? ""
        let ordinary=d.appendingPathComponent("table-\(i).xml")
        let attrs=try? fm.attributesOfItem(atPath:ordinary.path)
        if ["exported","oversize","parse_or_selector_failure","xml_open_failed","export_failed","export_timeout"].contains(previous) {
            let prefix=attrs?[.type] as? FileAttributeType == .typeRegular ? "RETAINED_":"PRIOR_NO_FILE_"
            item["status"]=prefix+previous.uppercased()
            if let n=prior[i]["rows"] as? Int {item["rows"]=n}
            if let echo=prior[i]["selector_echo"] as? Bool {item["echo"]=echo}
        } else if attrs != nil || prior[i]["dispatch"] != nil && prior[i]["limit_s"] != nil {
            item["status"]="PRIOR_OUTPUT_UNRESOLVED"
        } else if name.utf8.count>256 || name.range(of:"^[a-zA-Z0-9._-]+\\z",options:.regularExpression)==nil {
            item["status"]="UNSAFE_SELECTOR"
        } else if let reason=halt {item["status"]="SKIPPED_"+reason}
        else {
            let suffix=(totals[name]?.count ?? 0)>1 ? "[\(instance)]":""
            let selector="/trace-toc/run[@number=\"\(run)\"]/data/table[@schema=\"\(name)\"]"+suffix
            do {
                try cancellation.check()
                try freeSpace(d)
                let state=try scan(i,selector,&item)
                item["status"]=state
            } catch Stop.timeout {item["status"]="EXPORT_TIMEOUT"}
              catch Stop.operation {item["status"]="EXPORT_FAILED"}
              catch Stop.surveySize {item["status"]="SIZE_LIMIT"}
              catch {
                if halt==nil {
                    switch error {
                    case Stop.cancelled: halt="CANCELLED"
                    case Stop.storage: halt="STORAGE"
                    case Stop.unreaped: halt="UNREAPED"
                    default: halt="IO_ERROR"
                    }
                }
                item["status"]=halt
              }
        }
        result.append(item)
    }
    let report:Obj=["schema":"control-survey/1","scope":"DIAGNOSTIC_ONLY","placement":"UNRESOLVED",
        "limit_bytes":limit,"budget_s":seconds,"halt":halt ?? "NONE","tables":result]
    try JSONSerialization.data(withJSONObject:report,options:.sortedKeys)
        .write(to:d.appendingPathComponent("private-survey.json"),options:.withoutOverwriting)
    return "INDEX_SAVED"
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
func checkTiming(_ b:Obj,_ dir:URL,_ d:URL,_ traced:Bool,verbose:VerboseTiming?=nil) throws {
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
    verbose?.accept(step,rows,s,e,largestAfter,largest,requestedTotal,largestParts)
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

func measurement(_ d:URL, _ test:Bool, _ stage:inout String,_ diagnostics:DiagnosticWrites,verbose:Bool=false,timing:VerboseTiming?=nil) throws {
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
        diagnostics.validatedSetup=[actual,build,toolchain]
        try checkpoint(d,"BASELINE",&stage)
        let baseline=d.appendingPathComponent("plain.json")
        try tool(probe,["paired",dir.path,baseline.path,"plain","32"],d.appendingPathComponent("plain.log"),120)
        try checkpoint(d,"BASELINE_VERIFY",&stage)
        try verifyBaseline(baseline,dir,order,orderHash)
        try checkTiming(try object(baseline),dir,d,false,verbose:timing)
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
        try checkTiming(doc,dir,d,traceRequested,verbose:timing)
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
    if traceRequested {
        try checkpoint(d,"CLOCK_AND_IDENTITIES",&stage)
        let wanted=try validatedMessages(doc)
        try replayAndExport(d,doc,orderHash,missedTail,&stage,diagnostics,
            begin:{ try checkpoint(d,"OBSERVER_REPLAY",&$0) },
            export:{ try exportTables(d,d.appendingPathComponent("session.trace"),xcrun,&$0,wanted,verbose:verbose,diagnostics:diagnostics) })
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
    if verbose {
        try diagnostics.checked(.verbose) {
            try saveVerbose(d,test,stage,timing,diagnostics.saved.contains(.trace))
        }
    }
    try save(d.appendingPathComponent("private-sizes.json"),storageSummary(d))
    try save(d.appendingPathComponent("private-inventory.json"),inventory(d))
}
func saveVerbose(_ dir:URL,_ test:Bool,_ stage:String,_ timing:VerboseTiming?,_ traceWritten:Bool) throws {
    var flag:Int32=0
    var size=MemoryLayout<Int32>.size
    let result=sysctlbyname("kern.hv_vmm_present",&flag,&size,nil,0)
    let host=verboseHost(result==0 && size==MemoryLayout<Int32>.size ? flag:nil)
    let trace=traceWritten ? (try? object(dir.appendingPathComponent("private-verbose-trace.json"))):nil
    try save(dir.appendingPathComponent("verbose.json"),
             verboseReport(test ? "PACKAGE":(recordingBuild ? "RECORD":"CHECK"),host,stage,trace,timing))
    if test {print("Verbose host: "+host+". Package test records no trace; physical telemetry unmeasured.")}
}
func perform(_ dir:URL,_ test:Bool,_ diagnostics:DiagnosticWrites,verbose:Bool=false) -> String {
    var stage="PREFLIGHT"
    var status="STOPPED"
    var reason="NONE"
    let identity=Bundle.main.url(forResource:"manifest",withExtension:"json")
    let commitment=identity.flatMap { try? hex($0) } ?? "UNAVAILABLE"
    let timing=verbose ? VerboseTiming():nil
    do {
        try checkpoint(dir,"PREFLIGHT",&stage)
        try freeSpace(dir)
        try measurement(dir,test,&stage,diagnostics,verbose:verbose,timing:timing)
        try cancellation.check()
        status=test ? "PACKAGE_CPU_EXACT" : (recordingBuild ? "CAPTURE_REQUIRES_REVIEW" : "UNTRACED_CONTROL_OUTPUTS_EXACT")
    } catch {
        if let stop=error as? Stop {reason=String(describing:stop)} else {reason="IO_OR_FORMAT"}
        if reason != "cancelled" && reason != "unreaped" && reason != "storage" {
            diagnostics.attempt(.sizes) {try save(dir.appendingPathComponent("private-sizes.json"),storageSummary(dir))}
        }
        var detail:Obj=["stage":stage,"error":String(describing:error)]
        if !diagnostics.issues.isEmpty {detail["diagnostic_write_failures"]=diagnostics.issues}
        diagnostics.attempt(.details) {try save(dir.appendingPathComponent("private-error.json"),detail)}
    }
    if verbose && !diagnostics.attempted.contains(.verbose) {
        diagnostics.attempt(.verbose) {
            try saveVerbose(dir,test,stage,timing,diagnostics.saved.contains(.trace))
        }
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
        diagnostics.receiptSaved(reason)
    } catch {diagnostics.failed(.receipt,error);return "STOPPED"}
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
guard let options=ControlOptions.parse(Array(CommandLine.arguments.dropFirst())) else {
    print("Use no arguments, --vvv, --package-test, or --package-test --vvv.");exit(2)
}
if options.package {
    let destination:URL
    do {destination=try fresh()} catch {print("STOPPED");exit(2)}
    let diagnostics=DiagnosticWrites()
    let status=perform(destination,true,diagnostics,verbose:options.verbose)
    if !diagnostics.issues.isEmpty {
        try? FileHandle.standardError.write(contentsOf:Data((diagnostics.warning+"\n").utf8))
    }
    print(status)
    if options.verbose {
        print(diagnostics.saved.contains(.verbose) && fm.fileExists(atPath:destination.appendingPathComponent("verbose.json").path) ?
            "Verbose structural report saved locally; package test records no trace.":"Verbose report unavailable.")
    }
    exit(status=="PACKAGE_CPU_EXACT" ? 0:2)
}
// A normal Quit during measurement asks for a controlled stop. Do not
// let an AppKit success exit race the worker's final receipt.
final class ControlTermination: NSObject, NSApplicationDelegate {
    var running=false
    var completed=false
    func applicationShouldTerminate(_ sender:NSApplication) -> NSApplication.TerminateReply {
        if completed {return .terminateNow}
        if running {
            cancellation.request(nil)
            return .terminateCancel
        }
        exit(2)
    }
}
let app=NSApplication.shared
let terminationGuard=ControlTermination()
app.delegate=terminationGuard
app.setActivationPolicy(.regular)
app.activate(ignoringOtherApps:true)
let ask=NSAlert()
ask.messageText=recordingBuild ? "Record one private control session?" : "Check control outputs without recording?"
ask.informativeText="Research preview. Proceed only with approval. No target models or uploads. Save work and use AC power. " + (recordingBuild ? "The trace may include unrelated activity. About 1 min settling, up to 60 s recording, then automatic export and two static plans. A separate plain control pass precedes the trace." : "One plain pass with CPU, GPU and paired model controls, host samples and static plans. No trace or execution attribution.")
let verboseBox=NSButton(checkboxWithTitle:"Very verbose (private coverage report; no extra recording)",target:nil,action:nil)
verboseBox.state=options.verbose ? .on:.off
verboseBox.sizeToFit()
let surveyBox=NSButton(checkboxWithTitle:"Once per setup: inventory all safe tables (+ up to ~6 min)",target:nil,action:nil)
surveyBox.state = .off
if recordingBuild {
    ask.informativeText+=" Optional inventory uses this same private trace, saves counts and marks this setup locally."
    let stack=NSStackView(views:[verboseBox,surveyBox])
    stack.orientation = .vertical
    stack.alignment = .leading
    stack.setFrameSize(stack.fittingSize)
    ask.accessoryView=stack
} else {ask.accessoryView=verboseBox}
ask.addButton(withTitle:"Cancel")
ask.addButton(withTitle:recordingBuild ? "Record controls" : "Check only")
// Process success is reserved for a completed, requested control.
if ask.runModal() != .alertSecondButtonReturn {exit(2)}
let verbose=verboseBox.state == .on
let surveyRequested=recordingBuild && surveyBox.state == .on
let output:URL
do {output=try fresh()} catch {
    let warning=NSAlert()
    warning.messageText="Stopped before measurement. Private output folder unavailable."
    warning.runModal()
    exit(2)
}
let window=NSWindow(contentRect:NSRect(x:0,y:0,width:500,height:110),styleMask:[.titled],backing:.buffered,defer:false)
window.title="Mac Control • private diagnostic"
let label=NSTextField(labelWithString:"Checking prerequisites and running controls. No upload.")
label.frame=NSRect(x:22,y:40,width:460,height:28)
let cancelButton=NSButton(title:"Stop",target:cancellation,action:#selector(Cancellation.request(_:)))
cancelButton.frame=NSRect(x:405,y:5,width:85,height:30)
window.contentView?.addSubview(cancelButton)
window.contentView?.addSubview(label);window.center();window.makeKeyAndOrderFront(nil)
terminationGuard.running=true
DispatchQueue.global(qos:.userInitiated).async {
    let diagnostics=DiagnosticWrites()
    let status=perform(output,false,diagnostics,verbose:verbose)
    let surveyNote:String
    if surveyRequested {
        do {
            // No re-open of a path that may contain a stale or substituted receipt.
            guard let inputs=diagnostics.surveySetup else {throw Stop.invalid}
            let support=try fm.url(for:.applicationSupportDirectory,in:.userDomainMask,appropriateFor:nil,create:true)
            let identity=try JSONSerialization.data(withJSONObject:inputs)
            let setup=SHA256.hash(data:identity).map{String(format:"%02x",$0)}.joined()
            let claim=support.appendingPathComponent("ControlSurvey-v1-"+setup+".json")
            let outcome=try surveyOnce(output,claim,URL(fileURLWithPath:"/usr/bin/xcrun"))
            surveyNote=outcome=="INDEX_SAVED" ? " See private-survey.json for coverage and omissions.":" Inventory already claimed for this setup."
        } catch {surveyNote=" Inventory unavailable. Strict result unchanged."}
    } else {surveyNote=""}
    let detailSaved=diagnostics.saved.contains(.verbose)
    let warning=diagnostics.warning
    let receiptFailed=diagnostics.issues.contains(where:{$0.hasPrefix("receipt:")})
    DispatchQueue.main.async {
        window.orderOut(nil)
        let info=NSAlert()
        info.messageText=status=="STOPPED" ? "Stopped. No automatic retry." : (recordingBuild ? "Control capture ready for independent review." : "Control outputs matched. No trace recorded.")
        let detail=output.appendingPathComponent("verbose.json")
        let detailPresent=verbose && detailSaved && fm.fileExists(atPath:detail.path)
        info.informativeText="No placement is certified. Keep this folder private. No retry or upload." + warning + surveyNote +
            (verbose ? (detailPresent ? " Verbose report separates exported XML counts, missing evidence and name hints.":" Verbose report unavailable."):"")
        info.runModal()
        var receipts=[receiptFailed ? output:output.appendingPathComponent("return.json")]
        if detailPresent {receipts.append(detail)}
        NSWorkspace.shared.activateFileViewerSelecting(receipts)
        // The direct launcher propagates this status, not merely whether
        // Launch Services could open a window. Only allow the expected mode.
        let expected=recordingBuild ? "CAPTURE_REQUIRES_REVIEW" : "UNTRACED_CONTROL_OUTPUTS_EXACT"
        if status != expected {exit(2)}
        terminationGuard.completed=true
        app.terminate(nil)
    }
}
app.run()
