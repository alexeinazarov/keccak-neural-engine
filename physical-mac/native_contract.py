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
    return ("import Foundation\nimport CoreFoundation\nimport CryptoKit\nimport Darwin\n"
            "typealias Obj = [String:Any]\nlet fm=FileManager.default\n"
            + f("enum Stop: Error", "func uniqueOutput(")
            + f("func readLines(", "func ping(")
            + f("final class Tables:", "final class Cancellation:")
            + f("func profileKey(", "func devices(")
            + f("let verboseHints:", "// Supplementary measurements run after the workload.")
            + f("func checkTiming(", "func verifyBaseline(")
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
var verboseOrder=[String]()
let plainTags=["id":"11111111111111111111111111111111",
    "cpu":"22222222222222222222222222222222","ne":"33333333333333333333333333333333",
    "gpu":"44444444444444444444444444444444"]
let recordTags=["id":"55555555555555555555555555555555",
    "cpu":"66666666666666666666666666666666","ne":"77777777777777777777777777777777",
    "gpu":"88888888888888888888888888888888"]
let session=String(repeating:"9",count:32)
func tool(_ exe:URL,_ args:[String],_ log:URL,_ seconds:Int,watch:URL?=nil,limit:Int=0) throws {
    // All trace bytes in this fixture are synthetic. Do not execute exe.
    guard let name=args.last,seconds>=1 else {throw Stop.invalid}
    let path=URL(fileURLWithPath:name)
    if let url=watch {
        let q=args[5]
        try Data("HIDDEN".utf8).write(to:log)
        if q.contains("thread-state") {throw Stop.surveySize}
        if q.contains("wait") {throw Stop.timeout}
        if q.contains("last") {throw Stop.operation}
        let n=q.hasSuffix("[1]") ? 2:3
        let body=n==2 ? "":"<row><string>HIDDEN</string></row>"
        let x="//trace-toc[1]/run[1]/data[1]/table[\(n)]"
        let doc="<trace-query-result><node xpath=\""+x+"\"><schema name=\"HIDDEN_VALUE\"/>"+body+"</node></trace-query-result>"
        try Data(doc.utf8).write(to:url)
        return
    }
    let xml:String
    if args.contains("--toc") {
        let extra=fixtureMode=="extra" || fixtureMode=="split" ? "<table schema=\"os-signpost-arg\"/>" : ""
        let skipped=fixtureMode.hasPrefix("position") ? "<table schema=\"omitted\"/>" : ""
        let telemetry=fixtureMode.hasPrefix("verbose") ? ["memory","scheduler-wait","thread-state","process-info","backtrace-HIDDEN_VALUE","other"].map{"<table schema=\""+$0+"\"/>"}.joined():""
        let ane=fixtureMode.hasPrefix("aneCandidate") ? "<table schema=\"ane-hw-intervals-internal\"/>" : ""
        xml="<trace-toc><run number=\"1\"><data>"+skipped+ane+"<table schema=\"os-signpost\"/><table schema=\"coreml-os-signpost\"/>"+extra+telemetry+"</data></run></trace-toc>"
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
        if fixtureMode.hasPrefix("aneCandidate") && selector.contains("ane-hw-intervals-internal") {
            if fixtureMode=="aneCandidateUnavailable" {throw Stop.timeout}
            let mnemonics=["start","duration","channel-name","event-depth","event-label","state","color"]
            var types=["start-time","duration","ane-event-name","metal-nesting-level","formatted-label","gpu-state","render-buffer-depth"]
            if fixtureMode=="aneCandidateWrong" {types[0]="wrong-type"}
            var cols=""
            for j in mnemonics.indices {
                cols+="<col><mnemonic>"+mnemonics[j]+"</mnemonic><name>PRIVATE</name><engineering-type>"+types[j]+"</engineering-type></col>"
            }
            let declaration="<schema name=\"ane-hw-intervals-internal\">"+cols+"</schema>"
            let fields=types.map{"<"+$0+">PRIVATE</"+$0+">"}.joined()
            let detail=fixtureMode=="aneCandidateEmpty" ? "" : "<row>"+fields+"</row>"
            try Data(("<node"+echo+">"+declaration+detail+"</node>").utf8).write(to:path,options:.withoutOverwriting)
            return
        }
        if fixtureMode.hasPrefix("verbose") {
            let order=["os-signpost","coreml-os-signpost","memory","scheduler-wait","thread-state","process-info","backtrace-HIDDEN_VALUE"]
            guard let name=order.first(where:{selector.contains("&quot;"+$0+"&quot;")}) else {throw Stop.invalid}
            verboseOrder.append(name)
            if fixtureMode=="verboseTimeout" && name=="scheduler-wait" {throw Stop.timeout}
            if fixtureMode=="verboseNoOutput" && name=="scheduler-wait" {return}
            if fixtureMode=="verboseStrictTimeout" && name=="thread-state" {throw Stop.timeout}
            if name != "os-signpost" && name != "coreml-os-signpost" {
                let schemaName=fixtureMode=="verboseForeign" && name=="scheduler-wait" ? "wrong":name
                let schema="<schema name=\""+schemaName+"\"><col><mnemonic>process</mnemonic></col><col><mnemonic>wait-reason</mnemonic></col></schema>"
                let detail=fixtureMode=="verboseLayout" && name=="scheduler-wait" ? "<row><string>HIDDEN_VALUE</string></row>":
                    "<row><string fmt=\"HIDDEN_VALUE\"/><string ref=\"123\"/></row><row><string>HIDDEN_VALUE</string><string>HIDDEN_VALUE</string></row>"
                let body=name=="backtrace-HIDDEN_VALUE" ? "":detail
                let localEcho=fixtureMode=="verboseMissingEcho" && name=="scheduler-wait" ? "":echo
                try Data(("<node"+localEcho+">"+schema+body+"</node>").utf8).write(to:path,options:.withoutOverwriting)
                return
            }
        }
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
func observerFixture(_ root:URL) throws {
    let labels=["PRE","CPU","GPU","PREDICT","POST"]
    let kinds=["ping","cpu","gpu","predict","ping"]
    let names=["Ready","KnownControl","KnownControl","Prediction","Ready"]
    let counts=[1,2,2,32,1]
    let tokens=["a","b","c","d","e"].map{String(repeating:$0,count:32)}
    var doc:Obj=["capture":tokens[3],"producer_pid":42]
    var controls=[String:[Obj]]()
    for i in [1,2] {
        controls[kinds[i]]=(0..<2).map{_ in ["token":tokens[i],"route":kinds[i],"exact":true]}
    }
    doc["controls"]=controls
    var rows=[Obj]()
    for group in labels.indices {
        for call in 0..<counts[group] {
            for phase in ["B","E"] {
                let message="v2 cap=\(tokens[group]) call=\(call) mode=\(kinds[group]) phase=\(phase)"
                let pid=(group==0 ? 11:group==4 ? 12:42)
                rows.append(["eventMessage":message,"eventType":"signpostEvent","subsystem":"org.keccak.study",
                             "category":"Permutation","signpostName":names[group],"processID":pid])
            }
        }
    }
    try require(rows.count==76)
    for mode in ["clean","count-only","explicit-loss","positive-loss","wrong-pid","wrong-name","reorder",
                 "duplicate","missing","wrong-token","bool-pid","no-tail","invalid-utf8","non-object","limit"] {
        let d=root.appendingPathComponent("observer-"+mode)
        try folder(d)
        var pings:Obj=["pre":tokens[0],"post":tokens[4]]
        if mode=="no-tail" {pings.removeValue(forKey:"post")}
        try save(d.appendingPathComponent("pings.json"),pings)
        var records=rows
        if mode=="wrong-pid" {records[10]["processID"]=999}
        if mode=="wrong-name" {records[10]["signpostName"]="PRIVATE_UNKNOWN_LABEL"}
        if mode=="bool-pid" {records[10]["processID"]=true}
        if mode=="reorder" {records.swapAt(12,13)}
        if mode=="missing" {records.remove(at:12)}
        if mode=="duplicate" {records.insert(records[12],at:12)}
        if mode=="wrong-token" {records[10]["eventMessage"]="v2 cap="+String(repeating:"0",count:32)+" call=0 mode=predict phase=B"}
        var bytes=Data()
        if mode != "clean" {bytes.append(Data("Filtering the log data using PRIVATE_TEXT\n".utf8))}
        for item in records {
            bytes.append(try JSONSerialization.data(withJSONObject:item))
            bytes.append(10)
        }
        if mode=="count-only" || mode=="explicit-loss" || mode=="positive-loss" {
            var footer:Obj=["finished":1,"count":76]
            if mode != "count-only" {footer["dropped"]=mode=="explicit-loss" ? 0:7}
            bytes.append(10)
            bytes.append(try JSONSerialization.data(withJSONObject:footer))
            bytes.append(10)
        }
        if mode=="invalid-utf8" {bytes.append(contentsOf:[255,10])}
        if mode=="non-object" {bytes.append(Data("[]\n".utf8))}
        if mode=="limit" {bytes=Data(repeating:32,count:2*1024*1024+1)}
        let path=d.appendingPathComponent("observer.ndjson")
        try bytes.write(to:path,options:.withoutOverwriting)
        var strictFailed=false
        do {
            let actual=try readLines(path,true)
            try require(checkMarkers(actual,tokens[0],"ping",1),.observer)
            try require(checkMarkers(actual,tokens[3],"predict",32,42),.observer)
        } catch {strictFailed=true}
        try require(strictFailed == (mode != "clean"))
        let verdict=observerFailure(d,doc,mode=="no-tail","STRICT_OBSERVER")
        try require(verdict["loss"] as? String=="UNKNOWN")
        try require(verdict["placement"] as? String=="UNRESOLVED")
        if mode=="limit" {try require(verdict["state"] as? String=="SCOPE_LIMIT");continue}
        try require(verdict["state"] as? String=="SCANNED")
        let rendered=String(decoding:try JSONSerialization.data(withJSONObject:verdict),as:UTF8.self)
        try require(!rendered.contains("PRIVATE_") && !tokens.contains(where:{rendered.contains($0)}))
        guard let groups=verdict["groups"] as? [String:Obj],let predict=groups["PREDICT"],
              let footer=verdict["footer"] as? Obj else {throw Stop.invalid}
        if mode != "clean" {try require(verdict["first_non_object_or_unreadable_line"] as? Int==1)}
        if mode=="clean" || mode=="count-only" || mode=="explicit-loss" || mode=="positive-loss" {
            try require(verdict["distinct_valid_endpoints"] as? Int==76 && verdict["order"] as? String=="AS_EXPECTED")
        }
        if mode=="count-only" || mode=="explicit-loss" || mode=="positive-loss" {
            guard let fields=footer["known_fields"] as? [String:String] else {throw Stop.invalid}
            try require(fields["count"]=="ROSTER_SIZE")
            try require(footer["loss_fields"] as? String==(mode=="count-only" ? "NOT_REPORTED":"PRESENT_UNQUALIFIED"))
            if mode != "count-only" {try require(fields["dropped"]==(mode=="explicit-loss" ? "ZERO":"POSITIVE_INTEGER"))}
        }
        if mode=="wrong-pid" {try require(predict["pid_mismatch"] as? Int==1)}
        if mode=="wrong-name" {try require(predict["metadata_mismatch"] as? Int==1)}
        if mode=="bool-pid" {try require(predict["pid_unresolved"] as? Int==1)}
        if mode=="reorder" {try require(verdict["order"] as? String=="REORDERED")}
        if mode=="duplicate" {try require(predict["duplicates"] as? Int==1 && verdict["order"] as? String=="INDETERMINATE")}
        if mode=="missing" || mode=="wrong-token" {try require(predict["absent"] as? Int==1)}
        if mode=="no-tail" {try require(groups["POST"]?["token_basis"] as? String=="UNAVAILABLE" && groups["POST"]?["absent"]==nil)}
        if mode=="invalid-utf8" || mode=="non-object" {
            guard let issues=verdict["issues"] as? [String:Int] else {throw Stop.invalid}
            try require(issues[mode=="invalid-utf8" ? "BAD_UTF8":"NON_OBJECT"]==1)
        }
    }
    // Cross replay, export and output failures. Real strict replay and real
    // exclusive file writes, synthetic observer bytes and no hardware access.
    doc["order_sha256"]="test-order"
    for mode in ["success","header","both","stale","missing-tail","export-only",
                 "cancel","unreaped","late-cancel","late-unreaped","io"] {
        let d=root.appendingPathComponent("handoff-"+mode)
        try folder(d)
        let log=d.appendingPathComponent("observer.ndjson")
        let detail=d.appendingPathComponent("observer-failure.json")
        let exportFile=d.appendingPathComponent("private-export-failure.json")
        let noReplay=mode=="cancel" || mode=="unreaped"
        let clean=mode=="success" || mode=="export-only"
        try save(d.appendingPathComponent("pings.json"),["pre":tokens[0],"post":tokens[4]])
        if mode != "io" {
            let donor=clean ? "clean":"count-only"
            try fm.copyItem(at:root.appendingPathComponent("observer-"+donor).appendingPathComponent("observer.ndjson"),to:log)
        }
        let sentinel=Data("PRIVATE_UNTOUCHED".utf8)
        if mode=="stale" {
            for target in [detail,exportFile] {try sentinel.write(to:target,options:.withoutOverwriting)}
        }
        let diag=DiagnosticWrites()
        var stage="START",exports=0,caught:Error?
        do {
            try replayAndExport(d,doc,"test-order",mode=="missing-tail",&stage,diag,begin:{ step in
                step="OBSERVER_REPLAY"
                if mode=="cancel" {throw Stop.cancelled}
                if mode=="unreaped" {throw Stop.unreaped}
            },export:{ step in
                exports+=1
                step="EXPORT"
                if mode=="late-cancel" {throw Stop.cancelled}
                if mode=="late-unreaped" {throw Stop.unreaped}
                if ["stale","both","export-only"].contains(mode) {throw Stop.timeout}
            })
        } catch {caught=error}
        try require(exports==(noReplay ? 0:1))
        let stop=caught as? Stop
        switch mode {
        case "success": try require(caught==nil)
        case "cancel","late-cancel": try require(stop == .cancelled)
        case "unreaped","late-unreaped": try require(stop == .unreaped)
        case "export-only": try require(stop == .timeout && stage=="EXPORT")
        case "io": try require(caught != nil && stop==nil && stage=="OBSERVER_REPLAY")
        case "missing-tail": try require(stop == .observer && stage=="TAIL")
        default: try require(stop == .observer && stage=="OBSERVER_REPLAY")
        }
        try require(fm.fileExists(atPath:detail.path)==(!noReplay && !clean))
        try require(fm.fileExists(atPath:exportFile.path)==["stale","both","export-only","late-cancel","late-unreaped"].contains(mode))
        if mode=="stale" {
            for target in [detail,exportFile] {try require(try Data(contentsOf:target)==sentinel)}
            try require(diag.issues.count==2 && diag.issues[0].hasPrefix("observer:") && diag.issues[1].hasPrefix("export:"))
            try require(!diag.warning.contains("PRIVATE") && !diag.warning.contains(d.path))
        } else {
            try require(diag.warning.isEmpty)
            if !noReplay && !clean {
                let report=try object(detail)
                try require(report["replay_reason"] as? String==(mode=="io" ? "OTHER_REPLAY_ERROR":"STRICT_OBSERVER"))
            }
        }
    }
    // NSNumber bridging alone admits integral doubles and even true as 1.
    // Test the typed predicate separately, without a header masking the bug.
    let pair=Array(rows.prefix(2))
    for wrong in [NSNumber(value:12),NSNumber(value:true),NSNumber(value:11.0),NSNull(), "11" as NSString] as [Any] {
        var changed=pair
        changed[1]["processID"]=wrong
        try require(!checkMarkers(changed,tokens[0],"ping",1))
        try require(checkMarkers(changed,tokens[0],"ping",1,readinessOnly:true))
    }
    var absent=pair
    absent[0].removeValue(forKey:"processID")
    try require(!checkMarkers(absent,tokens[0],"ping",1))
    let work=Array(rows[10..<74])
    for (number,expected) in [(NSNumber(value:42.0),42),(NSNumber(value:true),1)] {
        var changed=work
        for i in changed.indices {changed[i]["processID"]=number}
        try require(!checkMarkers(changed,tokens[3],"predict",32,expected))
        try require(!checkMarkers(changed,tokens[3],"predict",32,expected,readinessOnly:true))
    }
    let simulated=DiagnosticWrites()
    simulated.attempt(.details) {throw CocoaError(.fileWriteOutOfSpace)}
    simulated.failed(.receipt,CocoaError(.fileWriteNoPermission))
    try require(simulated.issues==["details:OUT_OF_SPACE","receipt:PERMISSION"])
    let staleVerbose=root.appendingPathComponent("stale-verbose.json")
    try save(staleVerbose,["old":true])
    simulated.attempt(.verbose) {try save(staleVerbose,["new":true])}
    try require(simulated.attempted.contains(.verbose) && !simulated.saved.contains(.verbose))
    try require(try object(staleVerbose)["old"] as? Bool==true)
    let fresh=DiagnosticWrites()
    try fresh.checked(.verbose) {try save(root.appendingPathComponent("fresh-verbose.json"),["new":true])}
    try require(fresh.saved.contains(.verbose) && fresh.warning.isEmpty)
}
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
func fixtureVerbose(_ root:URL,_ mode:String,_ flag:Bool) throws {
    fixtureMode=mode;exported=0;verboseOrder=[]
    let d=root.appendingPathComponent(mode)
    try folder(d)
    let w=d.appendingPathComponent("work")
    try folder(w)
    try save(w.appendingPathComponent("order.json"),["passes":["plain":plainTags,"record":recordTags]])
    var stage="FIRST",failed=false
    do {try exportTables(d,d,d,&stage,sampleMessages,verbose:flag)} catch {failed=true}
    try require(failed==(mode=="verboseStrictTimeout"))
    try require(stage==(failed ? "TABLE_COVERAGE":"COREML_ROWS"))
    if !flag {
        try require(verboseOrder==["os-signpost","coreml-os-signpost","process-info","memory","thread-state"])
        try require(!fm.fileExists(atPath:d.appendingPathComponent("private-verbose-trace.json").path))
        return
    }
    try require(verboseOrder==["os-signpost","coreml-os-signpost","process-info","scheduler-wait","thread-state","backtrace-HIDDEN_VALUE","memory"])
    let path=d.appendingPathComponent("private-verbose-trace.json")
    let report=try object(path)
    try require(!(try String(contentsOf:path,encoding:.utf8)).contains("HIDDEN_VALUE"))
    try require(report["toc_reconciled"] as? Bool==true && report["toc_table_instances"] as? Int==8)
    try require(report["placement"] as? String=="UNRESOLVED" && report["event_loss"] as? String=="UNKNOWN")
    guard let h=report["hints"] as? [String:Obj],let scheduler=h["scheduler"],
          let process=h["process"],let stack=h["backtrace"] else {throw Stop.invalid}
    try require(scheduler["toc_name_hint_tables"] as? Int==1 && scheduler["diagnostic_only_name_hint_tables"] as? Int==1)
    let timeout=mode=="verboseTimeout",foreign=mode=="verboseForeign"
    let noXML=["verboseNoOutput","verboseMissingEcho"].contains(mode)
    try require(scheduler["tool_success_name_hint_tables"] as? Int==(timeout ? 0:1))
    try require(scheduler["selector_echo_name_hint_tables"] as? Int==(timeout || foreign || noXML ? 0:1))
    if mode=="verboseLayout" {
        let counts=report["column_scan_status_counts"] as? [String:Int]
        try require(counts?["LAYOUT_UNRESOLVED"]==1)
        try require(process["tables_with_mnemonic_hint"] as? Int==4)
    }
    if mode=="verboseNoOutput" {try require((scheduler["name_hint_status_counts"] as? [String:Int])?["xml_open_failed"]==1)}
    try require(stack["empty_name_hint_tables"] as? Int==1 && stack["nonempty_name_hint_tables"] as? Int==0)
    if mode=="verboseOn" {
        try require(process["tables_with_mnemonic_hint"] as? Int==5)
        try require(process["rows_with_direct_fmt_in_hint_fields"] as? Int==4)
        try require(process["rows_with_direct_text_in_hint_fields"] as? Int==4)
        try require(h["wait"]?["rows_with_direct_ref_in_hint_fields"] as? Int==4)
    }
}
func fixtureANE(_ root:URL,_ mode:String,_ state:String) throws {
    fixtureMode=mode;exported=0
    let d=root.appendingPathComponent(mode)
    try folder(d)
    try folder(d.appendingPathComponent("work"))
    try save(d.appendingPathComponent("work/order.json"),["passes":["plain":plainTags,"record":recordTags]])
    var stage="FIRST",failed=false
    do {try exportTables(d,d,d,&stage,sampleMessages,verbose:true)} catch {failed=true}
    try require(failed==(mode=="aneCandidateUnavailable"))
    try require(stage==(failed ? "TABLE_COVERAGE":"COREML_ROWS"))
    let path=d.appendingPathComponent("private-verbose-trace.json")
    let report=try object(path)
    try require(!(try String(contentsOf:path,encoding:.utf8)).contains("PRIVATE"))
    guard let candidate=report["ane_interval_candidate"] as? Obj,
          let states=candidate["table_states"] as? [String:Int] else {throw Stop.invalid}
    try require(candidate["advertised_tables"] as? Int==1 && states[state]==1 &&
                states.values.reduce(0,+)==1 && candidate["ownership"] as? String=="UNKNOWN" &&
                candidate["recognized_row_elements"] as? Int==(mode=="aneCandidateRows" ? 1:0) &&
                candidate["placement"] as? String=="UNRESOLVED")
}
func timingFixture(_ root:URL) throws {
    let dir=root.appendingPathComponent("timing-verbose")
    try folder(dir)
    let cell=dir.appendingPathComponent("cell")
    try folder(cell)
    let order:Obj=["session":"SECRET_SESSION","telemetry":"private-control/3","cpu_first":Array(repeating:1,count:16),
                   "passes":["plain":plainTags,"record":recordTags]]
    try save(cell.appendingPathComponent("order.json"),order)
    let digest=try hex(cell.appendingPathComponent("order.json"))
    func pass(_ traced:Bool,_ start:UInt64)->Obj {
        let tags=traced ? recordTags:plainTags
        var rows=[Obj](),previous=start,largest=UInt64(0)
        for i in 0..<32 {
            let pair=i/2
            let requested:UInt64=traced && [2,5,11,12].contains(pair) ? UInt64(1+pair%4)*700_000:0
            let paced=requested==0 ? 0:requested+100
            let extra:UInt64=i==(traced ? 23:8) ? 100_000:100
            let gap=paced+extra
            let a=previous+gap,z=a+1_000
            let chosen=i%2==1 ? tags["ne"]!:tags["cpu"]!
            let policy=i%2==1 ? "CPU_AND_NE":"CPU_ONLY"
            func sample(_ before:Bool)->Obj {
                let t=UInt64(i*2+(before ? 0:1))
                let lo=before ? a-10:z+10
                return ["lo_ns":lo,"hi_ns":lo+1,"rusage_ok":true,"voluntary_switches_raw":7+t,
                        "involuntary_switches_raw":4,"minor_faults_raw":100+2*t,"major_faults_raw":100,
                        "PRIVATE_FIELD":"SECRET_SAMPLE"]
            }
            var row:Obj=["start_ns":a,"end_ns":z,"predict_ns":UInt64(1_000),"cell_binding":"SECRET_CELL","model_tag":chosen,
                         "loaded_policy":policy,"policy":policy,"model_tag_readback":chosen,"pacing_request_ns":requested,
                         "pacing_window_ns":paced,"after_call_ns":UInt64(1),"read_ns":UInt64(1),"compare_ns":UInt64(1),
                         "digest_ns":UInt64(1),"pack_ns":UInt64(0),"provider_ns":UInt64(0),"before_call_ns":UInt64(0),
                         "host_before":sample(true),"host_after":sample(false)]
            if i>0 {
                row["gap_before_ns"]=gap;row["between_ns"]=gap-paced-4
                row["gap_cpu"]=["status":"SAMPLED","elapsed_lower_ns":gap-20,"elapsed_upper_ns":gap-10,
                                "process_ns":gap*2,"thread_ns":gap/4]
                largest=max(largest,gap)
            }
            rows.append(row);previous=z
        }
        // Avoid an older Swift constraint solver inferring a mixed-type
        // dictionary inside a generic map closure. All original values stay exact.
        var gpu=[Obj]()
        for i in 0..<2 {
            let label:String=tags["gpu"]!+"-"+String(i)
            let end:UInt64=start+30
            let submit:UInt64=start+10
            let returned:UInt64=start+20
            var g=Obj()
            g["command_label"]=label
            g["completed"]=true
            g["start_ns"]=start
            g["end_ns"]=end
            g["commit_before_ns"]=submit
            g["wait_return_ns"]=returned
            gpu.append(g)
        }
        return ["session":"SECRET_SESSION","pass_id":tags["id"]!,"binding":"SECRET_CELL","traced":traced,
                "order_sha256":digest,"producer_first_uptime_ns":start,"producer_last_uptime_ns":previous+100,
                "calls":rows,"controls":["gpu":gpu]]
    }
    try save(dir.appendingPathComponent("plain.json"),pass(false,1_000))
    let plain=try object(dir.appendingPathComponent("plain.json"))
    try save(dir.appendingPathComponent("record.json"),pass(true,(plain["producer_last_uptime_ns"] as! UInt64)+100))
    let traced=try object(dir.appendingPathComponent("record.json"))
    // Check equivalence of the revised fixture payload after its real JSON roundtrip.
    for (doc,tags) in [(plain,plainTags),(traced,recordTags)] {
        guard let start=doc["producer_first_uptime_ns"] as? UInt64,
              let controls=doc["controls"] as? [String:[Obj]],let gpu=controls["gpu"],gpu.count==2 else {
            throw Stop.invalid
        }
        let expectedKeys:Set<String>=["command_label","completed","start_ns","end_ns",
                                      "commit_before_ns","wait_return_ns"]
        for (i,g) in gpu.enumerated() {
            let expectedLabel=tags["gpu"]!+"-"+String(i)
            try require(Set(g.keys)==expectedKeys)
            try require(g["command_label"] as? String==expectedLabel)
            try require(g["completed"] as? Bool==true)
            try require(g["start_ns"] as? UInt64==start)
            try require(g["end_ns"] as? UInt64==start+30)
            try require(g["commit_before_ns"] as? UInt64==start+10)
            try require(g["wait_return_ns"] as? UInt64==start+20)
        }
    }
    let timing=VerboseTiming()
    try checkTiming(plain,cell,dir,false,verbose:timing)
    let unchanged=dir.appendingPathComponent("unflagged");try folder(unchanged)
    try checkTiming(plain,cell,unchanged,false)
    let withoutVerbose=try Data(contentsOf:unchanged.appendingPathComponent("private-timing-plain.json"))
    let withVerbose=try Data(contentsOf:dir.appendingPathComponent("private-timing-plain.json"))
    try require(withoutVerbose==withVerbose)
    try require((timing.evidence["record"] as? Obj)?["status"] as? String=="NOT_RECONCILED")
    try checkTiming(traced,cell,dir,true,verbose:timing)
    guard let p=timing.evidence["plain"] as? Obj,let r=timing.evidence["record"] as? Obj,
          let lg=p["largest_gap"] as? Obj,let rg=r["largest_gap"] as? Obj,
          let cpu=rg["cpu"] as? Obj,let stats=p["process_counter_variation"] as? Obj,
          let counts=stats["counters"] as? [String:Obj] else {throw Stop.invalid}
    try require(lg["after_call_zero_based"] as? Int==7 && lg["pacing_requested_ns"] as? UInt64==0)
    try require(rg["after_call_zero_based"] as? Int==22 && rg["before_call_zero_based"] as? Int==23)
    try require(rg["pacing_requested_ns"] as? UInt64==2_800_000 && rg["pacing_window_ns"] as? UInt64==2_800_100)
    try require(cpu["status"] as? String=="SAMPLED" && cpu["process_exceeds_wall"] as? Bool==true)
    try require(stats["sample_state"] as? String=="COMPLETE" && stats["valid_prefix_samples"] as? Int==64)
    try require(counts["voluntary_switches"]?["max_variation_from_first"] as? UInt64==63)
    try require(counts["minor_faults"]?["max_adjacent_delta"] as? UInt64==2)
    try require(counts["involuntary_switches"]?["status"] as? String=="FLAT_UNINFORMATIVE")
    let report=verboseReport("RECORD",verboseHost(0),"SEAL",nil,timing)
    let raw=try JSONSerialization.data(withJSONObject:report)
    try require(!String(decoding:raw,as:UTF8.self).contains("SECRET"))
    // Bad telemetry is advisory/unresolved, never a strict gate override.
    let rows=plain["calls"] as! [Obj],s=plain["producer_first_uptime_ns"] as! UInt64,e=plain["producer_last_uptime_ns"] as! UInt64
    for fault in ["missing","boolean","negative","nonmonotone","clock","rusage"] {
        var changed=rows
        var sample=changed[3]["host_after"] as! Obj
        if fault=="missing" {sample.removeValue(forKey:"voluntary_switches_raw")}
        if fault=="boolean" {sample["voluntary_switches_raw"]=true}
        if fault=="negative" {sample["voluntary_switches_raw"] = -1}
        if fault=="nonmonotone" {sample["voluntary_switches_raw"]=0}
        if fault=="clock" {sample["lo_ns"]=0}
        if fault=="rusage" {sample["rusage_ok"]=1}
        changed[3]["host_after"]=sample
        let stats=verboseCounters(changed,s,e)
        guard let counts=stats["counters"] as? [String:Obj] else {throw Stop.invalid}
        let state=fault=="nonmonotone" ? "UNKNOWN_NONMONOTONE":"INCOMPLETE"
        try require(counts["voluntary_switches"]?["status"] as? String==state)
        if ["missing","boolean","negative","nonmonotone"].contains(fault) {
            try require(counts["minor_faults"]?["status"] as? String=="CHANGED")
        } else {try require(stats["sample_state"] as? String != "COMPLETE")}
    }
    for fault in ["boolean","negative","reversed","outside","caller","missing","float"] {
        var sample:Obj=["status":"SAMPLED","process_ns":UInt64(100),"thread_ns":UInt64(2),
                        "elapsed_lower_ns":UInt64(3),"elapsed_upper_ns":UInt64(4)]
        if fault=="boolean" {sample["process_ns"]=true}
        if fault=="negative" {sample["thread_ns"] = -1}
        if fault=="reversed" {sample["elapsed_lower_ns"]=5}
        if fault=="outside" {sample["elapsed_upper_ns"]=11}
        if fault=="caller" {sample["thread_ns"]=5}
        if fault=="missing" {sample.removeValue(forKey:"process_ns")}
        if fault=="float" {sample["process_ns"]=1.5}
        try require(verboseGapCPU(sample,10)["status"] as? String=="UNKNOWN")
    }
    try require(verboseUInt(NSNumber(value:UInt64.max))==UInt64.max && verboseUInt(true)==nil &&
                verboseUInt(NSNumber(value:Int64.min))==nil)
    let dup=VerboseTiming()
    dup.accept("plain",rows,s,e,7,100_000,0,["pacing_window_ns":0])
    dup.accept("plain",rows,s,e,7,100_000,0,["pacing_window_ns":0])
    try require((dup.evidence["plain"] as? Obj)?["status"] as? String=="DUPLICATE_RECONCILIATION")
    // A strict timing failure may never publish a reconciled pass.
    let invalid=dir.appendingPathComponent("invalid");try folder(invalid)
    var broken=plain;var bad=rows;bad[3]["gap_before_ns"]=0;broken["calls"]=bad
    let blocked=VerboseTiming()
    var rejected=false
    do {try checkTiming(broken,cell,invalid,false,verbose:blocked)} catch {rejected=true}
    try require(rejected && (blocked.evidence["plain"] as? Obj)?["status"] as? String=="NOT_RECONCILED")
}
func surveyFixture(_ root:URL) throws {
    for reason in ["storage","cancelled","unreaped","observer","NONE","write_failure"] {
        let diag=DiagnosticWrites()
        diag.validatedSetup=["template","build","toolchain"]
        try require(diag.surveySetup==nil)
        if reason=="write_failure" {diag.failed(.receipt,Stop.invalid)}
        diag.receiptSaved(reason)
        try require((diag.surveySetup != nil)==["observer","NONE"].contains(reason))
    }
    let d=root.appendingPathComponent("survey")
    try folder(d)
    try folder(d.appendingPathComponent("session.trace"))
    let names=["os-signpost","HIDDEN_VALUE","HIDDEN_VALUE","bad/name","thread-state","wait","other","last","prior-timeout","missing-file"]
    let toc=d.appendingPathComponent("toc.xml")
    let body=names.map{"<table schema=\""+$0+"\"/>"}.joined()
    let content="<trace-toc><run number=\"1\"><data>"+body+"</data></run></trace-toc>"
    try Data(content.utf8).write(to:toc)
    let rows:[Obj]=names.enumerated().map {i,name in
        let states=[0:"exported",8:"export_timeout",9:"exported"]
        return ["ordinal":i+1,"schema":name,"run":"1","status":states[i] ?? "outside_filter"]
    }
    let preserved=d.appendingPathComponent("table-0.xml")
    try Data("original".utf8).write(to:preserved)
    try save(d.appendingPathComponent("tables.json"),["tables":rows,"toc_sha256":try hex(toc)] as Obj)
    let claim=d.appendingPathComponent("claim")
    let timeout=root.appendingPathComponent("survey-budget")
    try fm.copyItem(at:d,to:timeout)
    let timed=try surveyOnce(timeout,timeout.appendingPathComponent("claim"),d,seconds:0)
    let partial=try object(timeout.appendingPathComponent("private-survey.json"))
    try require(timed=="INDEX_SAVED" && partial["halt"] as? String=="TIME_BUDGET")
    let altered=root.appendingPathComponent("survey-altered")
    try fm.copyItem(at:d,to:altered)
    let rejected=altered.appendingPathComponent("claim")
    try Data("wrong".utf8).write(to:altered.appendingPathComponent("toc.xml"))
    let bad=try? surveyOnce(altered,rejected,d)
    try require(bad==nil && !fm.fileExists(atPath:rejected.path))
    let out=try surveyOnce(d,claim,d)
    let next=try surveyOnce(d,claim,d)
    try require(out=="INDEX_SAVED" && next=="ALREADY_CLAIMED")
    let report=d.appendingPathComponent("private-survey.json")
    let info=try object(report)
    let states=(info["tables"] as? [Obj])?.compactMap{$0["status"] as? String}
    try require(states==["RETAINED_EXPORTED","EMPTY","NONEMPTY","UNSAFE_SELECTOR","SIZE_LIMIT","EXPORT_TIMEOUT","XML_OR_BINDING_FAILED","EXPORT_FAILED","PRIOR_NO_FILE_EXPORT_TIMEOUT","PRIOR_NO_FILE_EXPORTED"])
    let text=try String(contentsOf:report,encoding:.utf8)
    let original=try Data(contentsOf:preserved)
    let files=try fm.contentsOfDirectory(atPath:d.path)
    try require(!text.contains("HIDDEN") && original==Data("original".utf8) && !files.contains{$0.hasPrefix("survey-")})
}
func runFixture(_ root:URL) throws {
    try surveyFixture(root)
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
    for args in [[],["--package-test"],["--vvv"],["--vvv","--package-test"],["--package-test","--vvv"]] {
        guard let options=ControlOptions.parse(args) else {throw Stop.invalid}
        try require(options.verbose==args.contains("--vvv") && options.package==args.contains("--package-test"))
    }
    try require(ControlOptions.parse(["--vvv","--vvv"])==nil)
    try require(ControlOptions.parse(["--vvv","--unknown"])==nil)
    try require(ControlOptions.parse(["--package-test","--unknown"])==nil)
    try require(ControlOptions.parse(["--package-test","--package-test"])==nil)
    try require(ControlOptions.parse(["--unknown"])==nil)
    try require(verboseHost(1)=="HYPERVISOR_FLAG_SET" && verboseHost(nil)=="HYPERVISOR_STATUS_UNAVAILABLE")
    let package=verboseReport("PACKAGE",verboseHost(1),"CPU_PACKAGE_CHECK",nil)
    try require(package["recording_scope"] as? String=="PACKAGE_TEST_NO_TRACE")
    try require(verboseReport("CHECK",verboseHost(0),"HOST",nil)["recording_scope"] as? String=="NO_RECORDING_TEMPLATE")
    try observerFixture(root)
    try timingFixture(root)
    try fixtureVerbose(root,"verboseOff",false)
    for mode in ["verboseOn","verboseTimeout","verboseStrictTimeout","verboseForeign","verboseLayout",
                 "verboseNoOutput","verboseMissingEcho"] {
        try fixtureVerbose(root,mode,true)
    }
    for (mode,state) in [("aneCandidateRows","RECOGNIZED_ROWS_OWNERSHIP_UNKNOWN"),
                         ("aneCandidateEmpty","RECOGNIZED_EMPTY"),
                         ("aneCandidateWrong","UNRECOGNIZED_STRUCTURE"),
                         ("aneCandidateUnavailable","UNAVAILABLE")] {
        try fixtureANE(root,mode,state)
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


def compiler_categories(log):
    """Recognize only fixed Swift diagnostics at a known source location."""
    prefix = re.compile(rb"(?:^|/)(?:MacControl\.swift|Probe\.swift|main\.swift):\d{1,6}:\d{1,6}:\s*error:\s*")
    with log.open("rb") as f:
        # A partial final line or an oversized diagnostic cannot authorize a category.
        raw = f.read(1024**2+1)
    if len(raw)>1024**2:
        raw = raw[:1024**2].rsplit(b"\n",1)[0]
    for line in raw.split(b"\n")[:-1]:
        m = prefix.search(line)
        if m and line[m.end():].startswith(
                b"the compiler is unable to type-check this expression in reasonable time"):
            return ["EXPRESSION_TYPECHECK_COMPLEXITY"]
    return []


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
                    if name in ("APP_TYPECHECK","HELPER_TYPECHECK","FIXTURE_COMPILE"):
                        categories=compiler_categories(log)
                        if categories:item["compiler_categories"]=categories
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
