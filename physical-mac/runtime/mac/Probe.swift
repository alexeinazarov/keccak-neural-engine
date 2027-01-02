// Public APIs only. Build on a physical arm64 Mac. Predetermined non-secret test vectors.
import Foundation
import CoreML
import Metal
import CryptoKit
import Darwin
import os

enum Issue: Error { case shape, value, missing, gpu, binding, usage }
let args = CommandLine.arguments
let sign = OSSignposter(subsystem: "org.keccak.study", category: "Permutation")
if args.count == 3 && args[1] == "--signpost-ping" {
    let token = args[2]
    guard token.count == 32 && token.allSatisfy({ $0.isHexDigit }) else { exit(2) }
    // A successful process exit does not prove delivery. Tell the observer
    // when the producer itself was disabled at either endpoint.
    guard sign.isEnabled else { exit(78) }
    let marker = sign.beginInterval("Ready", id: sign.makeSignpostID(),
        "v2 cap=\(token, privacy: .public) call=0 mode=ping phase=B")
    let enabledAtEnd = sign.isEnabled
    sign.endInterval("Ready", marker, "v2 cap=\(token, privacy: .public) call=0 mode=ping phase=E")
    guard enabledAtEnd else { exit(78) }
    exit(0)
}
func processSample()->[String:Any] {
    let a=now()
    var u=rusage()
    let ok=getrusage(RUSAGE_SELF,&u)==0
    var b=mach_timebase_info_data_t()
    let scaled=mach_timebase_info(&b)==KERN_SUCCESS
    let mt=mach_absolute_time(),ct=mach_continuous_time()
    let p=ProcessInfo.processInfo
    var sample:[String:Any]=["lo_ns":a,"thermal":p.thermalState.rawValue,
        "low_power":p.isLowPowerModeEnabled,"rusage_ok":ok,"timebase_ok":scaled,
        "absolute_ticks":mt,"continuous_ticks":ct,"numer":b.numer,"denom":b.denom]
    if ok {
        sample["user_us"]=Int64(u.ru_utime.tv_sec)*1_000_000+Int64(u.ru_utime.tv_usec)
        sample["system_us"]=Int64(u.ru_stime.tv_sec)*1_000_000+Int64(u.ru_stime.tv_usec)
        sample["peak_rss_bytes"]=u.ru_maxrss
        sample["minor_faults_raw"]=u.ru_minflt
        sample["major_faults_raw"]=u.ru_majflt
        sample["voluntary_switches_raw"]=u.ru_nvcsw
        sample["involuntary_switches_raw"]=u.ru_nivcsw
    }
    sample["hi_ns"]=now()
    return sample
}
func auditAnchor() -> [String:UInt64] {
    var rt = timespec()
    var cpu = timespec()
    let lo = DispatchTime.now().uptimeNanoseconds
    guard clock_gettime(CLOCK_REALTIME, &rt) == 0 else { return [:] }
    let hi = DispatchTime.now().uptimeNanoseconds
    guard clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &cpu) == 0 else { return [:] }
    return ["lo":lo, "hi":hi,
            "wall":UInt64(rt.tv_sec) * 1_000_000_000 + UInt64(rt.tv_nsec),
            "cpu":UInt64(cpu.tv_sec) * 1_000_000_000 + UInt64(cpu.tv_nsec)]
}
// strict-witness/2.1. Random per process. No PID, host name or model path in the log.
let producerStart = DispatchTime.now().uptimeNanoseconds
let captureV2 = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
@discardableResult func paceV2(_ i: Int) -> UInt64 {
    // Diagnostic traffic only. Break the periodic cadence outside the clock brackets.
    if [2, 5, 11, 12, 19, 27].contains(i) {
        Thread.sleep(forTimeInterval: Double(1 + i % 4) * 0.0007)
        return UInt64(1 + i % 4) * 700_000
    }
    return 0
}
func digest(_ a: Data) -> String {
    SHA256.hash(data: a).map { String(format: "%02x", $0) }.joined()
}
func json(_ f: URL) throws -> [String:Any] {
    guard let v = try JSONSerialization.jsonObject(with: Data(contentsOf: f)) as? [String:Any] else { throw Issue.binding }
    return v
}
func now() -> UInt64 { DispatchTime.now().uptimeNanoseconds }
func offsets(_ a: MLMultiArray, _ dims: [Int], _ stride:[Int], _ bytes:Int) throws -> [Int] {
    guard !dims.isEmpty, dims.allSatisfy({$0>0}), a.shape.map({$0.intValue})==dims,
          a.dataType == .float16, stride.count==dims.count, stride.allSatisfy({$0>=0}),
          a.count>0, a.count<=bytes/2 else {throw Issue.shape}
    var seen=Set<Int>()
    return try (0..<a.count).map { i in
        var n=i,r=0
        for j in dims.indices.reversed() {
            let (delta,over)=(n%dims[j]).multipliedReportingOverflow(by:stride[j])
            let (next,wrap)=r.addingReportingOverflow(delta)
            guard !over && !wrap && next<bytes/2 else {throw Issue.shape}
            r=next;n/=dims[j]
        }
        guard n==0 && seen.insert(r).inserted else {throw Issue.shape}
        return r
    }
}
// Same two Core ML loads. The schedule and private identity live outside the model.
// Display names are optional correlation aids. They never select an accelerator.
struct RunTicket {
    let session:String
    let passID:String
    let cpuTag:String
    let neTag:String
    let gpuTag:String
    init?(_ order:[String:Any],_ trace:Bool) throws {
        if order["telemetry"] == nil { return nil } // older research kit
        guard order["telemetry"] as? String=="private-control/3",
              let session=order["session"] as? String,
              let passes=order["passes"] as? [String:[String:String]],
              let p=passes[trace ? "record":"plain"],
              let a=p["id"],let b=p["cpu"],let c=p["ne"],let g=p["gpu"],
              Set([session,a,b,c,g]).count==5,
              [session,a,b,c,g].allSatisfy({ $0.utf8.count==32 && $0.allSatisfy { "0123456789abcdef".contains($0) } })
        else {throw Issue.binding}
        self.session=session;passID=a;cpuTag=b;neTag=c;gpuTag=g
    }
}
// In the paired diagnostic only. Both samples bracket the synchronous prediction.
// Process time includes workers. Thread CPU time is the caller's contribution.
func activeCPU()->[String:UInt64] {
    var p=timespec(),t=timespec()
    let lo=now()
    guard clock_gettime(CLOCK_PROCESS_CPUTIME_ID,&p)==0,
          clock_gettime(CLOCK_THREAD_CPUTIME_ID,&t)==0,
          p.tv_sec>=0,t.tv_sec>=0 else {return [:]}
    let hi=now()
    return ["lo":lo,"hi":hi,
            "process":UInt64(p.tv_sec)*1_000_000_000+UInt64(p.tv_nsec),
            "thread":UInt64(t.tv_sec)*1_000_000_000+UInt64(t.tv_nsec)]
}
func policyReadback(_ m:MLModel)->String {
    switch m.configuration.computeUnits {
    case .cpuOnly: return "CPU_ONLY"
    case .cpuAndNeuralEngine: return "CPU_AND_NE"
    case .cpuAndGPU: return "CPU_AND_GPU"
    case .all: return "ALL"
    @unknown default: return "UNKNOWN"
    }
}
func instanceReadback(_ m:MLModel,_ ticket:RunTicket)->String {
    guard let name=m.configuration.modelDisplayName else {return "UNAVAILABLE"}
    if name==ticket.cpuTag || name==ticket.neTag {return name}
    return "OTHER"
}
// An enclosing sample for a prediction and an interior sample for a gap.
// Bounds describe elapsed time between clock reads. CPU totals may overlap.
func deltaCPU(_ a:[String:UInt64],_ b:[String:UInt64])->[String:Any] {
    guard let lo=a["lo"],let hi=a["hi"],let l=b["lo"],let h=b["hi"],
          let p=a["process"],let q=b["process"],let t=a["thread"],let u=b["thread"],
          lo<=hi,hi<=l,l<=h,p<=q,t<=u else {return ["status":"UNKNOWN"]}
    return ["status":"SAMPLED","process_ns":q-p,"thread_ns":u-t,
            "elapsed_lower_ns":l-hi,"elapsed_upper_ns":h-lo]
}

// Preserve the closed standalone-control schema. The paired diagnostic is the
// private, extended telemetry cohort; do not extend ordinary result archives.
func controlRow(_ mode:String,_ i:Int,_ t:UInt64,_ end:UInt64,_ pairedTelemetry:Bool,
                _ submitAt:UInt64,_ returnedAt:UInt64,_ gpuTag:String?,
                _ cpuSchedule:(Double,Double)?,_ gpuTimes:(Double,Double)?)->[String:Any] {
    var row:[String:Any]=["iteration":i,"start_ns":t,"end_ns":end,"exact":true,"route":mode]
    if pairedTelemetry && mode=="gpu" {
        row["completed"]=true
        row["commit_before_ns"]=submitAt
        row["wait_return_ns"]=returnedAt
        if let tag=gpuTag {row["command_label"]=tag+"-"+String(i)}
        if let times=cpuSchedule {
            row["schedule_cpu_start_host_s"]=times.0
            row["schedule_cpu_end_host_s"]=times.1
        }
        if let times=gpuTimes {
            row["gpu_start_host_s"]=times.0
            row["gpu_end_host_s"]=times.1
        }
    }
    return row
}

func knownControl(_ mode: String, _ traced: Bool, _ reps: Int, token: String = captureV2, library: URL? = nil, gpuTag:String? = nil, pairedTelemetry:Bool = false) throws -> [[String:Any]] {
    let n = 1 << 20
    var use: MTLComputePipelineState?
    var queue: MTLCommandQueue?
    var buf: MTLBuffer?
    if mode == "gpu" {
        guard let dev = MTLCreateSystemDefaultDevice() else { throw Issue.gpu }
        let lib: MTLLibrary
        if let file=library {
            lib = try dev.makeLibrary(URL:file)
        } else {
            // Research kit only. An app binding always requires the packaged library.
            lib = try dev.makeLibrary(source: """
        #include <metal_stdlib>
        using namespace metal;
        kernel void known(device uint *out [[buffer(0)]],constant uint &r [[buffer(1)]],uint i [[thread_position_in_grid]]) {
           out[i] = i*13u+r;
        }
        """,options:nil)
        }
        guard let fn = lib.makeFunction(name:"known") else { throw Issue.gpu }
        use = try dev.makeComputePipelineState(function:fn)
        queue = dev.makeCommandQueue()
        buf = dev.makeBuffer(length:n*4,options:.storageModeShared)
    }
    var output = [UInt32](repeating:0,count:n)
    var rows = [[String:Any]]()
    for i in 0..<reps {
        if traced { paceV2(i) }
        let id = sign.makeSignpostID()
        let clockA = traced ? auditAnchor() : [:]
        let enabled = traced && sign.isEnabled
        let outerBegin = traced ? now() : 0
        let mark = traced ? sign.beginInterval("KnownControl",id:id,"v2 cap=\(token, privacy: .public) call=\(i, privacy: .public) mode=\(mode, privacy: .public) phase=B") : nil
        let t = now()
        var gpuTimes: (Double,Double)?
        var cpuSchedule: (Double,Double)?
        var submitAt:UInt64=0,returnedAt:UInt64=0
        var r = UInt32(i+1)
        if mode == "gpu" {
            guard let p = use, let q = queue, let b = buf, let c = q.makeCommandBuffer(),
                  let enc = c.makeComputeCommandEncoder() else { throw Issue.gpu }
            if let tag=gpuTag {c.label=tag+"-"+String(i)}
            enc.setComputePipelineState(p)
            enc.setBuffer(b,offset:0,index:0)
            enc.setBytes(&r,length:4,index:1)
            enc.dispatchThreads(MTLSize(width:n,height:1,depth:1),
                                threadsPerThreadgroup:MTLSize(width:min(256,p.maxTotalThreadsPerThreadgroup),height:1,depth:1))
            enc.endEncoding()
            if pairedTelemetry {submitAt=now()}
            c.commit()
            c.waitUntilCompleted()
            if pairedTelemetry {returnedAt=now()}
            guard c.status == .completed else { throw Issue.gpu }
            if pairedTelemetry {
                let gs=c.gpuStartTime,ge=c.gpuEndTime
                let ks=c.kernelStartTime,ke=c.kernelEndTime
                if gs.isFinite && ge.isFinite && gs>0 && ge>gs {gpuTimes=(gs,ge)}
                if ks.isFinite && ke.isFinite && ks>0 && ke>=ks {cpuSchedule=(ks,ke)}
            }
        } else {
            for j in 0..<n { output[j] = UInt32(j) &* 13 &+ r }
        }
        let end = now()
        let enabledEnd = traced && sign.isEnabled
        if let m = mark { sign.endInterval("KnownControl",m,"v2 cap=\(token, privacy: .public) call=\(i, privacy: .public) mode=\(mode, privacy: .public) phase=E") }
        let outerEnd = traced ? now() : 0
        let clockB = traced ? auditAnchor() : [:]
        if let b = buf {
            let ptr = b.contents().assumingMemoryBound(to: UInt32.self)
            output = Array(UnsafeBufferPointer(start:ptr,count:n))
        }
        for j in 0..<n {
            if output[j] != UInt32(13*j+i+1) { throw Issue.value }
        }
        rows.append(controlRow(mode,i,t,end,pairedTelemetry,submitAt,returnedAt,gpuTag,cpuSchedule,gpuTimes))
        if traced {
            rows[i]["signpost_id"]=String(id.rawValue)
            rows[i]["outer_begin"] = outerBegin
            rows[i]["outer_end"] = outerEnd
            rows[i]["token"] = token
            rows[i]["enabled"] = enabled
            rows[i]["enabled_end"] = enabledEnd
            rows[i]["before"] = clockA
            rows[i]["after"] = clockB
        }
    }
    return rows
}
func predictions(_ dir: URL, _ traced: Bool, _ reps: Int, _ ticket:RunTicket?) throws -> [[String:Any]] {
    let path = dir.appendingPathComponent("binding.json")
    let info = try json(path)
    let panel = args[1] == "panel-cpu", paired = args[1] == "paired"
    guard let meta = info["program"] as? [String:Any], let dims = meta["shape"] as? [Int],
          let policy = info["policy"] as? String else { throw Issue.binding }
    if panel {
        guard !traced, reps == 64, policy == "CPU_ONLY", dims == [1,25,32,64],
              info["schema"] as? String == "panel-cpu/1" else { throw Issue.binding }
    }
    var order = [Int]()
    if paired {
        guard reps == 32, policy == "CPU_ONLY", dims == [1,128,32,128],
              info["label"] as? String == "ANEControl" else { throw Issue.binding }
        let key = try json(dir.appendingPathComponent("order.json"))
        guard let bits = key["cpu_first"] as? [Int], bits.count == 16,
              bits.allSatisfy({ $0 == 0 || $0 == 1 }),
              (0..<8).allSatisfy({ bits[$0] + bits[$0+8] == 1 }) else { throw Issue.binding }
        order = bits
    }
    // One trace-only commissioning change: match the paired control's
    // settling period BEFORE loading the model, outside the model-load and prediction timings.
    // This is a startup-lag experiment, not evidence that recording is ready.
    if traced && args[1]=="predict" && reps==32 && policy=="CPU_ONLY"
        && info["label"] as? String=="W8" {
        Thread.sleep(forTimeInterval: 2)
    }
    let config = MLModelConfiguration()
    switch policy {
        case "CPU_ONLY":config.computeUnits = .cpuOnly
        case "CPU_AND_GPU":config.computeUnits = .cpuAndGPU
        case "CPU_AND_NE":config.computeUnits = .cpuAndNeuralEngine
        case "ALL":config.computeUnits = .all
        default:throw Issue.usage
    }
    if let tag=ticket?.cpuTag {config.modelDisplayName=tag}
    let begin = now()
    let model = try MLModel(contentsOf:dir.appendingPathComponent("model.mlmodelc"),configuration:config)
    let load = now()-begin
    let desc = model.modelDescription
    guard desc.inputDescriptionsByName.count == 1, desc.outputDescriptionsByName.count == 1,
          let xname = desc.inputDescriptionsByName.keys.first,
          let yname = desc.outputDescriptionsByName.keys.first else { throw Issue.shape }
    if !panel {
        guard meta["input"] as? String == xname, meta["output"] as? String == yname else { throw Issue.binding }
    }
    var alternate: MLModel?
    var alternateLoad:UInt64=0
    if paired {
        let cfg = MLModelConfiguration()
        cfg.computeUnits = .cpuAndNeuralEngine
        if let tag=ticket?.neTag {cfg.modelDisplayName=tag}
        let secondStart=now()
        alternate = try MLModel(contentsOf:dir.appendingPathComponent("model.mlmodelc"),configuration:cfg)
        alternateLoad=now()-secondStart
    }
    let x = try MLMultiArray(shape:dims.map { NSNumber(value:$0) }, dataType:.float16)
    let folder = dir.appendingPathComponent("vectors")
    let count = panel ? 64 : 8
    let inputs = try (0..<count).map { try Data(contentsOf:folder.appendingPathComponent("x\($0).bin")) }
    let expected = try (0..<count).map { try Data(contentsOf:folder.appendingPathComponent("y\($0).bin")) }
    if panel && Set(inputs.map(digest)).count != count { throw Issue.binding }
    var rows = [[String:Any]]()
    var previousCPU=[String:UInt64]()
    var previousEnd:UInt64=0,previousHashed:UInt64=0
    let detailed=panel || paired
    let cellID=try digest(Data(contentsOf:path))
    for i in 0..<reps {
        try autoreleasepool {
            let pre=paired ? processSample():[:]
            let f = panel ? i : (paired ? (i/2)%8 : i%8)
            let useNEPolicy = paired && i%2 == order[i/2]
            let active: MLModel
            if useNEPolicy {
                guard let other = alternate else { throw Issue.binding }
                active = other
            } else { active = model }
            let packAt=now()
            guard inputs[f].count == 2*x.count else { throw Issue.shape }
            try x.withUnsafeMutableBytes { raw, strides in
                let ix=try offsets(x,dims,strides,raw.count)
                inputs[f].withUnsafeBytes { (bytes: UnsafeRawBufferPointer) in
                    for j in ix.indices {
                        let word=bytes.loadUnaligned(fromByteOffset:2*j,as:UInt16.self)
                        raw.storeBytes(of:word,toByteOffset:2*ix[j],as:UInt16.self)
                    }
                }
            }
            let providerAt=now()
            let feed = try MLDictionaryFeatureProvider(dictionary:[xname:MLFeatureValue(multiArray:x)])
            let readyAt=now()
            let pacingRequest:UInt64=traced ? paceV2(paired ? i/2 : i):0
            let pacedAt=traced ? now():readyAt
            let id = sign.makeSignpostID()
            let clockA = traced ? auditAnchor() : [:]
            let enabled = traced && sign.isEnabled
            let outerBegin = traced ? now() : 0
            let mark = traced ? sign.beginInterval("Prediction",id:id,"v2 cap=\(captureV2, privacy: .public) call=\(i, privacy: .public) mode=predict phase=B") : nil
            let cpuBefore=detailed ? activeCPU():[:]
            let t = now()
            let prediction: MLFeatureProvider
            do { prediction = try active.prediction(from:feed) }
            catch {
                if let m = mark { sign.endInterval("Prediction",m,"aborted") }
                throw error
            }
            let end = now()
            let cpuAfter=detailed ? activeCPU():[:]
            let enabledEnd = traced && sign.isEnabled
            if let m = mark { sign.endInterval("Prediction",m,"v2 cap=\(captureV2, privacy: .public) call=\(i, privacy: .public) mode=predict phase=E") }
            let outerEnd = traced ? now() : 0
            let clockB = traced ? auditAnchor() : [:]
            let readAt=now()
            guard let y = prediction.featureValue(for:yname)?.multiArrayValue else { throw Issue.missing }
            var out=Data(count:expected[f].count)
            try y.withUnsafeBytes { raw in
                let iy=try offsets(y,dims,y.strides.map{$0.intValue},raw.count)
                guard iy.count*2==out.count else {throw Issue.shape}
                out.withUnsafeMutableBytes { (dest: UnsafeMutableRawBufferPointer) in
                    for j in iy.indices {
                        let word=raw.loadUnaligned(fromByteOffset:2*iy[j],as:UInt16.self)
                        dest.storeBytes(of:word,toByteOffset:2*j,as:UInt16.self)
                    }
                }
            }
            let verifyAt=now()
            guard out == expected[f] else { throw Issue.value }
            let verifiedAt=now()
            let inDigest=digest(inputs[f]),outDigest=digest(out)
            let hashedAt=now()
            rows.append(["iteration":i,"vector":f,"input":inDigest,"actual":outDigest,
                         "start_ns":t,"end_ns":end,"predict_ns":end-t,"exact":true])
            if detailed {
                // All durations are host ns. Never invent a gap after the last result.
                rows[i]["pack_ns"]=providerAt-packAt
                rows[i]["provider_ns"]=readyAt-providerAt
                rows[i]["pacing_window_ns"]=pacedAt-readyAt
                rows[i]["pacing_request_ns"]=pacingRequest
                rows[i]["before_call_ns"]=t-pacedAt
                rows[i]["after_call_ns"]=readAt-end
                rows[i]["read_ns"]=verifyAt-readAt
                rows[i]["compare_ns"]=verifiedAt-verifyAt
                rows[i]["digest_ns"]=hashedAt-verifiedAt
                rows[i]["cell_binding"]=cellID
                rows[i]["prediction_cpu"]=deltaCPU(cpuBefore,cpuAfter)
                if i>0 {
                    guard previousEnd<=previousHashed,previousHashed<=packAt else {throw Issue.value}
                    rows[i]["gap_before_ns"]=t-previousEnd
                    rows[i]["between_ns"]=packAt-previousHashed
                    rows[i]["gap_cpu"]=deltaCPU(previousCPU,cpuBefore)
                }
                previousCPU=cpuAfter;previousEnd=end;previousHashed=hashedAt
            }
            if paired {
                rows[i]["host_before"]=pre
                rows[i]["host_after"]=processSample()
                if let ticket=ticket {
                    // Independent readback of the actually selected object, still only a policy.
                    rows[i]["loaded_policy"]=policyReadback(active)
                    rows[i]["model_tag"]=useNEPolicy ? ticket.neTag:ticket.cpuTag
                    rows[i]["model_tag_readback"]=instanceReadback(active,ticket)
                }
                rows[i]["policy_load_ns"] = useNEPolicy ? alternateLoad : load
                rows[i]["policy"] = useNEPolicy ? "CPU_AND_NE" : "CPU_ONLY"
            } else {
                rows[i]["load_ns"] = load
                if panel { rows[i]["policy"] = policy }
            }
            if traced {
                rows[i]["signpost_id"]=String(id.rawValue)
                rows[i]["outer_begin"] = outerBegin
                rows[i]["outer_end"] = outerEnd
                rows[i]["token"] = captureV2
                rows[i]["enabled"] = enabled
                rows[i]["enabled_end"] = enabledEnd
                rows[i]["before"] = clockA
                rows[i]["after"] = clockB
            }
        }
    }
    return rows
}
func run() throws {
    guard args.count == 6, let reps = Int(args[5]), (8...1024).contains(reps),
          ["predict","cpu","gpu","panel-cpu","paired"].contains(args[1]), ["trace","plain"].contains(args[4]) else { throw Issue.usage }
    let dir = URL(fileURLWithPath:args[2],isDirectory:true)
    let trace = args[4]=="trace"
    let results: [[String:Any]]
    let paired = args[1] == "paired"
    var ticket:RunTicket?
    var extras = [String:[[String:Any]]]()
    if paired {
        guard reps == 32, !trace || sign.isEnabled else { throw Issue.usage }
        let meta = try json(dir.appendingPathComponent("binding.json"))
        guard meta["label"] as? String == "ANEControl", meta["policy"] as? String == "CPU_ONLY" else { throw Issue.binding }
        let orderDoc=try json(dir.appendingPathComponent("order.json"))
        ticket=try RunTicket(orderDoc,trace)
        if meta["metal_sha256"] != nil, case nil=ticket {throw Issue.binding}
        var library: URL?
        if let wanted=meta["metal_sha256"] as? String {
            let item=dir.appendingPathComponent("known.metallib")
            guard try digest(Data(contentsOf:item))==wanted else { throw Issue.binding }
            library=item
        }
        if trace { Thread.sleep(forTimeInterval: 2) }
        for kind in ["cpu","gpu"] {
            let unique = UUID().uuidString.replacingOccurrences(of:"-",with:"").lowercased()
            extras[kind] = try knownControl(kind,trace,2,token:unique,library:library,gpuTag:ticket?.gpuTag,pairedTelemetry:true)
        }
    }
    if ["predict","panel-cpu","paired"].contains(args[1]) {
        results = try predictions(dir,trace,reps,ticket)
    } else {
        results = try knownControl(args[1],trace,reps)
    }
    let file = URL(fileURLWithPath:args[3])
    guard !FileManager.default.fileExists(atPath:file.path) else { throw Issue.usage }
    let binding = try digest(Data(contentsOf:dir.appendingPathComponent("binding.json")))
    var receipt:[String:Any] = ["mode":args[1],"traced":trace,"binding":binding,"calls":results]
    if paired {
        if trace { Thread.sleep(forTimeInterval: 2) }
        receipt["mode"] = "predict"
        receipt["schema"] = "paired-calibration/1"
        receipt["controls"] = extras
        if let key=ticket {
            receipt["session"]=key.session
            receipt["pass_id"]=key.passID
            receipt["producer_first_uptime_ns"]=producerStart
            receipt["producer_last_uptime_ns"]=now()
        }
        receipt["order_sha256"] = try digest(Data(contentsOf:dir.appendingPathComponent("order.json")))
    }
    if trace {
        receipt["producer_first_uptime_ns"] = producerStart
        receipt["producer_last_uptime_ns"] = now()
        receipt["producer_pid"] = ProcessInfo.processInfo.processIdentifier
        receipt["capture"] = captureV2
        receipt["protocol"] = paired ? "paired-calibration/1" : "strict-witness/2.1"
    }
    try JSONSerialization.data(withJSONObject:receipt,options:[.sortedKeys]).write(to:file,options:.atomic)
}
do {
    try run()
} catch {
    // Record a bounded error classification, not an arbitrary message containing paths.
    if args.count == 6, ["predict","cpu","gpu","panel-cpu","paired"].contains(args[1]) {
        let output = URL(fileURLWithPath:args[3]).deletingLastPathComponent().appendingPathComponent("\(args[1])-failure.json")
        let reason = (error as? Issue).map { String(describing:$0) } ?? "native_api_error"
        let value:[String:Any] = ["mode":args[1],"traced":args[4]=="trace","reason":reason]
        if !FileManager.default.fileExists(atPath: output.path), let data = try? JSONSerialization.data(withJSONObject:value,options:[.sortedKeys]) {
            try? data.write(to:output,options:.atomic)
        }
    }
    // Full native error remains solely in the operator's private log.
    fputs("Native probe failed: \(error)\n",stderr)
    exit(2)
}
