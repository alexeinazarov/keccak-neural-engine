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
let captureV2 = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
func paceV2(_ i: Int) {
    // Diagnostic traffic only. Break the periodic cadence outside the clock brackets.
    if [2, 5, 11, 12, 19, 27].contains(i) {
        Thread.sleep(forTimeInterval: Double(1 + i % 4) * 0.0007)
    }
}
func digest(_ a: Data) -> String {
    SHA256.hash(data: a).map { String(format: "%02x", $0) }.joined()
}
func json(_ f: URL) throws -> [String:Any] {
    guard let v = try JSONSerialization.jsonObject(with: Data(contentsOf: f)) as? [String:Any] else { throw Issue.binding }
    return v
}
func now() -> UInt64 { DispatchTime.now().uptimeNanoseconds }
func offsets(_ a: MLMultiArray, _ dims: [Int]) throws -> [Int] {
    guard a.shape.map({$0.intValue}) == dims && a.dataType == .float16 else { throw Issue.shape }
    let stride = a.strides.map { $0.intValue }
    return (0..<a.count).map { i in
        var n = i, r = 0
        for j in dims.indices.reversed() { r += (n % dims[j]) * stride[j]; n /= dims[j] }
        return r
    }
}
func knownControl(_ mode: String, _ traced: Bool, _ reps: Int, token: String = captureV2) throws -> [[String:Any]] {
    let n = 1 << 20
    var use: MTLComputePipelineState?
    var queue: MTLCommandQueue?
    var buf: MTLBuffer?
    if mode == "gpu" {
        guard let dev = MTLCreateSystemDefaultDevice() else { throw Issue.gpu }
        let lib = try dev.makeLibrary(source: """
        #include <metal_stdlib>
        using namespace metal;
        kernel void known(device uint *out [[buffer(0)]],constant uint &r [[buffer(1)]],uint i [[thread_position_in_grid]]) {
           out[i] = i*13u+r;
        }
        """,options:nil)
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
        var r = UInt32(i+1)
        if mode == "gpu" {
            guard let p = use, let q = queue, let b = buf, let c = q.makeCommandBuffer(),
                  let enc = c.makeComputeCommandEncoder() else { throw Issue.gpu }
            enc.setComputePipelineState(p)
            enc.setBuffer(b,offset:0,index:0)
            enc.setBytes(&r,length:4,index:1)
            enc.dispatchThreads(MTLSize(width:n,height:1,depth:1),
                                threadsPerThreadgroup:MTLSize(width:min(256,p.maxTotalThreadsPerThreadgroup),height:1,depth:1))
            enc.endEncoding()
            c.commit()
            c.waitUntilCompleted()
            guard c.status == .completed else { throw Issue.gpu }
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
        rows.append(["iteration":i,"start_ns":t,"end_ns":end,"exact":true,"route":mode])
        if traced {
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
func predictions(_ dir: URL, _ traced: Bool, _ reps: Int) throws -> [[String:Any]] {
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
    let config = MLModelConfiguration()
    switch policy {
        case "CPU_ONLY":config.computeUnits = .cpuOnly
        case "CPU_AND_GPU":config.computeUnits = .cpuAndGPU
        case "CPU_AND_NE":config.computeUnits = .cpuAndNeuralEngine
        case "ALL":config.computeUnits = .all
        default:throw Issue.usage
    }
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
    if paired {
        let cfg = MLModelConfiguration()
        cfg.computeUnits = .cpuAndNeuralEngine
        alternate = try MLModel(contentsOf:dir.appendingPathComponent("model.mlmodelc"),configuration:cfg)
    }
    let x = try MLMultiArray(shape:dims.map { NSNumber(value:$0) }, dataType:.float16)
    let ix = try offsets(x,dims)
    let folder = dir.appendingPathComponent("vectors")
    let count = panel ? 64 : 8
    let inputs = try (0..<count).map { try Data(contentsOf:folder.appendingPathComponent("x\($0).bin")) }
    let expected = try (0..<count).map { try Data(contentsOf:folder.appendingPathComponent("y\($0).bin")) }
    if panel && Set(inputs.map(digest)).count != count { throw Issue.binding }
    var rows = [[String:Any]]()
    for i in 0..<reps {
        try autoreleasepool {
            let f = panel ? i : (paired ? (i/2)%8 : i%8)
            let useNEPolicy = paired && i%2 == order[i/2]
            let active: MLModel
            if useNEPolicy {
                guard let other = alternate else { throw Issue.binding }
                active = other
            } else { active = model }
            guard inputs[f].count == 2*x.count else { throw Issue.shape }
            let ptr = x.dataPointer.assumingMemoryBound(to:UInt16.self)
            inputs[f].withUnsafeBytes { (bytes: UnsafeRawBufferPointer) in
                for j in ix.indices { ptr[ix[j]] = bytes.loadUnaligned(fromByteOffset:2*j,as:UInt16.self) }
            }
            let feed = try MLDictionaryFeatureProvider(dictionary:[xname:MLFeatureValue(multiArray:x)])
            if traced { paceV2(paired ? i/2 : i) }
            let id = sign.makeSignpostID()
            let clockA = traced ? auditAnchor() : [:]
            let enabled = traced && sign.isEnabled
            let outerBegin = traced ? now() : 0
            let mark = traced ? sign.beginInterval("Prediction",id:id,"v2 cap=\(captureV2, privacy: .public) call=\(i, privacy: .public) mode=predict phase=B") : nil
            let t = now()
            let prediction: MLFeatureProvider
            do { prediction = try active.prediction(from:feed) }
            catch {
                if let m = mark { sign.endInterval("Prediction",m,"aborted") }
                throw error
            }
            let end = now()
            let enabledEnd = traced && sign.isEnabled
            if let m = mark { sign.endInterval("Prediction",m,"v2 cap=\(captureV2, privacy: .public) call=\(i, privacy: .public) mode=predict phase=E") }
            let outerEnd = traced ? now() : 0
            let clockB = traced ? auditAnchor() : [:]
            guard let y = prediction.featureValue(for:yname)?.multiArrayValue else { throw Issue.missing }
            let iy = try offsets(y,dims)
            let outptr = y.dataPointer.assumingMemoryBound(to:UInt16.self)
            var out = Data(count:y.count*2)
            out.withUnsafeMutableBytes { (dest: UnsafeMutableRawBufferPointer) in
                for j in iy.indices { dest.storeBytes(of:outptr[iy[j]],toByteOffset:2*j,as:UInt16.self) }
            }
            guard out == expected[f] else { throw Issue.value }
            rows.append(["iteration":i,"vector":f,"input":digest(inputs[f]),"actual":digest(out),
                         "start_ns":t,"end_ns":end,"predict_ns":end-t,"exact":true])
            if paired {
                rows[i]["policy"] = useNEPolicy ? "CPU_AND_NE" : "CPU_ONLY"
            } else {
                rows[i]["load_ns"] = load
                if panel { rows[i]["policy"] = policy }
            }
            if traced {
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
    var extras = [String:[[String:Any]]]()
    if paired {
        guard reps == 32, !trace || sign.isEnabled else { throw Issue.usage }
        let meta = try json(dir.appendingPathComponent("binding.json"))
        guard meta["label"] as? String == "ANEControl", meta["policy"] as? String == "CPU_ONLY" else { throw Issue.binding }
        if trace { Thread.sleep(forTimeInterval: 2) }
        for kind in ["cpu","gpu"] {
            let unique = UUID().uuidString.replacingOccurrences(of:"-",with:"").lowercased()
            extras[kind] = try knownControl(kind,trace,2,token:unique)
        }
    }
    if ["predict","panel-cpu","paired"].contains(args[1]) {
        results = try predictions(dir,trace,reps)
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
        receipt["order_sha256"] = try digest(Data(contentsOf:dir.appendingPathComponent("order.json")))
    }
    if trace {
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
