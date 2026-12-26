// Public APIs only. Build on a physical arm64 Mac. Predetermined non-secret test vectors.
import Foundation
import CoreML
import Metal
import CryptoKit
import os

enum Issue: Error { case shape, value, missing, gpu, binding, usage }
let args = CommandLine.arguments
let sign = OSSignposter(subsystem: "org.keccak.study", category: "Permutation")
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
func knownControl(_ mode: String, _ traced: Bool, _ reps: Int) throws -> [[String:Any]] {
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
        let id = sign.makeSignpostID()
        let mark = traced ? sign.beginInterval("KnownControl",id:id,"call \(i, privacy: .public)") : nil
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
        if let m = mark { sign.endInterval("KnownControl",m) }
        if let b = buf {
            let ptr = b.contents().assumingMemoryBound(to: UInt32.self)
            output = Array(UnsafeBufferPointer(start:ptr,count:n))
        }
        for j in 0..<n {
            if output[j] != UInt32(13*j+i+1) { throw Issue.value }
        }
        rows.append(["iteration":i,"start_ns":t,"end_ns":end,"exact":true,"route":mode])
    }
    return rows
}
func predictions(_ dir: URL, _ traced: Bool, _ reps: Int) throws -> [[String:Any]] {
    let path = dir.appendingPathComponent("binding.json")
    let info = try json(path)
    guard let meta = info["program"] as? [String:Any], let dims = meta["shape"] as? [Int],
          let xname = meta["input"] as? String, let yname = meta["output"] as? String,
          let policy = info["policy"] as? String else { throw Issue.binding }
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
    let x = try MLMultiArray(shape:dims.map { NSNumber(value:$0) }, dataType:.float16)
    let ix = try offsets(x,dims)
    let folder = dir.appendingPathComponent("vectors")
    let inputs = try (0..<8).map { try Data(contentsOf:folder.appendingPathComponent("x\($0).bin")) }
    let expected = try (0..<8).map { try Data(contentsOf:folder.appendingPathComponent("y\($0).bin")) }
    var rows = [[String:Any]]()
    for i in 0..<reps {
        try autoreleasepool {
            let f = i%8
            guard inputs[f].count == 2*x.count else { throw Issue.shape }
            let ptr = x.dataPointer.assumingMemoryBound(to:UInt16.self)
            inputs[f].withUnsafeBytes { (bytes: UnsafeRawBufferPointer) in
                for j in ix.indices { ptr[ix[j]] = bytes.loadUnaligned(fromByteOffset:2*j,as:UInt16.self) }
            }
            let feed = try MLDictionaryFeatureProvider(dictionary:[xname:MLFeatureValue(multiArray:x)])
            let id = sign.makeSignpostID()
            let mark = traced ? sign.beginInterval("Prediction",id:id,"call \(i, privacy: .public)") : nil
            let t = now()
            let prediction = try model.prediction(from:feed)
            let end = now()
            if let m = mark { sign.endInterval("Prediction",m) }
            guard let y = prediction.featureValue(for:yname)?.multiArrayValue else { throw Issue.missing }
            let iy = try offsets(y,dims)
            let outptr = y.dataPointer.assumingMemoryBound(to:UInt16.self)
            var out = Data(count:y.count*2)
            out.withUnsafeMutableBytes { (dest: UnsafeMutableRawBufferPointer) in
                for j in iy.indices { dest.storeBytes(of:outptr[iy[j]],toByteOffset:2*j,as:UInt16.self) }
            }
            guard out == expected[f] else { throw Issue.value }
            rows.append(["iteration":i,"vector":f,"input":digest(inputs[f]),"actual":digest(out),
                         "start_ns":t,"end_ns":end,"predict_ns":end-t,"load_ns":load,"exact":true])
        }
    }
    return rows
}
func run() throws {
    guard args.count == 6, let reps = Int(args[5]), (8...1024).contains(reps),
          ["predict","cpu","gpu"].contains(args[1]), ["trace","plain"].contains(args[4]) else { throw Issue.usage }
    let dir = URL(fileURLWithPath:args[2],isDirectory:true)
    let trace = args[4]=="trace"
    let results: [[String:Any]]
    if args[1] == "predict" {
        results = try predictions(dir,trace,reps)
    } else {
        results = try knownControl(args[1],trace,reps)
    }
    let file = URL(fileURLWithPath:args[3])
    guard !FileManager.default.fileExists(atPath:file.path) else { throw Issue.usage }
    let binding = try digest(Data(contentsOf:dir.appendingPathComponent("binding.json")))
    let receipt:[String:Any] = ["mode":args[1],"traced":trace,"binding":binding,"calls":results]
    try JSONSerialization.data(withJSONObject:receipt,options:[.sortedKeys]).write(to:file,options:.atomic)
}
do {
    try run()
} catch {
    // Record a bounded error classification, not an arbitrary message containing paths.
    if args.count == 6, ["predict","cpu","gpu"].contains(args[1]) {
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
