// Standalone public Core ML benchmark. Never installed in the placement probe.
// Arguments: model.mlmodelc W|V batch raw.x raw.y cpu|ne|gpu iterations
import Foundation
import CoreML
import Darwin
enum Problem: Error { case arguments, shape, dtype, nonSign, mismatch, thermal, clock }
func tick() -> UInt64 { DispatchTime.now().uptimeNanoseconds }
func cpu() throws -> UInt64 {
    var v = timespec()
    guard clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &v) == 0 else { throw Problem.clock }
    return UInt64(v.tv_sec)*1_000_000_000 + UInt64(v.tv_nsec)
}
func shapeOf(_ m: MLMultiArray) -> [Int] { m.shape.map { $0.intValue } }
func offsets(_ m: MLMultiArray, _ layout: String, _ b: Int) throws -> [Int] {
    let v = layout == "V"
    guard shapeOf(m) == (v ? [1,25,64,b] : [1,25,b,64]) else { throw Problem.shape }
    let stride=m.strides.map { $0.intValue }
    guard stride.count==4 && stride.allSatisfy({ $0 > 0 && $0 <= 100_000_000 }) else { throw Problem.shape }
    var order=[Int]()
    order.reserveCapacity(1600*b)
    for j in 0..<b {
        for lane in 0..<25 {
            for bit in 0..<64 {
                order.append(lane*stride[1] + (v ? bit : j)*stride[2] + (v ? j : bit)*stride[3])
            }
        }
    }
    guard Set(order).count == order.count else { throw Problem.shape }
    return order
}
func fill<F: BinaryFloatingPoint>(_ x: UnsafeMutablePointer<F>, _ src: [UInt8], _ idx: [Int]) {
    for k in idx.indices { x[idx[k]] = (src[k>>3] & (UInt8(1) << (k&7))) == 0 ? 1 : -1 }
}
func decode<F: BinaryFloatingPoint>(_ x: UnsafeMutablePointer<F>, _ dst: inout [UInt8], _ idx: [Int]) throws {
    for j in dst.indices {
        var val: UInt8 = 0
        for bit in 0..<8 {
            let z=x[idx[8*j+bit]]
            if z == -1 { val |= UInt8(1) << bit }
            else if z != 1 { throw Problem.nonSign }
        }
        dst[j]=val
    }
}
func bench() throws {
    let a=CommandLine.arguments
    guard a.count==8, ["W","V"].contains(a[2]), let b=Int(a[3]), (1...512).contains(b),
          let n=Int(a[7]), n>=8, n<=200000, n%8==0 else { throw Problem.arguments }
    let config=MLModelConfiguration()
    switch a[6] {
    case "cpu": config.computeUnits = .cpuOnly
    case "ne": config.computeUnits = .cpuAndNeuralEngine
    case "gpu": config.computeUnits = .cpuAndGPU
    default: throw Problem.arguments
    }
    let size=b*200
    func split(_ name:String) throws -> [[UInt8]] {
        let d=try Data(contentsOf:URL(fileURLWithPath:name))
        guard d.count==8*size else { throw Problem.arguments }
        return (0..<8).map { Array(d[($0*size)..<(($0+1)*size)]) }
    }
    let X=try split(a[4]),Y=try split(a[5])
    let load=tick()
    let model=try MLModel(contentsOf:URL(fileURLWithPath:a[1]),configuration:config)
    let loadTime=tick()-load
    let md=model.modelDescription
    guard md.inputDescriptionsByName.count==1, md.outputDescriptionsByName.count==1,
          let (name,desc)=md.inputDescriptionsByName.first, let c=desc.multiArrayConstraint,
          let output=md.outputDescriptionsByName.keys.first else { throw Problem.shape }
    let x=try MLMultiArray(shape:c.shape,dataType:c.dataType)
    let order=try offsets(x,a[2],b)
    var yOrder=[Int](), strides=[Int]()
    var out=[UInt8](repeating:0,count:size)
    var times=[(UInt64,UInt64,UInt64,UInt64,UInt64,UInt64)]()
    times.reserveCapacity(n)
    var cpuStart:UInt64=0,wallStart:UInt64=0
    var firstPhase = [UInt64]()
    for i in 0..<(n+72) {
        if i==72 {
            guard ProcessInfo.processInfo.thermalState == .nominal else { throw Problem.thermal }
            cpuStart=try cpu()
            wallStart=tick()
        }
        try autoreleasepool {
            let j=i%8
            let t0=tick()
            switch x.dataType {
            case .float16: fill(x.dataPointer.assumingMemoryBound(to:Float16.self),X[j],order)
            case .float32: fill(x.dataPointer.assumingMemoryBound(to:Float.self),X[j],order)
            default: throw Problem.dtype
            }
            let t1=tick()
            let feed=try MLDictionaryFeatureProvider(dictionary:[name: MLFeatureValue(multiArray:x)])
            let t2=tick()
            let result=try model.prediction(from:feed)
            let t3=tick()
            guard let y=result.featureValue(for:output)?.multiArrayValue else { throw Problem.shape }
            if i==0 { yOrder=try offsets(y,a[2],b); strides=y.strides.map{$0.intValue} }
            guard shapeOf(y)==shapeOf(x),y.strides.map({$0.intValue})==strides else { throw Problem.shape }
            switch y.dataType {
            case .float16: try decode(y.dataPointer.assumingMemoryBound(to:Float16.self),&out,yOrder)
            case .float32: try decode(y.dataPointer.assumingMemoryBound(to:Float.self),&out,yOrder)
            default: throw Problem.dtype
            }
            let t4=tick()
            guard out==Y[j] else { throw Problem.mismatch }
            let t5=tick()
            if i == 0 { firstPhase = [t1-t0,t2-t1,t3-t2,t4-t3,t5-t4] }
            if i>=72 { times.append((t0-wallStart,t1-t0,t2-t1,t3-t2,t4-t3,t5-t4)) }
        }
    }
    let wall=tick()-wallStart
    let process=(try cpu())-cpuStart
    guard ProcessInfo.processInfo.thermalState == .nominal else { throw Problem.thermal }
    guard firstPhase.count == 5 else { throw Problem.clock }
    let meta="first_encode_ns=\(firstPhase[0]) first_provider_ns=\(firstPhase[1]) first_predict_ns=\(firstPhase[2]) first_read_decode_ns=\(firstPhase[3]) first_verify_ns=\(firstPhase[4]) policy=\(a[6]) layout=\(a[2]) B=\(b) calls=\(n) load_ns=\(loadTime) wall_ns=\(wall) process_ns=\(process) exact=yes placement=unknown\n"
    FileHandle.standardError.write(Data(meta.utf8))
    print("iteration,relative_start_ns,encode_ns,provider_ns,predict_ns,read_decode_ns,verify_ns")
    for (i,t) in times.enumerated() { print("\(i),\(t.0),\(t.1),\(t.2),\(t.3),\(t.4),\(t.5)") }
}
try bench()
