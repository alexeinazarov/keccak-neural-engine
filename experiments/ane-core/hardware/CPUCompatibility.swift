// CPU-only compatibility, not ANE or benchmark evidence. Canonical raw Keccak state boundary.
import Foundation
import CoreML
import Darwin

enum Failure: Error { case arguments, shape, dtype, nonAlphabet, mismatch }
func run() throws {
    let a = CommandLine.arguments
    guard a.count == 7, ["W","V"].contains(a[2]), ["signed","binary"].contains(a[3]),
          let b = Int(a[4]), [8,32].contains(b) else { throw Failure.arguments }
    let layout = a[2], binary = a[3] == "binary"
    let raw = [UInt8](try Data(contentsOf: URL(fileURLWithPath:a[5])))
    let expected = [UInt8](try Data(contentsOf: URL(fileURLWithPath:a[6])))
    let n = 200*b
    guard raw.count == 8*n, expected.count == raw.count else { throw Failure.arguments }
    let cfg = MLModelConfiguration(); cfg.computeUnits = .cpuOnly
    let model = try MLModel(contentsOf: URL(fileURLWithPath:a[1]), configuration:cfg)
    let d = model.modelDescription
    guard d.inputDescriptionsByName.count == 1, d.outputDescriptionsByName.count == 1,
          let (input, desc) = d.inputDescriptionsByName.first,
          let c = desc.multiArrayConstraint, let output = d.outputDescriptionsByName.keys.first else { throw Failure.shape }
    let shape = layout == "V" ? [1,25,64,b] : [1,25,b,64]
    guard c.shape.map({$0.intValue}) == shape, c.dataType == .float16 else { throw Failure.dtype }
    let x = try MLMultiArray(shape:c.shape,dataType:c.dataType)
    func index(_ slot:Int,_ lane:Int,_ bit:Int) -> [NSNumber] {
        return (layout == "V" ? [0,lane,bit,slot] : [0,lane,slot,bit]).map { NSNumber(value:$0) }
    }
    for group in 0..<8 {
        for k in 0..<(1600*b) {
            let flag = (raw[group*n+k/8] >> UInt8(k%8)) & 1
            x[index(k/1600,(k%1600)/64,k%64)] = NSNumber(value: binary ? Int(flag) : 1-2*Int(flag))
        }
        let feed = try MLDictionaryFeatureProvider(dictionary:[input:MLFeatureValue(multiArray:x)])
        let pred = try model.prediction(from:feed)
        guard let y = pred.featureValue(for:output)?.multiArrayValue, y.shape.map({$0.intValue}) == shape else { throw Failure.shape }
        guard y.dataType == .float16 else { throw Failure.dtype }
        var out = [UInt8](repeating:0,count:n)
        for k in 0..<(1600*b) {
            let v = y[index(k/1600,(k%1600)/64,k%64)].doubleValue
            if v == (binary ? 1 : -1) { out[k/8] |= UInt8(1) << UInt8(k%8) }
            else if v != (binary ? 0 : 1) { throw Failure.nonAlphabet }
        }
        guard out.elementsEqual(expected[group*n..<(group+1)*n]) else { throw Failure.mismatch }
    }
    print("CPU_ONLY exact=yes, layout=\(layout), alphabet=\(a[3]), batch=\(b), states=\(b*8), placement=not-evaluated")
}
do { try run() }
catch Failure.mismatch { fputs("oracle mismatch\n",stderr);exit(42) }
catch { fputs("compatibility failure: \(error)\n",stderr);exit(1) }
