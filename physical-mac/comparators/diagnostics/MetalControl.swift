// Public API, independent 8-element integer control; not Keccak or ANE attribution.
import Foundation
import Metal
import Darwin

func finish(_ status: String, _ details: [String: Any] = [:], _ code: Int32 = 0) -> Never {
    var result: [String: Any] = ["schema": "metal-integer-control/1", "status": status,
                                  "placement": "NOT DEMONSTRATED: standalone API control only"]
    for (key, value) in details { result[key] = value }
    let bytes = try! JSONSerialization.data(withJSONObject: result, options: [.sortedKeys])
    FileHandle.standardOutput.write(bytes)
    FileHandle.standardOutput.write(Data("\n".utf8))
    exit(code)
}

guard let device = MTLCreateSystemDefaultDevice() else { finish("no_default_device") }
let code = """
#include <metal_stdlib>
using namespace metal;
kernel void control(device const uint* x [[buffer(0)]], device uint* y [[buffer(1)]], uint i [[thread_position_in_grid]]) {
    if (i < 8) { y[i] = (x[i] ^ 0xA5A5A5A5u) + 17u; }
}
"""
let inputs: [UInt32] = [0, 1, 0xFFFFFFFF, 0x80000000, 0x12345678, 42, 0xA5A5A5A5, 0x5A5A5A5A]
let expected = inputs.map { ($0 ^ 0xA5A5A5A5) &+ 17 }
let length = inputs.count * MemoryLayout<UInt32>.stride
let src = inputs.withUnsafeBytes { bytes in device.makeBuffer(bytes: bytes.baseAddress!, length: length, options: .storageModeShared) }
guard let input = src,
      let output = device.makeBuffer(length: length, options: .storageModeShared),
      let queue = device.makeCommandQueue() else { finish("device_resources_unavailable", ["device_available":true]) }
let sentinel: UInt32 = 0xDEADBEEF
output.contents().bindMemory(to: UInt32.self, capacity: inputs.count).initialize(repeating: sentinel, count: inputs.count)
let pipe: MTLComputePipelineState
do {
    let library = try device.makeLibrary(source: code, options: nil)
    guard let fn = library.makeFunction(name: "control") else { finish("function_unavailable", ["device_available":true]) }
    pipe = try device.makeComputePipelineState(function: fn)
} catch { finish("pipeline_unavailable", ["device_available":true]) }
guard let cb = queue.makeCommandBuffer(), let enc = cb.makeComputeCommandEncoder() else { finish("command_unavailable", ["device_available":true]) }
enc.setComputePipelineState(pipe)
enc.setBuffer(input, offset: 0, index: 0)
enc.setBuffer(output, offset: 0, index: 1)
enc.dispatchThreads(MTLSize(width:8,height:1,depth:1), threadsPerThreadgroup:MTLSize(width:min(8,pipe.maxTotalThreadsPerThreadgroup),height:1,depth:1))
enc.endEncoding()
cb.commit()
cb.waitUntilCompleted()
guard cb.status == .completed else { finish("command_not_completed", ["device_available":true, "command_status":cb.status.rawValue]) }
let actual = Array(UnsafeBufferPointer(start:output.contents().assumingMemoryBound(to:UInt32.self),count:inputs.count))
guard actual == expected else { finish("wrong_output", ["device_available":true, "exact":false, "checked_words":8], 2) }
let timestamps = cb.gpuStartTime.isFinite && cb.gpuEndTime.isFinite && cb.gpuStartTime > 0 && cb.gpuEndTime > cb.gpuStartTime
finish("exact_integer_api_control", ["device_available":true,"exact":true,"checked_words":8,"device_timestamps_available":timestamps])
