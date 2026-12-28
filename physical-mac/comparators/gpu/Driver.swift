// Standalone GPU baseline. Never link to the strict probe.
import Foundation
import Metal
import Darwin
enum Failure: Error { case input, device, command, mismatch }
func ns() -> UInt64 { DispatchTime.now().uptimeNanoseconds }
func run() throws {
    let a=CommandLine.arguments
    guard a.count==6, let b=Int(a[2]), (1...4096).contains(b), let n=Int(a[5]), n>=8, n<=100000, n%8==0 else { throw Failure.input }
    let x=try Data(contentsOf:URL(fileURLWithPath:a[3]))
    let y=try Data(contentsOf:URL(fileURLWithPath:a[4]))
    let bytes=200*b
    guard x.count==bytes*8 && y.count==x.count else { throw Failure.input }
    guard let dev=MTLCreateSystemDefaultDevice(),let q=dev.makeCommandQueue() else { throw Failure.device }
    let code=try String(contentsOfFile:a[1],encoding:.utf8)
    let lib=try dev.makeLibrary(source:code,options:nil)
    guard let fn=lib.makeFunction(name:"perm24") else { throw Failure.device }
    let pipe=try dev.makeComputePipelineState(function:fn)
    guard let src=dev.makeBuffer(length:bytes,options:.storageModeShared),
          let dst=dev.makeBuffer(length:bytes,options:.storageModeShared) else { throw Failure.device }
    let grid=MTLSize(width:b,height:1,depth:1)
    let group=MTLSize(width:min(b,min(pipe.maxTotalThreadsPerThreadgroup,pipe.threadExecutionWidth)),height:1,depth:1)
    var rows=[String]()
    var warmWall:UInt64=0
    var warmCPU:UInt64=0
    func processTime() throws -> UInt64 {
        var v=timespec()
        guard clock_gettime(CLOCK_PROCESS_CPUTIME_ID,&v)==0 else { throw Failure.command }
        return UInt64(v.tv_sec)*1_000_000_000+UInt64(v.tv_nsec)
    }
    for i in 0..<(n+72) {
        if i==72 {
            guard ProcessInfo.processInfo.thermalState == .nominal else { throw Failure.command }
            warmWall=ns();warmCPU=try processTime()
        }
        try autoreleasepool {
            let j=i%8
            let rawStart=ns()
            x.withUnsafeBytes { (p:UnsafeRawBufferPointer) in
                src.contents().copyMemory(from:p.baseAddress!.advanced(by:j*bytes),byteCount:bytes)
            }
            let t=ns()
            guard let cb=q.makeCommandBuffer(),let e=cb.makeComputeCommandEncoder() else { throw Failure.command }
            e.setComputePipelineState(pipe)
            e.setBuffer(src,offset:0,index:0)
            e.setBuffer(dst,offset:0,index:1)
            e.dispatchThreads(grid,threadsPerThreadgroup:group)
            e.endEncoding()
            cb.commit()
            cb.waitUntilCompleted()
            let end=ns()
            guard cb.status == .completed else { throw Failure.command }
            let got=Data(bytes:dst.contents(),count:bytes)
            let readEnd=ns()
            guard got==y.subdata(in:j*bytes..<(j+1)*bytes) else { throw Failure.mismatch }
            if i>=72 {
                let elapsed=cb.gpuEndTime-cb.gpuStartTime
                let gpuNS=(elapsed>0 && cb.gpuStartTime>0) ? String(elapsed*1e9) : ""
                rows.append("\(i-72),\(b),\(t-rawStart),\(end-t),\(readEnd-end),\(readEnd-rawStart),\(gpuNS)")
            }
        }
    }
    let wall=ns()-warmWall;let cpu=(try processTime())-warmCPU
    guard ProcessInfo.processInfo.thermalState == .nominal else { throw Failure.command }
    FileHandle.standardError.write(Data("calls=\(n) wall_ns=\(wall) process_ns=\(cpu) exact=yes placement=GPU-policy-control\n".utf8))
    print("iteration,batch,copy_in_ns,submit_wait_ns,copy_out_ns,raw_service_ns,gpu_command_ns")
    for line in rows { print(line) }
}
try run()
