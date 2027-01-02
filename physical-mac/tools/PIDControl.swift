// Standalone opt-in control. Only launched by pid_log_capture.py.
// No marker contract changes to MacControl or Probe.
import Foundation
import CoreML
import Darwin
import OSLog

enum Failure: Error { case input, model, clock, output }
func emit(_ row:[String:Any]) throws {
    let encoded = try JSONSerialization.data(withJSONObject: row, options:[.sortedKeys])
    FileHandle.standardOutput.write(encoded + Data([10]))
}
func anchor(_ phase:String) throws {
    let before=mach_absolute_time()
    let continuous=mach_continuous_time()
    var wall=timespec()
    guard clock_gettime(CLOCK_REALTIME,&wall)==0,wall.tv_sec>=0 else {throw Failure.clock}
    let after=mach_absolute_time()
    let ns=UInt64(wall.tv_sec)*1_000_000_000+UInt64(wall.tv_nsec)
    try emit(["type":"anchor","phase":phase,"absolute_before":before,"continuous":continuous,
              "absolute_after":after,"wall_ns":ns])
}
// Independent sideband only: four consecutive clock brackets per cluster.
// No sample or logging within model.prediction. Preserve the original eight
// endpoints and their acceptance path.
func clockCluster(_ phase:String) throws {
    var rows=[[String:Any]]()
    for _ in 0..<4 {
        let before=mach_absolute_time(),continuous=mach_continuous_time()
        var wall=timespec()
        guard clock_gettime(CLOCK_REALTIME,&wall)==0,wall.tv_sec>=0,
              wall.tv_nsec>=0,wall.tv_nsec<1_000_000_000 else {
            try emit(["type":"clock_cluster","phase":phase,"status":"UNAVAILABLE","samples":[]])
            return
        }
        let after=mach_absolute_time()
        let (seconds,over)=UInt64(wall.tv_sec).multipliedReportingOverflow(by:1_000_000_000)
        let (ns,over2)=seconds.addingReportingOverflow(UInt64(wall.tv_nsec))
        guard !over && !over2 else {
            try emit(["type":"clock_cluster","phase":phase,"status":"UNAVAILABLE","samples":[]])
            return
        }
        rows.append(["absolute_before":before,"continuous":continuous,
                     "absolute_after":after,"wall_ns":ns])
    }
    try emit(["type":"clock_cluster","phase":phase,"status":"COLLECTED","samples":rows])
}
func clockIdle(_ index:Int) throws {
    // Preserve the intended 60ms wall-clock idle budget. Sampling mid-idle
    // can still affect scheduling; don't use this as a throughput benchmark.
    let begin=DispatchTime.now().uptimeNanoseconds
    Thread.sleep(forTimeInterval:0.03)
    try clockCluster("idle_\(index)")
    let end=DispatchTime.now().uptimeNanoseconds
    guard end>=begin else {throw Failure.clock}
    let spent=end-begin
    if spent<60_000_000 {Thread.sleep(forTimeInterval:Double(60_000_000-spent)/1e9)}
}
func tickNS(_ tick:UInt64,_ tb:mach_timebase_info_data_t) throws ->UInt64 {
    // Overflow-safe floor conversion.
    let denom=UInt64(tb.denom),numer=UInt64(tb.numer)
    let (a,over)=((tick/denom).multipliedReportingOverflow(by:numer))
    let (v,over2)=a.addingReportingOverflow((tick%denom)*numer/denom)
    guard !over && !over2 else {throw Failure.clock}
    return v
}
func predict(_ model:MLModel,_ index:Int,_ tb:mach_timebase_info_data_t) throws {
    let shape:[NSNumber]=[1,128,1,128]
    let input=try MLMultiArray(shape:shape,dataType:.float16)
    // Deterministic varied signed integers, no user data.
    let x=(0..<16384).map { (($0*17 + ($0/128)*13 + index*3 + $0/11) % 7)<3 ? -1:1 }
    for i in x.indices { input[i]=NSNumber(value:x[i]) }
    var y=x
    for j in 0..<10 {
        var next=Array(repeating:0,count:x.count)
        for c in 0..<128 {
            let p=(c*17+3+j)%128
            for s in 0..<128 {
                let i=c*128+s
                next[i]=max(0,y[p*128+s]-y[((p+1)%128)*128+s]+x[i])
            }
        }
        y=next
    }
    let provider=try MLDictionaryFeatureProvider(dictionary:["x":MLFeatureValue(multiArray:input)])
    let sa=mach_absolute_time(),sc=mach_continuous_time()
    let out=try model.prediction(from:provider)
    let ec=mach_continuous_time(),ea=mach_absolute_time()
    guard let z=out.featureValue(for:"relu_9")?.multiArrayValue,z.shape==shape,z.count==y.count else {throw Failure.model}
    var exact=true
    for i in y.indices { if z[i].doubleValue != Double(y[i]) {exact=false;break} }
    try emit(["type":"call","index":index,"start_continuous":sc,"end_continuous":ec,
              "start_absolute":sa,"end_absolute":ea,"start_ns":try tickNS(sa,tb),
              "end_ns":try tickNS(ea,tb),"exact":exact])
    guard exact else {throw Failure.output}
}
func run() throws {
    let args=CommandLine.arguments
    guard args.count==3,["CPU_ONLY","CPU_AND_NE"].contains(args[2]) else {throw Failure.input}
    var tb=mach_timebase_info_data_t()
    guard mach_timebase_info(&tb)==KERN_SUCCESS,tb.numer>0,tb.denom>0 else {throw Failure.clock}
    var resolution=timespec()
    guard clock_getres(CLOCK_REALTIME,&resolution)==0,
          resolution.tv_sec>=0,resolution.tv_nsec>=0,resolution.tv_nsec<1_000_000_000 else {throw Failure.clock}
    let (secondsNS,overflow)=UInt64(resolution.tv_sec).multipliedReportingOverflow(by:1_000_000_000)
    let (resolutionNS,overflow2)=secondsNS.addingReportingOverflow(UInt64(resolution.tv_nsec))
    guard !overflow && !overflow2 && resolutionNS>0 else {throw Failure.clock}
    let log=Logger(subsystem:"org.keccak.study.pid-control",category:"Readiness")
    try emit(["type":"ready","pid":Int(getpid()),"timebase_numer":tb.numer,"timebase_denom":tb.denom,"wall_resolution_ns":resolutionNS,"clock_series_version":1])
    var authorized=false
    while let command=readLine() {
        if command=="go" {authorized=true;break}
        if command=="exit" {return}
        guard command.hasPrefix("probe "),command.count==38 else {throw Failure.input}
        let nonce=String(command.dropFirst(6))
        guard nonce.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else {throw Failure.input}
        log.notice("pid-control-ready \(nonce, privacy:.public)")
    }
    // Require explicit go; a closed input pipe cannot start model work.
    guard authorized else {throw Failure.input}
    // Parent keeps this process alive after done until logger is reaped.
    for _ in 0..<4 {try anchor("before")}
    let config=MLModelConfiguration()
    config.computeUnits = args[2]=="CPU_AND_NE" ? .cpuAndNeuralEngine:.cpuOnly
    let compiled=try MLModel.compileModel(at:URL(fileURLWithPath:args[1]))
    try clockCluster("after_compile")
    let model=try MLModel(contentsOf:compiled,configuration:config)
    try clockCluster("after_load")
    for i in 0..<6 {try autoreleasepool {try predict(model,i,tb)};try clockIdle(i)}
    for _ in 0..<4 {try anchor("after")}
    try emit(["type":"done"])
    guard readLine()=="exit" else {throw Failure.input}
}
do { try run() } catch {try? emit(["type":"failure"]); _ = readLine(); exit(2)}
