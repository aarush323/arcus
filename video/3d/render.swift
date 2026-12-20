// Emit tightly packed RGBA frames for ffmpeg. Usage: render SHADER WIDTH HEIGHT FIRST COUNT
import Foundation
import Metal

let args = CommandLine.arguments
guard args.count == 6, let width = Int(args[2]), let height = Int(args[3]),
      let start = Int(args[4]), let frames = Int(args[5]), let device = MTLCreateSystemDefaultDevice() else {
    fatalError("Usage: render SHADER WIDTH HEIGHT FIRST COUNT (requires a Metal GPU)")
}
let source = try String(contentsOfFile: "studio.metal", encoding: .utf8)
    + String(contentsOfFile: args[1], encoding: .utf8)
let library = try device.makeLibrary(source: source, options: nil)
let kernel = try device.makeComputePipelineState(function: library.makeFunction(name: "shoot")!)
let queue = device.makeCommandQueue()!
let size = width * height * 4
let buffer = device.makeBuffer(length: size, options: .storageModeShared)!
for frame in start..<(start + frames) {
    autoreleasepool {
        let command = queue.makeCommandBuffer()!
        let encoder = command.makeComputeCommandEncoder()!
        encoder.setComputePipelineState(kernel)
        encoder.setBuffer(buffer, offset: 0, index: 0)
        var uniforms = SIMD4<Float>(Float(width), Float(height), Float(frame)/30, Float(frame))
        encoder.setBytes(&uniforms, length: MemoryLayout.size(ofValue: uniforms), index: 1)
        encoder.dispatchThreads(MTLSize(width: width, height: height, depth: 1),
                                threadsPerThreadgroup: MTLSize(width: 16, height: 8, depth: 1))
        encoder.endEncoding()
        command.commit()
        command.waitUntilCompleted()
        if let error = command.error { fatalError(error.localizedDescription) }
        FileHandle.standardOutput.write(Data(bytesNoCopy: buffer.contents(), count: size, deallocator: .none))
    }
}
