# Keccak Neural Engine

This project began in January 2024 in response to an Apple internship proposal, "Implementation of cryptographic primitives on ML dedicated computational units." The research question was whether cryptographic primitives could be executed on dedicated computational units, such as the Apple Neural Engine or GPU, instead of the main CPU.

The approach explored here is to express Keccak/SHA-3 as neural-network-compatible vector arithmetic. The initial experiments developed a NumPy Keccak-f permutation. On 1 February 2024, Alexey Nazarov proposed encoding each bit as a separate 0/1 tensor element and replacing Boolean operations with tensor arithmetic for JIT/Core ML. Subsequent byte-based experiments encountered a PyTorch limitation in per-lane rotation on 5 February 2024.

This historical snapshot preserves three source excerpts recovered from six dated posts. The complete final 2024 PyTorch file has not been recovered; these are the surviving experiments, including the final documented Rho obstacle. The code is retained unchanged, with the original dates and SHA-256 hashes in `historical/manifest.json`. Development has included AI assistance.

The work resumed in December 2026 to resolve the outstanding implementation obstacle, reproduce the results and explore execution of cryptographic primitives on dedicated accelerator hardware.
