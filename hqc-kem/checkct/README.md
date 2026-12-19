# Constant-time checks

With the pinned nightly, `ctverify`, the RustCrypto fork of `cargo-checkct`, and BINSEC 0.11.3 installed, run this from the repository root.

```sh
cargo ctverify run --dir hqc-kem --checks control-flow,memory-access --timeout 10 --jobs 2
```

The same seven checks run on AArch64, x86-64, RV32I, RV32IMAC, Cortex-M0, Cortex-M3 and Cortex-M4F.
Plain RV32I exercises software multiplication with secret rejection candidates and a secret current-vector index.

| Entry point | Secret inputs and coverage |
| --- | --- |
| HQC-128 modular sampler | All 32 bytes of `theta`. Uses the production encryption weight and writes all 277 words. |
| HQC-128 rejection pass | Two full 277-word outputs and a public weight of one or two. Three independent secret 24-bit draws exercise rejection, duplicates, vector transitions and the already-full state. Cortex-M0 checks one secret draw to keep the scan fast. |
| GF(256) multiplication and inversion | Both multiplication operands and the inversion operand are secret field elements. |
| Reed-Solomon error locator | Four independently secret GF(256) syndromes exercise all four Berlekamp iterations at public degree bound two. The entire locator is retained. |
| HQC-128 Reed-Muller peak selection | Two independent secret signs yield a Hadamard coefficient of -128, 0 or 128 against a fixed peak of +64. These spectra arise from three RM codewords and exercise both the winning position and its sign. |
| Shared-secret equality | Both 32-byte shared secrets are independently secret. |

The workspace enables `hqc_checkct` only for these drivers to access the crate internals.

CI checks branches and memory addresses. It runs two analyses at a time with a ten-second limit per entrypoint. A leak, timeout or analyzer error fails the check. A missing shared BINSEC installation fails the job at cache restore. The job has a three-minute wall-clock limit including setup.

Full KEM operations, the variable-time rejection fallback and instruction latency are outside this profile.

## Stable x86-64 release check

On Linux with Rust 1.100.1, `ctverify` from Git, and Valgrind installed, run `bash hqc-kem/checkct/decoder-trace.sh` from the repository root. The job builds the normal optimized KAT test with the default features plus `kem` and `pkcs8`. Each run decapsulates the same HQC-128 ciphertext with one salt bit flipped, using the decapsulation keys from KATs 0, 1, 2, and 15. For this ciphertext the Reed-Solomon decoder flags one position with key 15 and none with keys 0, 1, and 2. This exercises both values of the error mask in `compute_error_values`.

Callgrind collects instruction execution counts only during concatenated decoding. The check compares counts at each executable address, including inlined field operations and decoder callees. A missing decoder profile or a difference between keys fails the job. This comparison covers those four keys and that ciphertext.
