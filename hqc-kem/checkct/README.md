# Constant-time checks

With the pinned nightly, the RustCrypto fork of `cargo-checkct` and BINSEC 0.11.3 installed, run this from the repository root.

```sh
cargo checkct run --dir hqc-kem --checks control-flow,memory-access --timeout 10 --jobs 2
```

The same five checks run on AArch64, x86-64, RV32I, RV32IMAC, Cortex-M0, Cortex-M3 and Cortex-M4F.
Plain RV32I exercises software multiplication with secret rejection candidates and a secret current-vector index.

| Entry point | Secret inputs and coverage |
| --- | --- |
| HQC-128 modular sampler | All 32 bytes of `theta`. Uses the production encryption weight and writes all 277 words. |
| HQC-128 rejection pass | Two full 277-word outputs and a public weight of one or two. Three independent secret 24-bit draws exercise rejection, duplicates, vector transitions and the already-full state. Cortex-M0 checks one secret draw to keep the scan fast. |
| GF(256) multiplication and inversion | Both multiplication operands and the inversion operand are secret field elements. |
| Shared-secret equality | Both 32-byte shared secrets are independently secret. |

The workspace enables `hqc_checkct` only for these drivers to access the crate internals.

CI checks branches and memory addresses. It runs two analyses at a time with a ten-second limit per entrypoint. A leak, timeout or analyzer error fails the check. A missing shared BINSEC installation is reported as a skip in the job summary. The job has a three-minute wall-clock limit including setup.

Full KEM operations, the variable-time rejection fallback and instruction latency are outside this profile.
