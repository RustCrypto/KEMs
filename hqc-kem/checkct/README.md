# Constant-time checks

With the pinned nightly, the RustCrypto fork of `cargo-checkct` and BINSEC 0.11.3 installed, run this from the repository root.

```sh
cargo checkct run --dir hqc-kem --checks control-flow,memory-access --timeout 10 --jobs 2
```

| Release target | Entry points |
| --- | --- |
| `aarch64-unknown-none`, `x86_64-unknown-linux-gnu`, `riscv32imac-unknown-none-elf`, `thumbv7m-none-eabi`, `thumbv7em-none-eabihf` | HQC-128 modular fixed-weight sampler, GF(256) multiplication and inversion, shared-secret equality |
| `thumbv6m-none-eabi` | Shared-secret equality |

The sampler starts from 32 secret bytes of `theta` and writes the full 277-word output using the production encryption weight. The field operands and both 32-byte shared secrets are independently secret. The workspace enables `hqc_checkct` only for these drivers to access the crate internals.

CI checks branches and memory addresses. It runs two analyses at a time with a ten-second limit per entrypoint. A leak, timeout or analyzer error fails the check. A missing shared BINSEC installation is reported as a skip in the job summary. The job has a three-minute wall-clock limit including setup.

Full KEM operations, rejection sampling and instruction latency are outside this profile.
