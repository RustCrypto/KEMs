use anyhow::{Context, Result, bail, ensure};
use object::{Architecture, Object, ObjectSegment, ObjectSymbol};
use std::{env, fs};
use unicorn_engine::{Arch, ArmCpuModel, Mode, Prot, RegisterARM, RegisterRISCV, Unicorn};

const BUDGET: u64 = 16 * 1024;
const PAGE: u64 = 4096;
const KEY: u64 = 0x2000_0000;
const OUTPUT: u64 = 0x2000_1000;
const RETURN: u64 = 0x3000_0000;
const STACK_TOP: u64 = 0x4000_0000;

fn measure(elf: &object::File<'_>, name: &str, key: &[u8]) -> Result<u64> {
    // The C ABI wrappers take two pointers and return a boolean in arg0.
    let (mut cpu, [arg0, arg1, sp, lr, pc], return_addr) = match elf.architecture() {
        Architecture::Arm => {
            use RegisterARM::{LR, PC, R0, R1, SP};
            let mut cpu = Unicorn::new_with_data(Arch::ARM, Mode::THUMB | Mode::MCLASS, u64::MAX)?;
            cpu.ctl_set_cpu_model(ArmCpuModel::CORTEX_M0 as i32)?;
            (cpu, [R0, R1, SP, LR, PC].map(i32::from), RETURN | 1)
        }
        Architecture::Riscv32 => {
            use RegisterRISCV as R;
            let cpu = Unicorn::new_with_data(Arch::RISCV, Mode::RISCV32, u64::MAX)?;
            (
                cpu,
                [R::A0, R::A1, R::SP, R::RA, R::PC].map(i32::from),
                RETURN,
            )
        }
        other => bail!("unsupported architecture {other:?}"),
    };

    let base = elf
        .segments()
        .map(|s| s.address())
        .min()
        .context("empty ELF")?
        & !(PAGE - 1);
    let end = elf
        .segments()
        .map(|s| s.address() + s.size())
        .max()
        .context("empty ELF")?;
    cpu.mem_map(base, end.next_multiple_of(PAGE) - base, Prot::ALL)?;
    for segment in elf.segments() {
        cpu.mem_write(segment.address(), segment.data()?)?;
    }
    let entry = elf
        .symbol_by_name(name)
        .context("missing importer")?
        .address();

    // Keep the caller's buffers off-stack. Allow overshoots so CI can report the peak.
    cpu.mem_map(KEY, PAGE, Prot::READ)?;
    cpu.mem_write(KEY, key)?;
    cpu.mem_map(OUTPUT, 64 * 1024, Prot::READ | Prot::WRITE)?;
    cpu.mem_map(RETURN, PAGE, Prot::EXEC)?;
    cpu.mem_map(STACK_TOP - 64 * 1024, 64 * 1024, Prot::READ | Prot::WRITE)?;
    cpu.reg_write(arg0, KEY)?;
    cpu.reg_write(arg1, OUTPUT)?;
    cpu.reg_write(sp, STACK_TOP)?;
    cpu.reg_write(lr, return_addr)?;

    // Sample before each instruction, including adjustments that never touch memory.
    cpu.add_code_hook(0, u64::MAX, move |cpu, _, _| {
        let current = cpu.reg_read(sp).expect("read guest stack pointer");
        let lowest = cpu.get_data_mut();
        *lowest = current.min(*lowest);
    })?;
    cpu.emu_start(entry, RETURN, 0, 5_000_000)?;
    ensure!(
        cpu.reg_read(pc)? == RETURN && cpu.reg_read(sp)? == STACK_TOP,
        "importer did not return normally"
    );
    ensure!(cpu.reg_read(arg0)? == 1, "importer rejected the ACVP key");
    STACK_TOP
        .checked_sub(*cpu.get_data())
        .context("no stack pointer sample")
}

fn main() -> Result<()> {
    let image = fs::read(
        env::args_os()
            .nth(1)
            .context("expected the import ELF path")?,
    )?;
    let elf = object::File::parse(&*image)?;
    let vectors: serde_json::Value = serde_json::from_str(include_str!("../key-gen.json"))?;
    let case = vectors["testGroups"]
        .as_array()
        .context("missing test groups")?
        .iter()
        .find(|group| group["parameterSet"] == "ML-KEM-1024")
        .and_then(|group| group["tests"].as_array())
        .and_then(|tests| tests.iter().find(|test| test["tcId"] == 51))
        .context("missing ML-KEM-1024 ACVP case 51")?;

    let mut worst = 0;
    for (name, field, len) in [("import_ek", "ek", 1568), ("import_dk", "dk", 3168)] {
        let key = hex::decode(case[field].as_str().context("missing encoded key")?)?;
        ensure!(key.len() == len, "wrong {field} length");
        let peak = measure(&elf, name, &key).with_context(|| format!("running {name}"))?;
        println!("{name}: peak {peak} bytes, budget {BUDGET} bytes");
        worst = worst.max(peak);
    }
    ensure!(
        worst <= BUDGET,
        "stack budget exceeded by {} bytes",
        worst - BUDGET
    );
    Ok(())
}
