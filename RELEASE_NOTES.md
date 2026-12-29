# ghidra-vax-ng v2.0.0 — Self-Contained DEC VAX `.EXE` & `.OBJ` Decompiler for Stock Ghidra

`ghidra-vax-ng` takes upstream `ghidra-vax` from a WIP disassembler requiring a custom Ghidra fork to a self-contained VAX reverse engineering & decompilation suite that runs straight out of the box on stock Ghidra **12.1.4** and **12.2**.

## What's New

- **Zero Core Patches / Zero External Dependencies**: Killed off the `operand_offset` Ghidra fork requirement (solved natively in SLEIGH via per-slot `pc_off`/`op1_end..op6_end` context tracking) and replaced `sleigh-lift` with a self-contained Java test suite. All you need is stock Ghidra + JDK.
- **Native VAX/VMS `.EXE` & Shareable Image Loader**: Full `IHD`/`IHA`/`IHI`/`IHS`/`ISD` parser with `P0`/`P1`/`DZRO`/`FIXUPVEC`/`VECTOR`/`GBL` shareable mapping and embedded Global Symbol Table (`GST`) import.
- **Native VAX/VMS `.OBJ` Loader**: Auto-detects both **RMS variable-length framed** and **raw unframed** `.OBJ` streams, reconstructs all PSECTs, evaluates full stack-based `TIR` relocations across record boundaries, and synthesizes `EXTERNAL` stubs for VMS RTL/System Services (`LIB$*`, `SYS$*`, `PAS$*`, `OTS$*`).
- **VAX ELF (`EM_VAX = 75`) & BSD `a.out` Auto-Detection**: Drop NetBSD/VAX, Linux/VAX, or BSD VAX binaries straight in via `vax.opinion`.
- **22 Critical Upstream Bugs Fixed**: Fixed discarded destination writes (true B/W/L/Q/O register lvalues), backwards `SUB*`/`SBWC`/`SUBF`/`SUBD`/`DIVF`/`DIVD`, unsigned `DIV*`/`EDIV`, truncated `EMUL`, broken `ASHL`/`ASHQ`, double-dereferenced `@#addr`, `(PC)+` address-class immediates, VAX `F_FLOAT`/`D_FLOAT`/`G_FLOAT`/`H_FLOAT` native VAX short-literal & immediate decoding (no IEEE-754 conflation), `CLRB/W/L/Q`, `CVTLW`, `ACB*`, `AOBLEQ`, `PUSHR`, `MOVC3/5`, `MATCHC`, `LOCC`, `CHM*` operands, plus complete 1-byte (248/248) & 2-byte `0xFD`/`0xFE` (`G_floating`, 128-bit `H_floating`, octaword, `BUGW`/`BUGL`) coverage and a proper VAX/VMS `vax.cspec` (`__vax_calls` + `__vax_jsb` + byte alignment).
- **Auto Entry Masks & `CASE*` Switch Recovery**: Automatically decodes 2-byte VAX procedure entry masks (`R0..R11`, `IV`, `DV`), creates functions at `entry + 2`, annotates VAX floating-point literals, and recovers `CASEB`/`CASEW`/`CASEL` inline word-displacement jump tables as real C `switch` blocks.
- **Complete Export Bundle (`.asm` + `.c` + 6 `.csv` tables)**: Built-in Ghidra Exporter, GUI/Headless script (`ExportVaxComplete.java`), and one-command headless wrappers (`tools/vax_decompile.bat` / `.sh`).

## Verification

- Tested end-to-end on real 335 KB unlinked VAX-11 Pascal `.OBJ` files:
  - **335 / 335 procedures decompiled to C (100%, 0 failures)** in ~16s of auto-analysis
  - **34,523 instructions disassembled** with inline `.case[i]` tables and `F_FLOAT` annotations
  - **4,244 TIR relocations**, **1,573 symbols**, **4,066 call xrefs**, and **3,392 strings** exported cleanly to CSV
- Self-contained unit test suite (`tests/VaxSelfContainedTest.java`): **20 / 20 passed**.

## Quick Install

1. Download `ghidra-vax-ng-v2.0.0-ghidra-12.2.zip` (for Ghidra 12.2 / JDK 25+) or `ghidra-vax-ng-v2.0.0-ghidra-12.1.4.zip` (for Ghidra 12.1.4 / JDK 21+) — or run `build.bat install` / `./build.sh install` from source for any stock Ghidra 12.x version.
2. In Ghidra: **File → Install Extensions… → `+`** → select the `.zip` → restart Ghidra.
3. Drag and drop any VAX/VMS `.EXE`, VAX/VMS `.OBJ`, or VAX ELF/`a.out` binary straight into Ghidra!
