<div align="center">

# ghidra-vax-ng

**A Proper, Self-Contained DEC VAX `.EXE` & `.OBJ` Decompiler for Stock Ghidra**

*Full DEC VAX ISA (1-byte & 2-byte `0xFD`/`0xFE`) · Native OpenVMS `.EXE` & `.OBJ` Loaders · VAX ELF & BSD `a.out` · Auto Entry Masks & `CASE*` Switches · Full `.asm` / `.c` / `.csv` Export*

[**Download Latest Release**](https://github.com/atsb/ghidra-vax-ng/releases) · [The Backstory](#why-this-exists) · [Upstream Bugs Fixed](#whats-fixed-from-upstream) · [Quick Start](#quick-start) · [Build It Yourself](#building-from-source)

</div>

---

> **Zero weird dependencies.** All you need is **stock Ghidra 12.x (tested on 12.1.4 & 12.2) + JDK** (JDK 21+ for 12.1.x, JDK 25+ for 12.2).
> No custom `operand_offset` Ghidra fork, no `sleigh-lift`, and you don't even need Gradle installed unless you want it.

---

## Why This Exists

VAX is one of the coolest, quirkiest architectures ever built - variable-length instructions, 16 addressing modes, 2-byte procedure entry masks, inline `CASE*` jump tables, middle-endian `F_floating` floats, and VMS `.OBJ` files built around a stack-based relocation machine. It also happens to be completely unsupported out of the box by mainstream reverse engineering tools.

Upstream `kkaempf/ghidra-vax` was a great starting point, but if you actually tried to throw a real VAX/VMS binary at it, you hit a wall fast:

- It wouldn't compile Ghidra without a patch (`operand_offset`).
- It had no loader for VAX/VMS `.EXE` images or unlinked `.OBJ` files.
- A bunch of core P-code semantics were quietly broken - destination operands wrote to temporaries and threw the result away, `SUB*` and `DIVF`/`DIVD` were backwards, `ASHL` was broken, `@#addr` double-dereferenced, and `vax.cspec` was using x86 `__stdcall` rules with no preserved registers.

So after spending far too many hours/days/weeks 'knee deep in the VAX' (cheeky DOOM reference there) machine code and VMS object records, I tore into it, fixed everything properly, eliminated the Ghidra fork requirement completely, and added native `.EXE` and `.OBJ` loaders, entry mask & switch analyzers, and full `.asm` / `.c` / `.csv` export tooling... I rewrote it.. basically.

The goal is simple: **drag a VAX `.EXE`, `.OBJ`, or ELF file into stock Ghidra and actually get clean, readable C back.**

| What You Get | Upstream `ghidra-vax` | `ghidra-vax-ng` (`v2.0+`) |
|---|---|---|
| Compiles on stock Ghidra (no core patches) | Nope (`operand_offset` fork needed) | **Yes** - native SLEIGH `pc_off` / `op1_end..op6_end` tracking |
| VAX/VMS `.OBJ` Loader (RMS & raw streams) | Nope | **Yes** (`VmsObjLoader` + full stack-based TIR relocation engine) |
| VAX/VMS `.EXE` & Shareable Image Loader | Nope | **Yes** (`VmsExeLoader` - `IHD`/`IHA`/`IHI`/`IHS`/`ISD`/`GST`) |
| VAX ELF (`EM_VAX=75`) & BSD `a.out` | Manual setup | **Automatic** (`vax.opinion`) |
| VAX 2-byte Procedure Entry Masks | Manual | **Automatic** (`VaxEntryMaskAnalyzer` → disassembles at `entry + 2`) |
| `CASEB` / `CASEW` / `CASEL` Switch Tables | Manual | **Automatic** (`VaxCaseTableAnalyzer` → real C `switch` blocks) |
| VAX `F_FLOAT` / `D_FLOAT` / `G_FLOAT` / `H_FLOAT` | Partial / decoded as ints | **Complete** (native DEC VAX formats - excess-128/1024/16384, `[0.5, 1.0)` normalization, 56-bit `D_FLOAT` & 113-bit `H_FLOAT`, no IEEE-754 conflation) |
| Writable Lvalues & Accurate P-Code | Broken (`tmp` writes, backwards `SUB`/`DIV`) | **Fixed** (true B/W/L/Q/O register lvalues, all 248 1-byte + `0xFD`/`0xFE` opcodes) |
| Full `.asm` + `.c` + `.csv` Export Bundle | Nope | **Yes** (Ghidra Exporter, GUI/Headless script, and CLI wrappers) |
| Self-Contained Build & Tests | Needed `sleigh-lift` | **Yes** (`build.bat` / `build.sh` - stock Ghidra + JDK only) |

---

## Proof it works

My decompilation and faithful reverse engineering of the 1987 VAX/VMS roguelike game Doomsday 2000, was done using this.

Doomsday 2000 repo: https://github.com/atsb/DoomsDay2026

## What's Fixed From Upstream

If you're coming from upstream `kkaempf/ghidra-vax` (`d3655d8`), here's the full list of bugs that were wrecking disassembly and decompilation - all fixed below:

### SLEIGH ISA & P-Code (`vax.slaspec`)
1. **No more `operand_offset` Ghidra fork patch**: Replaced with native SLEIGH context tracking (`pc_off` + per-slot `op1_end..op6_end`), giving exact per-operand PC-relative addressing across all 6 operand slots on unmodified Ghidra 12.x (12.1.x / 12.2).
2. **Every destination write was being thrown away**: `mbx`, `mwx`, `mlx`, `mlx2`, `mqx`, `mfx`, and `mdx` copied into a temp (`tmp = eal; export tmp;`) instead of exporting an lvalue, and byte/word register modes exported non-writable subpieces (`reg:1`/`reg:2`). Now every destination exports a real lvalue, backed by proper `R0B..PCB`, `R0W..PCW`, `R0_R1..SP_PC`, and `R0_R3..AP_PC` register aliases.
3. **Backwards subtracts & float divides**: `SUBB2/3`, `SUBW2/3`, `SUBL2/3`, `SBWC`, `SUBF3`, `SUBD3`, `DIVF3`, and `DIVD3` were computing `sub - min` and `divr / divd` instead of `min - sub` and `divd / divr`!
4. **Unsigned divides & truncated 64-bit multiplies**: `DIVB2/3`, `DIVW2/3`, `DIVL2/3`, and `EDIV` used unsigned `/` and `%` instead of signed `s/` and `s%`. `EMUL` did `sext(rlx * eal)` (truncating to 32 bits *before* extending!) instead of `sext(rlx) * sext(eal)`.
5. **Broken `ASHL` / `ASHQ` shifts**: Compared `eab s< 30` / `62` (instead of `-31` / `-63`), which sent normal shifts straight into `<result_sign>` returning `0` or `-1`, and right shifts used unsigned `>>` with a negative shift count instead of `s>> (-cnt)`.
6. **Double-dereferenced `@#addr` absolute mode**: `mode=9 & reg=15` in `eab`/`eaw`/`eal`/`eaq` (and `*_a`) dereferenced `simm32` an extra time instead of using `simm32` directly as the effective address.
7. **Broken `(PC)+` address-class immediates**: `mode=8 & reg=15` on `.a*` / `.v*` operands (`PUSHAL I^#imm`, `CMPZV ..., I^#imm, ...`) treated the immediate value itself as a RAM address instead of pointing to the literal byte(s) in the instruction stream - which blew up Ghidra's decompiler with out-of-range `ram` errors whenever a compiler emitted `I^#-1`.
8. **Quadword `@(Rn)+` auto-increment deferred**: Incremented `Rn` by `8` instead of `4` (on VAX, `@(Rn)+` always advances `Rn` by 4 bytes - the pointer size!).
9. **VAX floating-point literals decoded as integers**: Short literals (`mode67=0`) on float operands were treated as integer `0..63` instead of VAX's 6-bit float format `(0.5 + frac/16) * 2^exp`, and `F_FLOAT`/`D_FLOAT`/`G_FLOAT`/`H_FLOAT` operands were fed into IEEE-754 P-code ops (which are incompatible with VAX's `[0.5, 1.0)` normalization, excess-128/1024/16384 biases, 55-bit `D_FLOAT` fraction, and reserved-operand semantics). All four formats now preserve native DEC VAX bit patterns and semantics via dedicated `eaf_*`/`ead_*`/`eag_*`/`eah_*` operand tables and native VAX P-code ops, with exact `BigDecimal` literal annotations in disassembly.
10. **`CLRB` / `CLRW` / `CLRL` / `CLRQ` overflow flag**: Set `V_F = 1` instead of `V_F = 0`.
11. **`CVTLW` overflow check**: Checked `tmp & 0x80` instead of `tmp & 0x8000`.
12. **`ACBB` / `ACBW` / `ACBL` / `ACBF` / `ACBD` & `AOBLEQ`**: Referenced undefined `F_N`/`F_Z` instead of `N_F`/`Z_F`, used integer `+`/`==` inside `acb_f` instead of `f+`/`f==`, and did unsigned `<=`/`>=` instead of signed `s<=`/`s>=`.
13. **`PUSHR` swapped `R7`/`R8` labels**: `<no_r7>` and `<no_r8>` were flipped, corrupting pushes for `R7`/`R8`.
14. **`MOVC3` / `MOVC5` clobbered `R3`**: Wrote the final destination pointer to `R2` (and then immediately zeroed `R2`) instead of `R3`.
15. **`MATCHC` compared pointer addresses instead of bytes**: Checked `tmp2 != tmp4` instead of `*:1 tmp2 != *:1 tmp4`.
16. **`LOCC` inverted `Z_F`**: Set `Z_F = (tmp1 != 0)` instead of `Z_F = (tmp1 == 0)`.
17. **Missing operands & instructions**: `CHMK`/`CHME`/`CHMS`/`CHMU` were missing their `code.rw` operand (throwing disassembly out of sync); `CVTRFL` (`0x4b`), `CVTRDL` (`0x6b`), `ROTL` (was commented out), `EDITPC`, `BUGW`/`BUGL`, and the 2-byte `0xFD` `G_floating`/`H_floating`/octaword instructions were missing; decimal-string, CRC, and queue instructions had no operand decoding.

### Compiler Spec & Calling Convention (`vax.cspec`)
18. **Wrong alignment rules**: Upstream forced 2/4/8-byte alignment, but VAX handles unaligned byte accesses natively and VAX/VMS compilers (VAX-11 Pascal, BLISS, MACRO-32, Fortran) happily pack words and longwords onto odd byte offsets. Fixed to `alignment="1"`.
19. **Wrong x86 `__stdcall` stack model**: Upstream used `extrapop="4" stackshift="4"` (x86 `CALL`/`RET`), causing 4 bytes of fake stack drift on every VAX `CALLS`/`CALLG` call. Replaced with `__vax_calls` (`extrapop="0" stackshift="0"`).
20. **Missing `<unaffected>` and `<killedbycall>` registers**: Upstream didn't tell the Decompiler that `R2..R11`, `AP`, `FP`, and `SP` survive `CALLS`/`CALLG` (while `R0`/`R1` are scratch/return), which wrecked variable tracking across calls.
21. **Missing 64-bit return (`R0_R1`)**: Only declared 1 - 4 byte returns in `R0`, missing quadword / `D_FLOAT` / `G_FLOAT` / descriptor returns in `R0:R1`.
22. **Missing `__vax_jsb` convention**: Added a proper convention for VAX's fast `JSB`/`BSBB`/`BSBW`/`RSB` subroutines (`extrapop="4" stackshift="4"`, register args `R0..R3`).

---

## Seeing It in Action

Thrown at a real 335 KB unlinked VAX-11 Pascal `.OBJ` file (335 procedures, 34,523 instructions, 4,244 TIR relocations):
- Auto-analysis wraps up in **~20 seconds** on stock Ghidra 12.2.
- **335 / 335 procedures (100%)** decompile to C with **zero failures**.
- Inline `CASEL` / `CASEB` jump tables, VMS system service calls, and native VAX `F_FLOAT` constants come out clean:

**Exported VAX Disassembly (`program_disasm.asm`):**
```asm
; ============================================================
; proc_06c80  va=0x00016c80  offset=0x06c80  mask=0x0000 [none]  size=61  insns=18
; ============================================================
  06c82: SUBL2    S^#0x8, SP
  06c85: MOVL     @B^0x4(AP), AP
  06c89: MOVL     I^#0x10000000, B^-0x8(FP)
  06c91: CLRL     B^-0x4(FP)
  06c94: CASEL    AP, S^#0x0, S^#0x1                     ; VAX CASEL: 2 cases (base=0..1), default=00016c9c
           .case[0] -> 00016c9e (disp=+6)
           .case[1] -> 00016cb0 (disp=+24)
  06c9c: BRB      0x00016cc0
  06c9e: PUSHL    S^#0x0
  06ca0: PUSHL    S^#0x0
  06ca2: PUSHAB   B^-0x8(FP)
  06ca5: PUSHL    S^#0x0
  06ca7: CALLS    S^#0x4, SYS$SETPRV
  06cae: BRB      0x00016cc0
  06cb0: PUSHL    S^#0x0
  06cb2: PUSHL    S^#0x0
  06cb4: PUSHAB   B^-0x8(FP)
  06cb7: PUSHL    S^#0x1
  06cb9: CALLS    S^#0x4, SYS$SETPRV
  06cc0: RET

; Native VAX F_FLOAT literals & conversions (from main):
  06b0a: CVTFL    S^#F(0x1b), $LOCAL+0x55e               ; F_FLOAT=5.50000
  06b11: CVTFL    I^#F(0x4284), $LOCAL+0x562             ; F_FLOAT=16.5
  06b2d: CVTLF    R0, PSECT_$LOCAL
```

**Exported Decompiled C (`program_decompiled.c`):**
```c
void proc_06c80(void)

{
  uint uVar1;
  int unaff_AP;
  int unaff_FP;

  uVar1 = **(uint **)(unaff_AP + 4);
  *(undefined4 *)(unaff_FP + -8) = 0x10000000;
  *(undefined4 *)(unaff_FP + -4) = 0;
                    /* WARNING: Switch is manually overridden */
  if (uVar1 < 2) {
    switch(&DAT_00016c98 + *(short *)(&DAT_00016c98 + uVar1 * 2)) {
    case 0x16c9e:
override_jmp_00016c94_case_0:
      SYS_SETPRV(0,unaff_FP + -8,0,0);
      return;
    case 0x16cb0:
override_jmp_00016c94_case_1:
      SYS_SETPRV(1,unaff_FP + -8,0,0);
      return;
    }
  }
  else {
    switch(0x16c9c) {
    case 0x16c9e:
      goto override_jmp_00016c94_case_0;
    case 0x16cb0:
      goto override_jmp_00016c94_case_1;
    }
  }
  return;
}

/* Native VAX F_FLOAT calls in main (exact VAX bit patterns, no IEEE-754): */
  DAT_0004055e = vax_ffloat_to_int(0x41b0);
  DAT_00040562 = vax_ffloat_to_int(0x4284);
  ...
  PSECT__LOCAL = vax_int_to_ffloat(uVar8);
```

---

## Supported VAX Binary Formats

| Format | Loader / Opinion | What It Handles |
|---|---|---|
| **VAX/VMS Executable & Shareable (`.EXE`)** | `VmsExeLoader` | `IHD` header, `IHA` transfer entry points, `IHI` image ident/linker info, `IHS` debug/symbol header, multi-block `ISD` mappings (`P0`/`P1`/code/data/`DZRO`/`FIXUPVEC`/`VECTOR`/`GBL` shareable RTLs), and embedded `GST` Global Symbol Tables. |
| **VAX/VMS Object File (`.OBJ`)** | `VmsObjLoader` | Both **RMS variable-length framed** and **raw unframed** `.OBJ` streams; `HDR`/`MHD`/`LNM`, `GSD` (`PSC`/`SYM`/`EPM`/`PRO`), full stack-based `TIR` relocations across record boundaries, `EOM`/`EOMW`, and synthesized `EXTERNAL` VMS RTL/System Service stubs. |
| **VAX ELF (NetBSD/VAX, Linux/VAX)** | `vax.opinion` (`EM_VAX = 75`) | Auto-selects `VAX:LE:32:default` in Ghidra's built-in ELF loader. |
| **BSD VAX `a.out`** | `vax.opinion` (`MID_VAX` 140/150) | Auto-selects `VAX:LE:32:default` in Ghidra's built-in a.out loader. |
| **Raw ROM / Firmware / Tape Dumps** | Raw Binary → `VAX:LE:32:default` | Full disassembly, entry mask discovery, switch recovery, and C decompilation. |

---

## Quick Start

### Inside Ghidra GUI
1. Grab `ghidra-vax-ng-v<version>-ghidra-<ghidra-ver>.zip` (e.g. `ghidra-vax-ng-v2.0.0-ghidra-12.2.zip` or `-ghidra-12.1.4.zip`) from [Releases](https://github.com/atsb/ghidra-vax-ng/releases) - or build for your exact Ghidra version in ~15 seconds with `build.bat install` / `./build.sh install`.
2. In Ghidra: **File → Install Extensions… → `+`** → pick the `.zip` → restart Ghidra.
3. Drop any VAX `.OBJ`, `.EXE`, or ELF file straight into your project - the loader and `VAX:LE:32:default` language are picked up automatically.
4. Run auto-analysis (both **VAX Procedure Entry Mask & Float Analyzer** and **VAX CASEB/CASEW/CASEL Switch Table Analyzer** run automatically).
5. To dump everything out, hit **File → Export Program… → VAX Complete Bundle (.asm + .c + .csv)** or run `ExportVaxComplete.java` from the **Script Manager** (`VAX` category).

### One-Command Headless Export (`.asm` + `.c` + `.csv`)

**Windows:**
```cmd
tools\vax_decompile.bat path\to\program.obj output_dir
tools\vax_decompile.bat path\to\program.exe output_dir
```

**Linux / BSD / macOS:**
```bash
GHIDRA_INSTALL_DIR=/path/to/ghidra ./tools/vax_decompile.sh path/to/program.obj output_dir
```

That spits out the whole package cleanly:
```text
output_dir/
├── <name>_disasm.asm          # Full annotated VAX disassembly (masks, .case[i], F_FLOAT, symbols)
├── <name>_decompiled.c        # Full C decompilation of every discovered procedure
└── csv/
    ├── psects.csv             # Memory blocks / PSECTs / ISDs with VA, size, permissions
    ├── procedures.csv         # Every procedure: entry mask, saved regs, size, insns, callers/callees
    ├── symbols.csv            # Global, local, and external VMS symbols
    ├── relocations.csv        # Every applied VMS TIR relocation
    ├── xrefs.csv              # Complete CALLS/CALLG/JSB/BSB call graph
    └── strings_and_tables.csv # Extracted ASCII/Pascal strings and static data tables
```

---

## Building From Source

All you need is **stock Ghidra 12.x (12.1.x with JDK 21+, or 12.2 with JDK 25+)**. The build scripts automatically read `application.java.compiler` from your Ghidra install and pass `--release` to `javac`, plus read our release version from `VERSION`!

**Windows** (auto-detects Ghidra in `%USERPROFILE%\Downloads\ghidra_*`, or point `GHIDRA_INSTALL_DIR` at it):
```cmd
build.bat install
```

**Linux / BSD / macOS:**
```bash
GHIDRA_INSTALL_DIR=/path/to/ghidra ./build.sh install
```

One command handles the whole pipeline:
1. Compiles `data/languages/vax.slaspec` → `data/languages/vax.sla` with Ghidra's own `SleighCompile`
2. Compiles all Java loaders, analyzers, and exporters into `lib/ghidra-vax-ng.jar` (targeting Ghidra's exact `--release` Java version)
3. Packages `dist/ghidra-vax-ng-v<version>-ghidra-<ghidra-ver>.zip` + `dist/SHA256SUMS.txt` (and installs it into Ghidra when you pass `install`)
4. Runs all 20 self-contained unit tests in `tests/VaxSelfContainedTest.java` (per-operand & indexed PC-relative, `F`/`D`/`G`/`H`-float, RMS `.OBJ`, and VMS `.EXE` with `ISD` + `GST`)

*(Gradle still works too if you prefer it: `gradle -PGHIDRA_INSTALL_DIR=/path/to/ghidra buildExtension`.)*

---

## Repo Layout

```text
├── build.bat / build.sh / Makefile   # Self-contained build, test & package scripts
├── build.gradle                      # Optional Gradle extension build
├── data/
│   ├── languages/
│   │   ├── vax.slaspec               # Top-level VAX SLEIGH spec (spaces, regs, macros)
│   │   ├── vax_operands.sinc         # 6-slot per-operand PC-relative & float operand tables
│   │   ├── vax_instructions.sinc     # Complete 1-byte (248/248) & 2-byte 0xFD/0xFE VAX ISA
│   │   ├── vax.cspec                 # VAX/VMS Calling Standard (__vax_calls & __vax_jsb)
│   │   ├── vax.pspec                 # Processor spec
│   │   ├── vax.opinion               # ELF (EM_VAX=75) & BSD a.out auto-detection
│   │   └── VAX.ldefs                 # Language definition (VAX:LE:32:default)
│   └── manuals/VAX.idx               # VAX Architecture Reference Manual page index
├── src/main/java/ghidravax/
│   ├── VmsObjParser.java             # Complete VAX/VMS .OBJ parser (RMS & raw streams)
│   ├── VmsObjLoader.java             # Native Ghidra VAX/VMS .OBJ loader
│   ├── VmsExeParser.java             # Complete VAX/VMS .EXE image parser (IHD/IHA/IHI/IHS/ISD/GST)
│   ├── VmsExeLoader.java             # Native Ghidra VAX/VMS .EXE loader
│   ├── VaxEntryMaskAnalyzer.java     # Auto entry-mask decoder, function creator & float annotator
│   ├── VaxCaseTableAnalyzer.java     # Auto CASEB/CASEW/CASEL jump table & switch recovery
│   └── VaxCompleteExporter.java      # Native Ghidra .asm + .c + .csv bundle exporter
├── ghidra_scripts/
│   └── ExportVaxComplete.java        # GUI & headless script wrapper for VaxCompleteExporter
├── scripts/
│   └── build_extension.ps1           # Windows PowerShell build/package/test driver
├── tools/
│   └── vax_decompile.bat / .sh       # One-command headless decompiler wrappers
└── tests/
    └── VaxSelfContainedTest.java     # 20-test self-contained SLEIGH + .OBJ + .EXE test suite
```

---

## License & Credits

Licensed under the [Apache License 2.0](LICENSE).

Originally forked from [kkaempf/ghidra-vax](https://github.com/kkaempf/ghidra-vax) (Klaus Kämpf) and rebuilt from the ground up into a self-contained VAX `.EXE`, `.OBJ`, ELF, and `a.out` decompiler for stock Ghidra. Long live VAX!

*Yes, this README took almost as long to write as the rewrite :P*
