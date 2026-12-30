/*
 * Copyright (c) 2026 atsb
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * Self-contained unit test suite for ghidra-vax (zero external dependencies beyond stock Ghidra + JDK).
 *
 * Tests:
 *  1. Stock-Ghidra VAX SLEIGH disassembly & P-code across all addressing modes & fixed instructions
 *  2. Exact per-operand PC-relative addressing (direct and indexed)
 *  3. Exact VAX F_FLOAT / D_FLOAT short literal & immediate decoding
 *  4. 2-byte 0xFD G_floating & H_floating instructions
 *  5. VAX/VMS .OBJ parser (both RMS variable-length framed and raw stream)
 *  6. VAX/VMS .EXE image parser (IHD, IHA, IHI, IHS, P0/DZRO/GBL ISDs, embedded GST)
 */
import java.io.*;
import java.math.BigDecimal;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;

import generic.jar.ResourceFile;
import ghidra.GhidraApplicationLayout;
import ghidra.app.plugin.processors.sleigh.*;
import ghidra.app.util.PseudoInstruction;
import ghidra.framework.Application;
import ghidra.framework.ApplicationConfiguration;
import ghidra.pcode.emu.PcodeEmulator;
import ghidra.pcode.emu.PcodeThread;
import ghidra.pcode.exec.PcodeExecutorState;
import ghidra.program.model.address.*;
import ghidra.program.model.lang.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.pcode.PcodeOp;
import ghidravax.VmsExeParser;
import ghidravax.VmsObjParser;

public class VaxSelfContainedTest {

    private static int passed = 0;
    private static int failed = 0;

    private static void check(String name, boolean cond, String detail) {
        if (cond) {
            passed++;
            System.out.println("  [PASS] " + name + (detail != null ? " (" + detail + ")" : ""));
        } else {
            failed++;
            System.err.println("  [FAIL] " + name + (detail != null ? " -> " + detail : ""));
        }
    }

    private static PseudoInstruction disasm(Language lang, long va, int... rawBytes) throws Exception {
        byte[] bytes = new byte[rawBytes.length];
        for (int i = 0; i < rawBytes.length; i++) {
            bytes[i] = (byte) rawBytes[i];
        }
        Address addr = lang.getDefaultSpace().getAddress(va);
        MemBuffer buf = new ByteMemBufferImpl(addr, bytes, false);
        ProcessorContextImpl ctx = new ProcessorContextImpl(lang);
        InstructionPrototype proto = lang.parse(buf, ctx, false);
        return new PseudoInstruction(addr, proto, buf, ctx);
    }

    private static void testSleighDisassembly(Language lang) throws Exception {
        System.out.println("=== 1. SLEIGH Disassembly & Per-Operand PC-Relative Tests ===");

        // MOVL B^0x10(PC), B^0x20(PC) at 0x1000 -> op1 PC=0x1003->0x1013, op2 PC=0x1005->0x1025
        PseudoInstruction i1 = disasm(lang, 0x1000, (byte) 0xd0, (byte) 0xaf, 0x10, (byte) 0xaf, 0x20);
        check("MOVL rel8, rel8 (per-operand PC-rel)",
            i1.getLength() == 5 && i1.toString().contains("1013") && i1.toString().contains("1025"),
            i1.toString());

        // Indexed PC-relative: MOVL B^0x10(PC)[R1], L^0x100(PC)[R2] at 0x1000 -> 0x1014[R1], 0x110a[R2]
        PseudoInstruction i2 = disasm(lang, 0x1000,
            (byte) 0xd0, 0x41, (byte) 0xaf, 0x10, 0x42, (byte) 0xef, 0x00, 0x01, 0x00, 0x00);
        check("MOVL rel8[R1], rel32[R2] (indexed PC-rel)",
            i2.getLength() == 10 && i2.toString().contains("1014[R1]") && i2.toString().contains("110a[R2]"),
            i2.toString());

        // CVTFL S^#F(0x1b=5.5), R0
        PseudoInstruction i3 = disasm(lang, 0x1000, 0x4a, 0x1b, 0x50);
        check("CVTFL S^#F(0x1b), R0",
            i3.getMnemonicString().equals("CVTFL") && i3.getLength() == 3,
            i3.toString());

        // CVTRFL R0, R1 (rounded F_float to long)
        PseudoInstruction i4 = disasm(lang, 0x1000, 0x4b, 0x50, 0x51);
        check("CVTRFL R0, R1",
            i4.getMnemonicString().equals("CVTRFL") && i4.getLength() == 3,
            i4.toString());

        // SUBL3 #1, R2, R3
        PseudoInstruction i5 = disasm(lang, 0x1000, (byte) 0xc3, 0x01, 0x52, 0x53);
        check("SUBL3 S^#1, R2, R3",
            i5.getMnemonicString().equals("SUBL3") && i5.getLength() == 4,
            i5.toString());

        // PUSHAL I^#0 (mode=8, reg=15 -> address of immediate in instruction stream)
        PseudoInstruction i6 = disasm(lang, 0x1000, (byte) 0xdf, (byte) 0x8f, 0x00, 0x00, 0x00, 0x00);
        check("PUSHAL I^#0",
            i6.getMnemonicString().equals("PUSHAL") && i6.getLength() == 6,
            i6.toString());

        // CALLS #3, L^0x200(PC)
        PseudoInstruction i7 = disasm(lang, 0x1000, (byte) 0xfb, 0x03, (byte) 0xef, 0x00, 0x02, 0x00, 0x00);
        check("CALLS #3, L^0x200(PC)",
            i7.getMnemonicString().equals("CALLS") && i7.getLength() == 7 && i7.toString().contains("1207"),
            i7.toString());

        // CASEL AP, #0, #1
        PseudoInstruction i8 = disasm(lang, 0x1000, (byte) 0xcf, 0x5c, 0x00, 0x01);
        check("CASEL AP, #0, #1",
            i8.getMnemonicString().equals("CASEL") && i8.getLength() == 4,
            i8.toString());

        // 2-byte G_floating: ADDG3 S^#G(0x1b), R2, R4
        PseudoInstruction i9 = disasm(lang, 0x1000, 0xfd, 0x41, 0x1b, 0x52, 0x54);
        check("ADDG3 S^#G(0x1b), R2, R4 (0xFD 2-byte G_float uses eag_*)",
            i9.getMnemonicString().equals("ADDG3") && i9.getLength() == 5 && i9.toString().contains("S^#G("),
            i9.toString());

        // 2-byte H_floating: ADDH3 S^#H(0x1b), R4, R8
        PseudoInstruction i10 = disasm(lang, 0x1000, 0xfd, 0x61, 0x1b, 0x54, 0x58);
        check("ADDH3 S^#H(0x1b), R4, R8 (0xFD 2-byte H_float uses eah_*)",
            i10.getMnemonicString().equals("ADDH3") && i10.getLength() == 5 && i10.toString().contains("S^#H("),
            i10.toString());

        // Verify ZERO IEEE-754 P-code ops are emitted for VAX float instructions
        int[][] floatInsns = {
            { 0x41, 0x1b, 0x50, 0x51 },             // ADDF3 S^#F(0x1b), R0, R1
            { 0x61, 0x1b, 0x50, 0x52 },             // ADDD3 S^#D(0x1b), R0, R2
            { 0xfd, 0x41, 0x1b, 0x50, 0x52 },       // ADDG3 S^#G(0x1b), R0, R2
            { 0xfd, 0x61, 0x1b, 0x50, 0x54 },       // ADDH3 S^#H(0x1b), R0, R4
            { 0x4a, 0x1b, 0x50 },                   // CVTFL S^#F(0x1b), R0
            { 0x56, 0x50, 0x52 },                   // CVTFD R0, R2
        };
        boolean anyIeeeOp = false;
        for (int[] insnBytes : floatInsns) {
            PseudoInstruction pi = disasm(lang, 0x1000, insnBytes);
            for (PcodeOp op : pi.getPcode()) {
                int opc = op.getOpcode();
                if (opc >= PcodeOp.FLOAT_EQUAL && opc <= PcodeOp.FLOAT_ROUND) {
                    anyIeeeOp = true;
                }
            }
        }
        check("Zero IEEE-754 P-code ops on VAX F/D/G/H instructions", !anyIeeeOp, "native VAX pcodeops only");

        // Long (>63 byte) EMODH with 3x 128-bit immediates + 2x PC-rel long displacements (tests 7-bit vax_ctx)
        int[] longEmodh = new int[68];
        int p = 0;
        longEmodh[p++] = 0xfd;
        longEmodh[p++] = 0x74; // EMODH
        longEmodh[p++] = 0x8f;
        for (int k = 0; k < 16; k++) longEmodh[p++] = k; // op1: 17 bytes
        longEmodh[p++] = 0x8f;
        longEmodh[p++] = 0x01;
        longEmodh[p++] = 0x00; // op2: 3 bytes
        longEmodh[p++] = 0x8f;
        for (int k = 0; k < 16; k++) longEmodh[p++] = k; // op3: 17 bytes
        longEmodh[p++] = 0xef;
        longEmodh[p++] = 0x10;
        longEmodh[p++] = 0;
        longEmodh[p++] = 0;
        longEmodh[p++] = 0; // op4: 5 bytes
        longEmodh[p++] = 0xef;
        longEmodh[p++] = 0x20;
        longEmodh[p++] = 0;
        longEmodh[p++] = 0;
        longEmodh[p++] = 0; // op5: 5 bytes
        int[] emodhTrim = new int[p];
        System.arraycopy(longEmodh, 0, emodhTrim, 0, p);
        PseudoInstruction iLong = disasm(lang, 0x1000, emodhTrim);
        // op4 ends at 2+17+3+17+5 = 44 (0x102c) -> target 0x103c; op5 ends at 49 (0x1031) -> target 0x1051
        check("Long EMODH (49 bytes) 7-bit vax_ctx PC-rel",
            iLong.getLength() == p && iLong.toString().contains("103c") && iLong.toString().contains("1051"),
            "len=" + iLong.getLength());

        // Native VAX F/D/G/H float math & edge-case checks (NOT IEEE-754)
        check("VAX short float 0x1b == 5.5",
            Math.abs(VmsObjParser.decodeVaxShortFloat(0x1b) - 5.5) < 1e-9,
            String.valueOf(VmsObjParser.decodeVaxShortFloat(0x1b)));
        check("VAX F_FLOAT 0x00004284 == 16.5",
            "16.5".equals(VmsObjParser.formatVaxFFloat(0x00004284)),
            VmsObjParser.formatVaxFFloat(0x00004284));
        // F_FLOAT vexp=1 (2^-128): IEEE bias subtraction would wrap to NaN/Inf!
        BigDecimal fMin = VmsObjParser.decodeVaxFFloatExact(0x00000080);
        check("VAX F_FLOAT vexp=1 (2^-128) positive finite, no IEEE wrap",
            fMin != null && fMin.signum() > 0 && VmsObjParser.decodeVaxFFloat(0x00000080) > 0.0f
                && Float.isFinite(VmsObjParser.decodeVaxFFloat(0x00000080)),
            VmsObjParser.formatVaxFFloat(0x00000080));
        // F_FLOAT reserved operand (sign=1, exp=0) -> null / RESERVED_OPERAND (NOT -0.0)
        check("VAX F_FLOAT reserved operand 0x00008000 != -0.0",
            VmsObjParser.decodeVaxFFloatExact(0x00008000) == null
                && "RESERVED_OPERAND".equals(VmsObjParser.formatVaxFFloat(0x00008000)),
            VmsObjParser.formatVaxFFloat(0x00008000));
        // F_FLOAT dirty zero (sign=0, exp=0, frac!=0) -> 0.0
        check("VAX F_FLOAT dirty zero 0x12340055 == 0.0",
            BigDecimal.ZERO.equals(VmsObjParser.decodeVaxFFloatExact(0x12340055)),
            VmsObjParser.formatVaxFFloat(0x12340055));
        // D_FLOAT bottom 3 bits (55-bit fraction > IEEE-754 double's 52-bit fraction)
        // word0=0x4080 (1.0), word3=0x0001 -> 1.0 + 2^-55 (distinct from 1.0 in D_FLOAT, lost in IEEE binary64)
        long dOnePlusUlp = 0x0001000000004080L;
        BigDecimal dExact = VmsObjParser.decodeVaxDFloatExact(dOnePlusUlp);
        check("VAX D_FLOAT preserves 55-bit fraction (1.0 + 2^-55 > 1.0)",
            dExact != null && dExact.compareTo(BigDecimal.ONE) > 0,
            VmsObjParser.formatVaxDFloat(dOnePlusUlp));
        // G_FLOAT 5.5 (word0 = ((1024+3)<<4)|(3<<1) = 0x4036)
        check("VAX G_FLOAT 0x0000000000004036 == 5.5",
            "5.5".equals(VmsObjParser.formatVaxGFloat(0x0000000000004036L)),
            VmsObjParser.formatVaxGFloat(0x0000000000004036L));
        // H_FLOAT 5.5 (word0 = 16384+3 = 0x4003, word1 = 3<<13 = 0x6000 -> lo64 = 0x60004003L)
        check("VAX H_FLOAT 5.5 (128-bit excess-16384)",
            "5.5".equals(VmsObjParser.formatVaxHFloat(0x60004003L, 0L)),
            VmsObjParser.formatVaxHFloat(0x60004003L, 0L));
        check("VAX H_FLOAT reserved operand",
            "RESERVED_OPERAND".equals(VmsObjParser.formatVaxHFloat(0x8000L, 0L)),
            VmsObjParser.formatVaxHFloat(0x8000L, 0L));
    }

    private static PcodeThread<byte[]> runCode(Language lang, long pc, int... rawBytes) {
        PcodeEmulator emu = new PcodeEmulator(lang);
        byte[] bytes = new byte[rawBytes.length];
        for (int i = 0; i < rawBytes.length; i++) {
            bytes[i] = (byte) rawBytes[i];
        }
        emu.getSharedState().setVar(lang.getDefaultSpace(), pc, bytes.length, true, bytes);
        PcodeThread<byte[]> thread = emu.newThread();
        thread.overrideCounter(lang.getDefaultSpace().getAddress(pc));
        return thread;
    }

    private static long getReg(Language lang, PcodeThread<byte[]> t, String name) {
        Register r = lang.getRegister(name);
        byte[] b = t.getState().getVar(r, PcodeExecutorState.Reason.INSPECT);
        long v = 0;
        for (int i = Math.min(b.length, 8) - 1; i >= 0; i--) {
            v = (v << 8) | (b[i] & 0xffL);
        }
        return v;
    }

    private static void setReg(Language lang, PcodeThread<byte[]> t, String name, long val) {
        Register r = lang.getRegister(name);
        byte[] b = new byte[r.getMinimumByteSize()];
        for (int i = 0; i < b.length; i++) {
            b[i] = (byte) ((val >>> (8 * i)) & 0xff);
        }
        t.getState().setVar(r, b);
    }

    private static void testPcodeSemantics(Language lang) {
        System.out.println("=== 1b. P-Code Emulation & VAX ISA Semantics Tests ===");

        // 1. MOVF S^#F(0x1b=5.5), R0 -> native VAX F_FLOAT 0x000041b0 (NOT IEEE-754)
        PcodeThread<byte[]> t1 = runCode(lang, 0x1000, 0x50, 0x1b, 0x50);
        t1.stepInstruction();
        long r0f = getReg(lang, t1, "R0");
        check("MOVF S^#F(0x1b), R0 -> VAX 0x000041b0",
            r0f == 0x000041b0L && getReg(lang, t1, "N_F") == 0 && getReg(lang, t1, "Z_F") == 0,
            String.format("R0=0x%08x", r0f));

        // 2. MOVG S^#G(0x1b=5.5), R0 -> native VAX G_FLOAT 0x0000000000004036
        PcodeThread<byte[]> t2 = runCode(lang, 0x1000, 0xfd, 0x50, 0x1b, 0x50);
        t2.stepInstruction();
        long r0g = getReg(lang, t2, "R0_R1");
        check("MOVG S^#G(0x1b), R0 -> VAX 0x0000000000004036",
            r0g == 0x0000000000004036L, String.format("R0_R1=0x%016x", r0g));

        // 3. MOVH S^#H(0x1b=5.5), R0 -> native VAX H_FLOAT lo=0x60004003, hi=0
        PcodeThread<byte[]> t3 = runCode(lang, 0x1000, 0xfd, 0x70, 0x1b, 0x50);
        t3.stepInstruction();
        check("MOVH S^#H(0x1b), R0 -> VAX H_FLOAT 0x60004003:0",
            getReg(lang, t3, "R0") == 0x60004003L && getReg(lang, t3, "R1") == 0
                && getReg(lang, t3, "R2") == 0 && getReg(lang, t3, "R3") == 0,
            String.format("R0=0x%08x", getReg(lang, t3, "R0")));

        // 4. MNEGF of zero -> 0 (not reserved operand 0x8000), MNEGF of 5.5 -> 0x0000c1b0
        PcodeThread<byte[]> t4 = runCode(lang, 0x1000, 0x52, 0x50, 0x51, 0x52, 0x52, 0x53);
        setReg(lang, t4, "R0", 0x00000000L);
        setReg(lang, t4, "R2", 0x000041b0L);
        t4.stepInstruction();
        long negZero = getReg(lang, t4, "R1");
        long zfZero = getReg(lang, t4, "Z_F");
        t4.stepInstruction();
        long negFiveHalf = getReg(lang, t4, "R3");
        long nfNeg = getReg(lang, t4, "N_F");
        check("MNEGF 0 -> 0 (not reserved operand) & MNEGF 5.5 -> 0x0000c1b0",
            negZero == 0 && zfZero == 1 && negFiveHalf == 0x0000c1b0L && nfNeg == 1,
            String.format("neg0=0x%x neg5.5=0x%x", negZero, negFiveHalf));

        // 5. MOVO I^#imm128, R0 preserves all 128 bits (no 64-bit truncation)
        PcodeThread<byte[]> t5 = runCode(lang, 0x1000,
            0xfd, 0x7d, 0x8f,
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
            0x50);
        t5.stepInstruction();
        check("MOVO I^#imm128, R0 preserves upper 64 bits",
            getReg(lang, t5, "R0") == 0x04030201L && getReg(lang, t5, "R3") == 0x88776655L,
            String.format("R0=0x%08x R3=0x%08x", getReg(lang, t5, "R0"), getReg(lang, t5, "R3")));

        // 6. ACBL preserves C_F
        PcodeThread<byte[]> t6 = runCode(lang, 0x1000, 0xf1, 0x0a, 0x01, 0x50, 0x00, 0x00);
        setReg(lang, t6, "R0", 1);
        setReg(lang, t6, "C_F", 1);
        t6.stepInstruction();
        check("ACBL preserves C_F=1", getReg(lang, t6, "R0") == 2 && getReg(lang, t6, "C_F") == 1,
            "R0=" + getReg(lang, t6, "R0") + " C_F=" + getReg(lang, t6, "C_F"));

        // 7. AOBLSS sets V_F on 0x7fffffff -> 0x80000000
        PcodeThread<byte[]> t7 = runCode(lang, 0x1000, 0xf2, 0x05, 0x50, 0x00);
        setReg(lang, t7, "R0", 0x7fffffffL);
        t7.stepInstruction();
        check("AOBLSS sets V_F on 0x7fffffff->0x80000000",
            getReg(lang, t7, "R0") == 0x80000000L && getReg(lang, t7, "V_F") == 1,
            "V_F=" + getReg(lang, t7, "V_F"));

        // 8. PUSHR #0x4000 / POPR #0x4000 (SP in mask)
        PcodeThread<byte[]> t8 = runCode(lang, 0x1000, 0xbb, 0x8f, 0x00, 0x40, 0xba, 0x8f, 0x00, 0x40);
        setReg(lang, t8, "SP", 0x2000);
        t8.stepInstruction(); // PUSHR #0x4000 -> SP=0x1ffc, [0x1ffc]=0x2000
        long spAfterPush = getReg(lang, t8, "SP");
        t8.stepInstruction(); // POPR #0x4000 -> SP=0x2000 (NOT 0x2004)
        long spAfterPop = getReg(lang, t8, "SP");
        check("PUSHR/POPR with SP in mask (0x4000)",
            spAfterPush == 0x1ffcL && spAfterPop == 0x2000L,
            String.format("pushSP=0x%x popSP=0x%x", spAfterPush, spAfterPop));

        // 9. BISPSW / BICPSW / MOVPSL synchronized with C_F/V_F/Z_F/N_F
        PcodeThread<byte[]> t9 = runCode(lang, 0x1000, 0xb8, 0x05, 0xdc, 0x50, 0xb9, 0x01);
        t9.stepInstruction(); // BISPSW #5 (C=1, Z=1)
        long c1 = getReg(lang, t9, "C_F"), z1 = getReg(lang, t9, "Z_F");
        t9.stepInstruction(); // MOVPSL R0
        long pslVal = getReg(lang, t9, "R0");
        t9.stepInstruction(); // BICPSW #1 (C=0)
        long c2 = getReg(lang, t9, "C_F");
        check("BISPSW/MOVPSL/BICPSW synced with live flags",
            c1 == 1 && z1 == 1 && (pslVal & 0xf) == 5 && c2 == 0,
            String.format("psl=0x%x c1=%d z1=%d c2=%d", pslVal, c1, z1, c2));

        // 10. EXTZV register mode (direct SSA, no VBF_REG)
        PcodeThread<byte[]> t10 = runCode(lang, 0x1000, 0xef, 0x04, 0x08, 0x51, 0x50);
        setReg(lang, t10, "R1", 0x12345ab0L);
        t10.stepInstruction();
        check("EXTZV #4, #8, R1, R0 -> 0xab",
            getReg(lang, t10, "R0") == 0xabL, String.format("R0=0x%x", getReg(lang, t10, "R0")));

        // 11. MTPR / MFPR literal IPR (IPL=0x12)
        PcodeThread<byte[]> t11 = runCode(lang, 0x1000, 0xda, 0x1f, 0x12, 0xdb, 0x12, 0x50);
        t11.stepInstruction(); // MTPR #0x1f, IPL
        t11.stepInstruction(); // MFPR IPL, R0
        check("MTPR/MFPR literal IPL", getReg(lang, t11, "R0") == 0x1fL,
            String.format("R0=0x%x", getReg(lang, t11, "R0")));

        // 12. MOVC5 overlapping copy (src=0x3000 < dst=0x3002) with R0/R2 as length operands
        PcodeThread<byte[]> t12 = runCode(lang, 0x1000, 0x2c, 0x50, 0x61, 0x20, 0x52, 0x63);
        t12.getMachine().getSharedState().setVar(lang.getDefaultSpace(), 0x3000, 4, true,
            new byte[] { 'A', 'B', 'C', 'D' });
        setReg(lang, t12, "R0", 4);      // slen=4
        setReg(lang, t12, "R1", 0x3000); // src=0x3000
        setReg(lang, t12, "R2", 6);      // dlen=6 (> slen -> N=1, C=1, Z=0)
        setReg(lang, t12, "R3", 0x3002); // dst=0x3002 (overlaps src!)
        t12.stepInstruction();
        byte[] out12 = t12.getMachine().getSharedState().getVar(
            lang.getDefaultSpace(), 0x3002, 6, true, PcodeExecutorState.Reason.INSPECT);
        String s12 = new String(out12, StandardCharsets.US_ASCII);
        check("MOVC5 overlapping copy & preserved-length flags (R0/R2 clobbered)",
            "ABCD  ".equals(s12) && getReg(lang, t12, "N_F") == 1 && getReg(lang, t12, "C_F") == 1
                && getReg(lang, t12, "Z_F") == 0 && getReg(lang, t12, "R0") == 0,
            "dst=\"" + s12 + "\" N=" + getReg(lang, t12, "N_F") + " C=" + getReg(lang, t12, "C_F"));

        // 13. ASHL & MULL2 signed overflow V_F
        PcodeThread<byte[]> t13 = runCode(lang, 0x1000, 0x78, 0x01, 0x50, 0x51, 0xc4, 0x02, 0x50);
        setReg(lang, t13, "R0", 0x40000000L);
        t13.stepInstruction(); // ASHL #1, R0, R1 -> 0x80000000, V_F=1
        long ashlV = getReg(lang, t13, "V_F");
        t13.stepInstruction(); // MULL2 #2, R0 -> 0x80000000, V_F=1
        long mullV = getReg(lang, t13, "V_F");
        check("ASHL & MULL2 set V_F on signed overflow", ashlV == 1 && mullV == 1,
            "ashlV=" + ashlV + " mullV=" + mullV);
    }

    private static void testVmsObjRmsFramed() throws Exception {
        System.out.println("=== 2. VAX/VMS .OBJ Parser (RMS-Framed) Tests ===");
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        // Helper to write RMS variable-length record (2-byte LE len + payload + even pad)
        // 1) HDR MHD: module="TESTMOD", ver="01"
        byte[] mhd = new byte[] {
            0x00, 0x00, 0x00, 0x00, 0x02,
            7, 'T','E','S','T','M','O','D',
            2, '0','1'
        };
        writeRms(out, mhd);
        // 2) HDR LNM: "VAX-11 C V3.2"
        byte[] lnm = concat(new byte[] { 0x00, 0x01 }, "VAX-11 C V3.2".getBytes(StandardCharsets.US_ASCII));
        writeRms(out, lnm);
        // 3) GSD: PSECT $CODE (alloc=16), SYM external LIB$PUT_OUTPUT
        byte[] gsd = new byte[] {
            0x01,
            0x00, 0x02, (byte) 0xe9, 0x00, 16, 0, 0, 0, 5, '$','C','O','D','E',
            0x01, 0x17, 0x08, 0x00, 14, 'L','I','B','$','P','U','T','_','O','U','T','P','U','T'
        };
        writeRms(out, gsd);
        // 4) TIR: SETRB(0, 0), STO_IMM 4 bytes: mask=0x000c, MOVL #1, R0 (d0 01 50), RET (04)
        byte[] tir = new byte[] {
            0x02,
            0x04, 0x00, 0x00, 0x50,
            (byte) (256 - 6), 0x0c, 0x00, (byte) 0xd0, 0x01, 0x50, 0x04
        };
        writeRms(out, tir);
        // 5) EOM: severity=0, psect=0, offset=0
        byte[] eom = new byte[] { 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
        writeRms(out, eom);

        byte[] raw = out.toByteArray();
        check("VmsObjParser.isVmsObject(RMS)", VmsObjParser.isVmsObject(raw), "len=" + raw.length);
        VmsObjParser.VmsObject obj = VmsObjParser.parse(raw);
        check("RMS .OBJ metadata",
            obj.isRmsFramed && "TESTMOD".equals(obj.moduleName) && "VAX-11 C V3.2".equals(obj.languageProcessor),
            obj.moduleName + " / " + obj.languageProcessor);
        check("RMS .OBJ PSECT + bytes + EOM",
            obj.psects.size() == 1 && obj.psects.get(0).data[2] == (byte) 0xd0 && obj.hasTransferAddress,
            "psects=" + obj.psects.size() + " syms=" + obj.symbols.size());
    }

    private static void testVmsExeParser() throws Exception {
        System.out.println("=== 3. VAX/VMS .EXE Image Parser Tests ===");
        // Synthesize a valid 3-block (1536-byte) OpenVMS VAX .EXE image:
        //   Block 1 (VBN 1, 0x000..0x1FF): IHD + IHA + IHI + IHS + 3 ISDs (CODE, DZRO, GBL PASRTL)
        //   Block 2 (VBN 2, 0x200..0x3FF): P0 Code section at VA 0x00000200 (mask=0x0004, MOVL #1, R0, RET)
        //   Block 3 (VBN 3, 0x400..0x5FF): Embedded GST with symbol MY_FUNC = 0x00000200
        byte[] exe = new byte[512 * 3];
        ByteBuffer bb = ByteBuffer.wrap(exe).order(ByteOrder.LITTLE_ENDIAN);

        // IHD at 0x00
        bb.putShort(0x00, (short) 0xB0);  // IHD$W_SIZE -> ISDs begin at 0xB0
        bb.putShort(0x02, (short) 0x30);  // IHD$W_ACTIVOFF -> IHA at 0x30
        bb.putShort(0x04, (short) 0x40);  // IHD$W_SYMDBGOFF -> IHS at 0x40
        bb.putShort(0x06, (short) 0x50);  // IHD$W_IMGIDOFF -> IHI at 0x50
        bb.putShort(0x08, (short) 0x00);  // IHD$W_PATCHOFF
        exe[0x0A] = '0';
        exe[0x0B] = '2'; // Major ID "02"
        exe[0x0C] = '0';
        exe[0x0D] = '5'; // Minor ID "05"
        exe[0x10] = 1;                    // IHD$B_HDRBLKCNT = 1
        exe[0x11] = 1;                    // IHD$B_IMGTYPE = EXE

        // IHA at 0x30: transfer address = 0x00000200
        bb.putInt(0x30, 0x00000200);
        bb.putInt(0x34, 0xffffffff);
        bb.putInt(0x38, 0xffffffff);

        // IHS at 0x40: DST=0, GST VBN=3, 1 block
        bb.putInt(0x40, 0);
        bb.putInt(0x44, 3);
        bb.putShort(0x48, (short) 0);
        bb.putShort(0x4A, (short) 1);

        // IHI at 0x50: imageName="VAXDEMO", imageIdent="V1.0", linkerId="05-05"
        putCounted(exe, 0x50, "VAXDEMO");
        putCounted(exe, 0x50 + 0x28, "V1.0");
        putCounted(exe, 0x50 + 0x40, "05-05");

        // ISD #0 at 0xB0: Code section, 1 page at VPN=1 (VA=0x200), VBN=2, flags=0 (RO/EXE)
        bb.putShort(0xB0, (short) 16);
        bb.putShort(0xB2, (short) 1);
        bb.putInt(0xB4, 1); // VPN=1 -> VA=0x200
        bb.putInt(0xB8, 0); // RO
        bb.putInt(0xBC, 2); // VBN=2

        // ISD #1 at 0xC0: Demand-zero BSS, 2 pages at VPN=2 (VA=0x400), VBN=0, flags=WRT|DZRO
        bb.putShort(0xC0, (short) 16);
        bb.putShort(0xC2, (short) 2);
        bb.putInt(0xC4, 2);
        bb.putInt(0xC8, VmsExeParser.ISD_M_WRT | VmsExeParser.ISD_M_DZRO);
        bb.putInt(0xCC, 0);

        // ISD #2 at 0xD0: Global shareable ref "PASRTL"
        bb.putShort(0xD0, (short) 36);
        bb.putShort(0xD2, (short) 0);
        bb.putInt(0xD4, 0);
        bb.putInt(0xD8, VmsExeParser.ISD_M_GBL);
        bb.putInt(0xDC, 0);
        putCounted(exe, 0xD0 + 24, "PASRTL");

        // End of ISD list at 0xF4
        bb.putShort(0xF4, (short) 0);

        // Code block at VBN 2 (offset 0x200): mask=0x0004, MOVL #1, R0, RET
        exe[0x200] = 0x04;
        exe[0x201] = 0x00;
        exe[0x202] = (byte) 0xd0;
        exe[0x203] = 0x01;
        exe[0x204] = 0x50;
        exe[0x205] = 0x04;

        // Embedded GST at VBN 3 (offset 0x400): RMS record containing OBJ$C_GSD + GSD$C_SYM (MY_FUNC = 0x200)
        byte[] gstRec = new byte[] {
            0x01, // OBJ$C_GSD
            0x01, // GSD$C_SYM
            0x00, 0x02, 0x00, // flags = DEF (0x0002)
            0x00, // psect=0
            0x00, 0x02, 0x00, 0x00, // value = 0x00000200
            7, 'M','Y','_','F','U','N','C'
        };
        bb.putShort(0x400, (short) gstRec.length);
        System.arraycopy(gstRec, 0, exe, 0x402, gstRec.length);

        check("VmsExeParser.isVmsImage", VmsExeParser.isVmsImage(exe), "len=" + exe.length);
        check("VmsExeParser rejects MZ PE", !VmsExeParser.isVmsImage("MZ\0\0test".getBytes()), "rejected");
        VmsExeParser.VmsImage img = VmsExeParser.parse(exe);
        check("VMS .EXE header & ident",
            "VAXDEMO".equals(img.imageName) && "V1.0".equals(img.imageIdent) && "05-05".equals(img.linkerId),
            img.imageName + " " + img.imageIdent + " linker=" + img.linkerId);
        check("VMS .EXE sections & shareables",
            img.sections.size() == 3 && img.sections.get(0).virtualAddress == 0x200
                && img.sections.get(0).data[2] == (byte) 0xd0
                && img.sections.get(1).isDemandZero()
                && img.referencedShareables.contains("PASRTL"),
            "sections=" + img.sections.size() + " shareables=" + img.referencedShareables);
        check("VMS .EXE transfer & GST symbols",
            img.transferAddresses.size() == 1 && img.transferAddresses.get(0) == 0x200L
                && img.gstSymbols.size() == 1 && "MY_FUNC".equals(img.gstSymbols.get(0).name),
            "tfr=" + img.transferAddresses + " gst=" + img.gstSymbols.size());
    }

    private static void writeRms(ByteArrayOutputStream out, byte[] rec) {
        out.write(rec.length & 0xff);
        out.write((rec.length >> 8) & 0xff);
        out.write(rec, 0, rec.length);
        if ((rec.length & 1) != 0) {
            out.write(0);
        }
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] r = new byte[a.length + b.length];
        System.arraycopy(a, 0, r, 0, a.length);
        System.arraycopy(b, 0, r, a.length, b.length);
        return r;
    }

    private static void putCounted(byte[] buf, int off, String s) {
        byte[] b = s.getBytes(StandardCharsets.US_ASCII);
        buf[off] = (byte) b.length;
        System.arraycopy(b, 0, buf, off + 1, b.length);
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 1) {
            System.err.println("Usage: VaxSelfContainedTest <path-to-VAX.ldefs>");
            System.exit(1);
        }
        Application.initializeApplication(new GhidraApplicationLayout(), new ApplicationConfiguration());
        java.lang.reflect.Constructor<SleighLanguageProvider> c =
            SleighLanguageProvider.class.getDeclaredConstructor(ResourceFile.class);
        c.setAccessible(true);
        SleighLanguageProvider lp = c.newInstance(new ResourceFile(new File(args[0])));
        Language lang = lp.getLanguage(new LanguageID("VAX:LE:32:default"));

        testSleighDisassembly(lang);
        testPcodeSemantics(lang);
        testVmsObjRmsFramed();
        testVmsExeParser();

        System.out.printf("%n=== Summary: %d passed, %d failed ===%n", passed, failed);
        if (failed > 0) {
            System.exit(1);
        }
    }
}
