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
 */
package ghidravax;

import java.util.*;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.services.*;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.*;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.*;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Auto-analyzer for VAX 2-byte procedure entry masks, CALLS/CALLG targets,
 * and VAX F_floating / D_floating literal annotations.
 *
 * VAX quirk #1: CALLS and CALLG don't jump straight to code — they point to a
 * 2-byte register save mask, and the first real instruction lives at (target + 2).
 * This analyzer chases CALLS/CALLG targets to a fixed point, defines each 2-byte
 * entry mask as a Word with decoded saved registers (R0..R11, IV, DV), disassembles
 * and creates functions at (target + 2), wires up CALL xrefs, and drops readable
 * decimal comments next to VAX floating-point literals.
 */
public class VaxEntryMaskAnalyzer extends AbstractAnalyzer {

    private static final String NAME = "VAX Procedure Entry Mask & Float Analyzer";
    private static final String DESCRIPTION =
        "Discovers VAX CALLS/CALLG procedure entry masks, creates functions at entry+2, " +
        "links call references, and annotates VAX F_floating literals.";

    public VaxEntryMaskAnalyzer() {
        super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
        setPriority(AnalysisPriority.DISASSEMBLY.after());
        setDefaultEnablement(true);
    }

    @Override
    public boolean canAnalyze(Program program) {
        return program.getLanguage().getProcessor().toString().equalsIgnoreCase("VAX");
    }

    @Override
    public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
            throws CancelledException {

        Memory mem = program.getMemory();
        Listing listing = program.getListing();
        SymbolTable symTab = program.getSymbolTable();
        ReferenceManager refMgr = program.getReferenceManager();
        FunctionManager funcMgr = program.getFunctionManager();

        MemoryBlock codeBlock = mem.getBlock("$CODE");
        long codeBase = (codeBlock != null) ? codeBlock.getStart().getOffset() : 0L;

        // Seed queue with existing entry points and symbols that point to 2-byte entry masks
        Set<Address> processedEntries = new HashSet<>();
        Deque<Address> workQueue = new ArrayDeque<>();

        SymbolIterator syms = symTab.getAllSymbols(true);
        while (syms.hasNext()) {
            monitor.checkCancelled();
            Symbol sym = syms.next();
            Address a = sym.getAddress();
            if (!a.isMemoryAddress()) {
                continue;
            }
            MemoryBlock blk = mem.getBlock(a);
            if (blk == null || !blk.isExecute()) {
                continue;
            }
            if (sym.getName().endsWith("_entry") || sym.getName().startsWith("entry_")) {
                workQueue.add(a);
            }
        }

        // Iterative fixed-point discovery of CALLS / CALLG targets
        boolean changed = true;
        int iterations = 0;
        while (changed && iterations < 16) {
            monitor.checkCancelled();
            changed = false;
            iterations++;

            // Drain any pending procedure entries first
            while (!workQueue.isEmpty()) {
                monitor.checkCancelled();
                Address entryAddr = workQueue.poll();
                if (!processedEntries.add(entryAddr)) {
                    continue;
                }
                if (defineVaxProcedure(program, entryAddr, codeBase, monitor)) {
                    changed = true;
                }
            }

            // Scan all instructions in the program for CALLS, CALLG, and float literals
            InstructionIterator insns = listing.getInstructions(true);
            while (insns.hasNext()) {
                monitor.checkCancelled();
                Instruction insn = insns.next();
                String mnem = insn.getMnemonicString();

                if ("CALLS".equals(mnem) || "CALLG".equals(mnem)) {
                    Address targetEntry = resolveCallTarget(insn, mem);
                    if (targetEntry != null) {
                        MemoryBlock blk = mem.getBlock(targetEntry);
                        if (blk != null && blk.isExecute()) {
                            Address codeStart = targetEntry.add(2);
                            // Ensure explicit CALL reference to codeStart (entry + 2)
                            boolean hasCallRef = false;
                            for (Reference r : refMgr.getReferencesFrom(insn.getAddress())) {
                                if (r.getToAddress().equals(codeStart) && r.getReferenceType().isCall()) {
                                    hasCallRef = true;
                                    break;
                                }
                            }
                            if (!hasCallRef) {
                                refMgr.addMemoryReference(insn.getAddress(), codeStart,
                                    RefType.UNCONDITIONAL_CALL, SourceType.ANALYSIS, 1);
                            }
                            if (!processedEntries.contains(targetEntry)) {
                                workQueue.add(targetEntry);
                                changed = true;
                            }
                        }
                    }
                } else if ("JMP".equals(mnem) || "JSB".equals(mnem)) {
                    Address target = resolveDirectOperandTarget(insn, 0, mem);
                    if (target != null) {
                        MemoryBlock blk = mem.getBlock(target);
                        if (blk != null && blk.isExecute()) {
                            RefType rt = "JSB".equals(mnem)
                                ? RefType.UNCONDITIONAL_CALL : RefType.UNCONDITIONAL_JUMP;
                            boolean hasRef = false;
                            for (Reference r : refMgr.getReferencesFrom(insn.getAddress())) {
                                if (r.getToAddress().equals(target)) {
                                    hasRef = true;
                                    break;
                                }
                            }
                            if (!hasRef) {
                                refMgr.addMemoryReference(insn.getAddress(), target,
                                    rt, SourceType.ANALYSIS, 0);
                            }
                            if (listing.getInstructionAt(target) == null) {
                                DisassembleCommand dis = new DisassembleCommand(target, null, true);
                                dis.applyTo(program, monitor);
                                changed = true;
                            }
                        }
                    }
                } else if (isFloatInstruction(mnem)) {
                    annotateVaxFloatLiterals(insn);
                }
            }
        }

        // Final pass: make sure every function created has a clean name
        FunctionIterator funcs = funcMgr.getFunctions(true);
        while (funcs.hasNext()) {
            monitor.checkCancelled();
            Function f = funcs.next();
            if (f.getName().startsWith("FUN_")) {
                Address entryMaskAddr = f.getEntryPoint().subtract(2);
                Symbol sym = symTab.getPrimarySymbol(entryMaskAddr);
                if (sym != null && !sym.isDynamic() && !sym.getName().startsWith("DAT_")) {
                    try {
                        f.setName(sym.getName().replace("_entry", ""), SourceType.ANALYSIS);
                    } catch (Exception ignored) {
                        // ignored
                    }
                } else if (codeBlock != null && codeBlock.contains(entryMaskAddr)) {
                    long psectOff = entryMaskAddr.getOffset() - codeBase;
                    try {
                        f.setName(String.format("proc_%05x", psectOff), SourceType.ANALYSIS);
                    } catch (Exception ignored) {
                        // ignored
                    }
                }
            }
        }

        return true;
    }

    private boolean defineVaxProcedure(Program program, Address entryAddr, long codeBase, TaskMonitor monitor) {
        Memory mem = program.getMemory();
        Listing listing = program.getListing();
        FunctionManager funcMgr = program.getFunctionManager();
        SymbolTable symTab = program.getSymbolTable();

        MemoryBlock blk = mem.getBlock(entryAddr);
        if (blk == null || !blk.isExecute()) {
            return false;
        }
        try {
            int mask = mem.getShort(entryAddr) & 0xffff;
            // Bits 12 and 13 of a valid VAX procedure entry mask MUST be 0 (SBZ per VAX ARM)
            if ((mask & 0x3000) != 0) {
                return false;
            }
            Address codeStart = entryAddr.add(2);
            if (!blk.contains(codeStart)) {
                return false;
            }

            // Clear any accidental instruction at the 2-byte entry mask and define as Word
            CodeUnit cu = listing.getCodeUnitAt(entryAddr);
            if (cu instanceof Instruction) {
                listing.clearCodeUnits(entryAddr, entryAddr.add(1), false);
            }
            if (listing.getDataAt(entryAddr) == null) {
                try {
                    listing.createData(entryAddr, WordDataType.dataType);
                } catch (Exception ignored) {
                    // ignored
                }
            }

            String regList = VmsObjParser.decodeEntryMask(mask);
            String maskComment = String.format("VAX Entry Mask: 0x%04x [%s]", mask, regList);
            listing.setComment(entryAddr, CommentType.EOL, maskComment);

            // Disassemble starting at entryAddr + 2
            boolean didWork = false;
            if (listing.getInstructionAt(codeStart) == null) {
                DisassembleCommand dis = new DisassembleCommand(codeStart, null, true);
                dis.applyTo(program, monitor);
                didWork = true;
            }

            // Create function at codeStart
            Function func = funcMgr.getFunctionAt(codeStart);
            if (func == null) {
                String funcName = null;
                Symbol s = symTab.getPrimarySymbol(entryAddr);
                if (s != null && !s.isDynamic()) {
                    funcName = s.getName().replace("_entry", "");
                } else if ("$CODE".equals(blk.getName())) {
                    funcName = String.format("proc_%05x", entryAddr.getOffset() - codeBase);
                }
                CreateFunctionCmd cmd = new CreateFunctionCmd(funcName, codeStart, null, SourceType.ANALYSIS);
                cmd.applyTo(program, monitor);
                func = funcMgr.getFunctionAt(codeStart);
                didWork = true;
            }

            if (func != null) {
                String plate = String.format(
                    "VAX Procedure (entry mask at %s = 0x%04x, saved: %s)",
                    entryAddr, mask, regList);
                if (listing.getComment(CommentType.PLATE, codeStart) == null) {
                    listing.setComment(codeStart, CommentType.PLATE, plate);
                }
            }
            return didWork;
        } catch (Exception e) {
            return false;
        }
    }

    private Address resolveCallTarget(Instruction insn, Memory mem) {
        if (insn.getNumOperands() < 2) {
            return null;
        }
        Object[] objs = insn.getOpObjects(1);
        for (Object o : objs) {
            if (o instanceof Address) {
                return (Address) o;
            }
            if (o instanceof Scalar) {
                long v = ((Scalar) o).getUnsignedValue();
                Address a = insn.getAddress().getNewAddress(v);
                if (mem.contains(a)) {
                    return a;
                }
            }
        }
        return null;
    }

    private Address resolveDirectOperandTarget(Instruction insn, int opIndex, Memory mem) {
        if (insn.getNumOperands() <= opIndex) {
            return null;
        }
        Object[] objs = insn.getOpObjects(opIndex);
        if (objs.length != 1) {
            return null;
        }
        Object o = objs[0];
        if (o instanceof Address) {
            return (Address) o;
        }
        if (o instanceof Scalar) {
            long v = ((Scalar) o).getUnsignedValue();
            Address a = insn.getAddress().getNewAddress(v);
            if (mem.contains(a)) {
                return a;
            }
        }
        return null;
    }

    private boolean isFloatInstruction(String mnem) {
        return mnem.endsWith("F") || mnem.endsWith("F2") || mnem.endsWith("F3")
            || mnem.endsWith("FL") || mnem.endsWith("FW") || mnem.endsWith("FB")
            || mnem.endsWith("FD") || mnem.endsWith("FG") || mnem.endsWith("FH")
            || mnem.endsWith("D") || mnem.endsWith("D2") || mnem.endsWith("D3")
            || mnem.endsWith("DL") || mnem.endsWith("DW") || mnem.endsWith("DB")
            || mnem.endsWith("DF") || mnem.endsWith("DH")
            || mnem.endsWith("G") || mnem.endsWith("G2") || mnem.endsWith("G3")
            || mnem.endsWith("GL") || mnem.endsWith("GW") || mnem.endsWith("GB")
            || mnem.endsWith("GF") || mnem.endsWith("GH")
            || mnem.endsWith("H") || mnem.endsWith("H2") || mnem.endsWith("H3")
            || mnem.endsWith("HL") || mnem.endsWith("HW") || mnem.endsWith("HB")
            || mnem.endsWith("HF") || mnem.endsWith("HD") || mnem.endsWith("HG");
    }

    private void annotateVaxFloatLiterals(Instruction insn) {
        if (insn.getComment(CommentType.EOL) != null) {
            return;
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < insn.getNumOperands(); i++) {
            String rep = insn.getDefaultOperandRepresentation(i);
            if (rep.length() > 6 && rep.startsWith("S^#") && rep.endsWith(")")) {
                char fmt = rep.charAt(3);
                if ((fmt == 'F' || fmt == 'D' || fmt == 'G' || fmt == 'H') && rep.charAt(4) == '(') {
                    try {
                        int lit = Integer.decode(rep.substring(5, rep.length() - 1));
                        double val = VmsObjParser.decodeVaxShortFloat(lit);
                        if (sb.length() > 0) {
                            sb.append(", ");
                        }
                        sb.append(String.format("%c_FLOAT=%g", fmt, val));
                    } catch (Exception ignored) {
                        // ignored
                    }
                }
            } else if (rep.length() > 6 && rep.startsWith("I^#") && rep.endsWith(")")) {
                char fmt = rep.charAt(3);
                if (rep.charAt(4) != '(') {
                    continue;
                }
                String inner = rep.substring(5, rep.length() - 1);
                try {
                    if (fmt == 'F') {
                        long raw = Long.decode(inner);
                        if (sb.length() > 0) {
                            sb.append(", ");
                        }
                        sb.append("F_FLOAT=").append(VmsObjParser.formatVaxFFloat((int) raw));
                    } else if (fmt == 'D') {
                        long raw = parseUnsignedLong(inner);
                        if (sb.length() > 0) {
                            sb.append(", ");
                        }
                        sb.append("D_FLOAT=").append(VmsObjParser.formatVaxDFloat(raw));
                    } else if (fmt == 'G') {
                        long raw = parseUnsignedLong(inner);
                        if (sb.length() > 0) {
                            sb.append(", ");
                        }
                        sb.append("G_FLOAT=").append(VmsObjParser.formatVaxGFloat(raw));
                    } else if (fmt == 'H') {
                        int colon = inner.indexOf(':');
                        if (colon > 0) {
                            long hi64 = parseUnsignedLong(inner.substring(0, colon));
                            long lo64 = parseUnsignedLong(inner.substring(colon + 1));
                            if (sb.length() > 0) {
                                sb.append(", ");
                            }
                            sb.append("H_FLOAT=").append(VmsObjParser.formatVaxHFloat(lo64, hi64));
                        }
                    }
                } catch (Exception ignored) {
                    // ignored
                }
            }
        }
        if (sb.length() > 0) {
            insn.setComment(CommentType.EOL, sb.toString());
        }
    }

    private static long parseUnsignedLong(String s) {
        if (s.startsWith("0x") || s.startsWith("0X")) {
            return Long.parseUnsignedLong(s.substring(2), 16);
        }
        return Long.parseUnsignedLong(s);
    }
}
