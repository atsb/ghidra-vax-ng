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
import ghidra.program.model.data.SignedWordDataType;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.JumpTable;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.*;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Auto-analyzer for VAX CASEB / CASEW / CASEL inline jump tables.
 *
 * VAX quirk #2: CASE{B,W,L} selector, base, limit is followed immediately in
 * the instruction stream by (limit + 1) signed 16-bit displacements relative
 * to inst_next, with out-of-range falling through to table + 2 * (limit + 1).
 *
 * Without this analyzer, Ghidra tries to disassemble the jump table bytes as
 * instructions and loses all the switch arms. Here we define each signed word
 * entry, disassemble every target + default path, fix up the enclosing function
 * body so all arms belong to the function, and write a JumpTable override so
 * the Decompiler recovers real C switch() blocks.
 */
public class VaxCaseTableAnalyzer extends AbstractAnalyzer {

    private static final String NAME = "VAX CASEB/CASEW/CASEL Switch Table Analyzer";
    private static final String DESCRIPTION =
        "Resolves VAX inline word-displacement jump tables for CASEB, CASEW, and CASEL instructions " +
        "and registers switch overrides for the Decompiler.";

    private static final int MAX_CASE_ENTRIES = 1024;

    public VaxCaseTableAnalyzer() {
        super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
        setPriority(AnalysisPriority.DISASSEMBLY.after().after());
        setDefaultEnablement(true);
    }

    @Override
    public boolean canAnalyze(Program program) {
        return program.getLanguage().getProcessor().toString().equalsIgnoreCase("VAX");
    }

    @Override
    public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
            throws CancelledException {

        Listing listing = program.getListing();
        Memory mem = program.getMemory();
        ReferenceManager refMgr = program.getReferenceManager();
        FunctionManager funcMgr = program.getFunctionManager();

        boolean changed = true;
        int pass = 0;
        Set<Address> handled = new HashSet<>();

        while (changed && pass < 8) {
            monitor.checkCancelled();
            changed = false;
            pass++;

            InstructionIterator insns = listing.getInstructions(true);
            while (insns.hasNext()) {
                monitor.checkCancelled();
                Instruction insn = insns.next();
                String mnem = insn.getMnemonicString();
                if (!"CASEB".equals(mnem) && !"CASEW".equals(mnem) && !"CASEL".equals(mnem)) {
                    continue;
                }
                if (!handled.add(insn.getAddress())) {
                    continue;
                }

                Long limitVal = extractConstantOperand(insn, 2);
                Long baseVal = extractConstantOperand(insn, 1);
                if (limitVal == null || limitVal < 0 || limitVal > MAX_CASE_ENTRIES) {
                    continue;
                }
                long base = (baseVal != null) ? baseVal : 0L;
                int count = (int) (limitVal + 1);

                Address tableStart = insn.getAddress().add(insn.getLength());
                MemoryBlock blk = mem.getBlock(tableStart);
                if (blk == null || !blk.contains(tableStart.add(count * 2L - 1))) {
                    continue;
                }

                ArrayList<Address> targets = new ArrayList<>();
                Set<Address> uniqueTargets = new LinkedHashSet<>();

                // Clear any accidental disassembly over the inline word table
                Address tableEnd = tableStart.add(count * 2L - 1);
                listing.clearCodeUnits(tableStart, tableEnd, false);

                for (int i = 0; i < count; i++) {
                    monitor.checkCancelled();
                    Address entryAddr = tableStart.add(i * 2L);
                    try {
                        short disp = mem.getShort(entryAddr);
                        Address target = tableStart.add(disp);
                        if (!blk.contains(target)) {
                            continue;
                        }
                        if (listing.getDataAt(entryAddr) == null) {
                            try {
                                listing.createData(entryAddr, SignedWordDataType.dataType);
                            } catch (Exception ignored) {
                                // ignored
                            }
                        }
                        listing.setComment(entryAddr, CommentType.EOL,
                            String.format(".case[%d] -> %s (disp=%+d)", base + i, target, disp));
                        targets.add(target);
                        uniqueTargets.add(target);
                        refMgr.addMemoryReference(insn.getAddress(), target,
                            RefType.COMPUTED_JUMP, SourceType.ANALYSIS, Reference.MNEMONIC);
                    } catch (Exception ignored) {
                        // ignored
                    }
                }

                // Default / out-of-range target immediately after table
                Address defaultTarget = tableStart.add(count * 2L);
                if (blk.contains(defaultTarget)) {
                    uniqueTargets.add(defaultTarget);
                    refMgr.addMemoryReference(insn.getAddress(), defaultTarget,
                        RefType.COMPUTED_JUMP, SourceType.ANALYSIS, Reference.MNEMONIC);
                }

                // Disassemble all newly discovered case targets
                for (Address t : uniqueTargets) {
                    if (listing.getInstructionAt(t) == null) {
                        DisassembleCommand dis = new DisassembleCommand(t, null, true);
                        dis.applyTo(program, monitor);
                        changed = true;
                    }
                }

                // Fix up function body so all newly disassembled case arms belong to the function,
                // then register JumpTable override for Ghidra Decompiler switch recovery
                Function func = funcMgr.getFunctionContaining(insn.getAddress());
                if (func != null && !targets.isEmpty()) {
                    try {
                        CreateFunctionCmd.fixupFunctionBody(program, func, monitor);
                    } catch (Exception ignored) {
                        // ignored
                    }
                    try {
                        ArrayList<Address> overrideList = new ArrayList<>(uniqueTargets);
                        JumpTable jt = new JumpTable(insn.getAddress(), overrideList, true, 0);
                        jt.writeOverride(func);
                    } catch (Exception ignored) {
                        // ignored
                    }
                }

                insn.setComment(CommentType.EOL,
                    String.format("VAX %s: %d cases (base=%d..%d), default=%s",
                        mnem, count, base, base + count - 1, defaultTarget));
            }
        }
        return true;
    }

    private Long extractConstantOperand(Instruction insn, int opIdx) {
        if (insn.getNumOperands() <= opIdx) {
            return null;
        }
        for (Object o : insn.getOpObjects(opIdx)) {
            if (o instanceof Scalar) {
                return ((Scalar) o).getSignedValue();
            }
        }
        return null;
    }
}
