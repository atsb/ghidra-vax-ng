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

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.util.*;

import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.*;
import ghidra.framework.options.Options;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.lang.LanguageCompilerSpecPair;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.reloc.Relocation.Status;
import ghidra.program.model.reloc.RelocationTable;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Native Ghidra loader for unlinked VAX/VMS Object Files (.OBJ).
 *
 * Picks up both RMS-framed .OBJ files and raw unframed VMS record streams.
 * Reconstructs every PSECT ($CODE, $LOCAL, etc.) into Ghidra memory blocks,
 * runs the VMS TIR relocations (STO_PICR, STO_PIDR, STO_L, STO_LD, etc.),
 * wires up a tidy EXTERNAL stub block for unresolved VMS RTL and system calls
 * (LIB$*, SYS$*, PAS$*, OTS$*), and marks the EOM transfer entry point so
 * auto-analysis can take it from there.
 */
public class VmsObjLoader extends AbstractLibrarySupportLoader {

    public static final String LOADER_NAME = "VAX/VMS Object File (.OBJ)";
    private static final long BASE_ADDRESS = 0x00010000L;
    private static final long SECTION_ALIGN = 0x00010000L;

    @Override
    public String getName() {
        return LOADER_NAME;
    }

    @Override
    public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) throws IOException {
        List<LoadSpec> specs = new ArrayList<>();
        long len = provider.length();
        if (len < 16) {
            return specs;
        }
        int probeLen = (int) Math.min(len, 128);
        byte[] header = provider.readBytes(0, probeLen);
        if (VmsObjParser.isVmsObject(header)) {
            specs.add(new LoadSpec(this, BASE_ADDRESS,
                new LanguageCompilerSpecPair("VAX:LE:32:default", "default"), true));
        }
        return specs;
    }

    @Override
    protected void load(Program program, ImporterSettings settings)
            throws CancelledException, IOException {

        ByteProvider provider = settings.provider();
        MessageLog log = settings.log();
        TaskMonitor monitor = settings.monitor();

        monitor.setMessage("Parsing VAX/VMS .OBJ records...");
        byte[] raw = provider.readBytes(0, provider.length());
        VmsObjParser.VmsObject obj = VmsObjParser.parse(raw);

        log.appendMsg(String.format(
            "VMS .OBJ: module=%s ver=%s lang=\"%s\" date=\"%s\" format=%s psects=%d symbols=%d relocs=%d",
            obj.moduleName, obj.moduleVersion, obj.languageProcessor, obj.creationDate,
            obj.isRmsFramed ? "RMS-framed" : "raw-stream",
            obj.psects.size(), obj.symbols.size(), obj.relocations.size()));

        // Store VMS module metadata in Program Info
        Options props = program.getOptions(Program.PROGRAM_INFO);
        props.setString("VMS Module Name", obj.moduleName);
        props.setString("VMS Module Version", obj.moduleVersion);
        props.setString("VMS Language Processor", obj.languageProcessor);
        props.setString("VMS Creation Date", obj.creationDate);
        props.setString("VMS OBJ Framing", obj.isRmsFramed ? "RMS Variable-Length" : "Raw Record Stream");

        AddressSpace ram = program.getAddressFactory().getDefaultAddressSpace();
        Memory memory = program.getMemory();
        SymbolTable symTab = program.getSymbolTable();
        Listing listing = program.getListing();
        RelocationTable relocTab = program.getRelocationTable();

        // 1. Assign virtual base addresses to each PSECT
        Map<Integer, Long> psectBases = new LinkedHashMap<>();
        long nextAddr = BASE_ADDRESS;
        for (VmsObjParser.Psect ps : obj.psects) {
            long sz = Math.max(1L, Math.max(ps.allocSize, ps.data != null ? ps.data.length : 0));
            psectBases.put(ps.index, nextAddr);
            nextAddr = alignUp(nextAddr + sz, SECTION_ALIGN);
        }

        // 2. Assign addresses for defined symbols and external stub thunks
        Map<String, Long> symAddrs = new LinkedHashMap<>();
        for (VmsObjParser.Symbol s : obj.symbols) {
            if (s.isDefined && psectBases.containsKey(s.psectIndex)) {
                symAddrs.put(s.name, psectBases.get(s.psectIndex) + s.value);
            }
        }

        long externalBase = nextAddr;
        List<String> extList = new ArrayList<>(obj.externalSymbolNames);
        Collections.sort(extList);
        Map<String, Long> extAddrs = new LinkedHashMap<>();
        long curExt = externalBase;
        for (String extName : extList) {
            extAddrs.put(extName, curExt);
            symAddrs.put(extName, curExt);
            curExt += 8; // 2-byte entry mask (0x0000) + RET (0x04) + 5x NOP (0x01)
        }

        // 3. Apply all VMS TIR relocations into PSECT byte buffers
        monitor.setMessage("Applying VAX/VMS TIR relocations...");
        Map<Integer, byte[]> psectBytes = new LinkedHashMap<>();
        for (VmsObjParser.Psect ps : obj.psects) {
            int finalLen = (int) Math.max(1, Math.max(ps.allocSize, ps.data.length));
            byte[] buf = new byte[finalLen];
            System.arraycopy(ps.data, 0, buf, 0, Math.min(ps.data.length, finalLen));
            psectBytes.put(ps.index, buf);
        }

        for (VmsObjParser.Relocation rel : obj.relocations) {
            monitor.checkCancelled();
            byte[] buf = psectBytes.get(rel.psectIndex);
            if (buf == null) {
                continue;
            }
            long relBase = psectBases.getOrDefault(rel.psectIndex, 0L);
            long relVa = relBase + rel.offset;
            long targetVa = rel.expr.evaluate(psectBases, symAddrs);
            int off = (int) rel.offset;

            switch (rel.tirCmd) {
                case VmsObjParser.TIR_C_STO_PICR:
                case VmsObjParser.TIR_C_STO_PIRR: {
                    if (off + 5 <= buf.length) {
                        buf[off] = (byte) 0xef; // L^disp32(PC)
                        long disp = targetVa - (relVa + 5);
                        VmsObjParser.putLe32(buf, off + 1, disp);
                    }
                    break;
                }
                case VmsObjParser.TIR_C_STO_PIDR: {
                    if (off + 5 <= buf.length) {
                        buf[off] = (byte) 0xff; // @L^disp32(PC)
                        long disp = targetVa - (relVa + 5);
                        VmsObjParser.putLe32(buf, off + 1, disp);
                    }
                    break;
                }
                case VmsObjParser.TIR_C_STO_L:
                case VmsObjParser.TIR_C_STO_LI: {
                    if (off + 4 <= buf.length) {
                        VmsObjParser.putLe32(buf, off, targetVa);
                    }
                    break;
                }
                case VmsObjParser.TIR_C_STO_LD:
                case VmsObjParser.TIR_C_STO_RL: {
                    if (off + 4 <= buf.length) {
                        long disp = targetVa - (relVa + 4);
                        VmsObjParser.putLe32(buf, off, disp);
                    }
                    break;
                }
                case VmsObjParser.TIR_C_STO_SW:
                case VmsObjParser.TIR_C_STO_USW:
                case VmsObjParser.TIR_C_STO_W: {
                    if (off + 2 <= buf.length) {
                        VmsObjParser.putLe16(buf, off, (int) targetVa);
                    }
                    break;
                }
                case VmsObjParser.TIR_C_STO_WD:
                case VmsObjParser.TIR_C_STO_RSW:
                case VmsObjParser.TIR_C_STO_RUW:
                case VmsObjParser.TIR_C_STO_RW: {
                    if (off + 2 <= buf.length) {
                        long disp = targetVa - (relVa + 2);
                        VmsObjParser.putLe16(buf, off, (int) disp);
                    }
                    break;
                }
                case VmsObjParser.TIR_C_STO_SB:
                case VmsObjParser.TIR_C_STO_USB:
                case VmsObjParser.TIR_C_STO_B: {
                    if (off + 1 <= buf.length) {
                        buf[off] = (byte) (targetVa & 0xff);
                    }
                    break;
                }
                case VmsObjParser.TIR_C_STO_BD:
                case VmsObjParser.TIR_C_STO_RSB:
                case VmsObjParser.TIR_C_STO_RUB:
                case VmsObjParser.TIR_C_STO_RB: {
                    if (off + 1 <= buf.length) {
                        long disp = targetVa - (relVa + 1);
                        buf[off] = (byte) (disp & 0xff);
                    }
                    break;
                }
                default:
                    break;
            }
        }

        // 4. Create Ghidra Memory Blocks for all PSECTs
        monitor.setMessage("Creating VAX/VMS PSECT memory blocks...");
        for (VmsObjParser.Psect ps : obj.psects) {
            monitor.checkCancelled();
            long base = psectBases.get(ps.index);
            byte[] buf = psectBytes.get(ps.index);
            Address start = ram.getAddress(base);
            try {
                MemoryBlock blk = memory.createInitializedBlock(
                    ps.name, start, new ByteArrayInputStream(buf), buf.length, monitor, false);
                blk.setRead(ps.isReadable() || true);
                blk.setWrite(ps.isWritable());
                blk.setExecute(ps.isExecutable());
                blk.setComment(String.format("VMS PSECT #%d (align=2^%d, alloc=0x%x, flags=%s)",
                    ps.index, ps.align, ps.allocSize, ps.flagsString()));
                symTab.createLabel(start, "PSECT_" + sanitize(ps.name), SourceType.IMPORTED);
            } catch (Exception e) {
                log.appendException(e);
            }
        }

        // 5. Create EXTERNAL thunk block for VMS RTL & System Services
        if (!extList.isEmpty()) {
            monitor.setMessage("Creating EXTERNAL VMS RTL / System Service stubs...");
            byte[] extBuf = new byte[extList.size() * 8];
            for (int i = 0; i < extList.size(); i++) {
                int o = i * 8;
                extBuf[o]     = 0x00; // Entry mask low byte
                extBuf[o + 1] = 0x00; // Entry mask high byte
                extBuf[o + 2] = 0x04; // VAX RET
                extBuf[o + 3] = 0x01; // NOP
                extBuf[o + 4] = 0x01;
                extBuf[o + 5] = 0x01;
                extBuf[o + 6] = 0x01;
                extBuf[o + 7] = 0x01;
            }
            Address extStart = ram.getAddress(externalBase);
            try {
                MemoryBlock extBlk = memory.createInitializedBlock(
                    "EXTERNAL", extStart, new ByteArrayInputStream(extBuf), extBuf.length, monitor, false);
                extBlk.setRead(true);
                extBlk.setWrite(false);
                extBlk.setExecute(true);
                extBlk.setComment("Synthesized VAX/VMS External RTL & System Service Entry Stubs");
            } catch (Exception e) {
                log.appendException(e);
            }

            for (String extName : extList) {
                monitor.checkCancelled();
                long va = extAddrs.get(extName);
                Address entryAddr = ram.getAddress(va);
                Address codeAddr = ram.getAddress(va + 2);
                try {
                    symTab.createLabel(entryAddr, extName + "_entry", SourceType.IMPORTED);
                    listing.createData(entryAddr, WordDataType.dataType);
                    listing.setComment(entryAddr, CommentType.EOL,
                        "External VMS Symbol Entry Mask: " + extName);
                    CreateFunctionCmd cmd = new CreateFunctionCmd(extName, codeAddr, null, SourceType.IMPORTED);
                    cmd.applyTo(program, monitor);
                } catch (Exception e) {
                    log.appendMsg("Warning creating external stub " + extName + ": " + e.getMessage());
                }
            }
        }

        // 6. Record all relocations in Ghidra RelocationTable
        for (VmsObjParser.Relocation rel : obj.relocations) {
            monitor.checkCancelled();
            long relBase = psectBases.getOrDefault(rel.psectIndex, 0L);
            Address relAddr = ram.getAddress(relBase + rel.offset);
            long targetVa = rel.expr.evaluate(psectBases, symAddrs);
            String targetDesc = rel.expr.describe(obj.psects);
            relocTab.add(relAddr, Status.APPLIED, rel.tirCmd, new long[] { targetVa }, 4, targetDesc);
        }

        // 7. Create symbols for defined GSD symbols
        for (VmsObjParser.Symbol s : obj.symbols) {
            if (!s.isDefined || !psectBases.containsKey(s.psectIndex)) {
                continue;
            }
            Address addr = ram.getAddress(psectBases.get(s.psectIndex) + s.value);
            try {
                symTab.createLabel(addr, s.name, SourceType.IMPORTED);
                if (s.isEntryMask) {
                    symTab.addExternalEntryPoint(addr.add(2));
                }
            } catch (Exception ignored) {
                // ignored
            }
        }

        // 8. Mark EOM transfer address (entry point)
        if (obj.hasTransferAddress && psectBases.containsKey(obj.transferPsectIndex)) {
            long entryVa = psectBases.get(obj.transferPsectIndex) + obj.transferOffset;
            Address entryMaskAddr = ram.getAddress(entryVa);
            Address codeStartAddr = ram.getAddress(entryVa + 2);
            String baseName = (obj.moduleName != null && !obj.moduleName.isEmpty())
                ? sanitize(obj.moduleName) + "_main" : "vax_main";
            try {
                symTab.createLabel(entryMaskAddr, baseName + "_entry", SourceType.IMPORTED);
                symTab.createLabel(codeStartAddr, baseName, SourceType.IMPORTED);
                symTab.addExternalEntryPoint(codeStartAddr);
                listing.createData(entryMaskAddr, WordDataType.dataType);
                int mask = memory.getShort(entryMaskAddr) & 0xffff;
                listing.setComment(entryMaskAddr, CommentType.EOL,
                    String.format("VAX Main Entry Mask: 0x%04x [%s]", mask, VmsObjParser.decodeEntryMask(mask)));
            } catch (Exception e) {
                log.appendException(e);
            }
        }
    }

    private static long alignUp(long val, long align) {
        return ((val + align - 1) / align) * align;
    }

    private static String sanitize(String s) {
        return s.replaceAll("[^A-Za-z0-9_$]", "_");
    }
}
