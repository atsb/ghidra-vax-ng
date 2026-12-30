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
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Native Ghidra loader for VAX/VMS Executable & Shareable Images (.EXE).
 *
 * Rejects PE/MZ and ELF cleanly, then maps all P0/P1 code, data, demand-zero,
 * vector, and fixup sections at their real VAX virtual addresses, imports any
 * embedded GST symbols, and labels the 2-byte VAX entry masks at each transfer
 * address so VaxEntryMaskAnalyzer & VaxCaseTableAnalyzer can walk the whole binary.
 */
public class VmsExeLoader extends AbstractLibrarySupportLoader {

    public static final String LOADER_NAME = "VAX/VMS Executable Image (.EXE)";

    @Override
    public String getName() {
        return LOADER_NAME;
    }

    @Override
    public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) throws IOException {
        List<LoadSpec> specs = new ArrayList<>();
        if (provider.length() < 0x200) {
            return specs;
        }
        byte[] header = provider.readBytes(0, (int) Math.min(provider.length(), 512));
        if (VmsExeParser.isVmsImage(header)) {
            specs.add(new LoadSpec(this, 0,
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

        monitor.setMessage("Parsing VAX/VMS .EXE image header...");
        byte[] raw = provider.readBytes(0, provider.length());
        VmsExeParser.VmsImage img = VmsExeParser.parse(raw);

        log.appendMsg(String.format(
            "VMS .EXE: name=\"%s\" ident=\"%s\" type=%s id=%s.%s linker=\"%s\" sections=%d transfers=%d gstSymbols=%d",
            img.imageName, img.imageIdent, img.imageTypeName(),
            img.majorId, img.minorId, img.linkerId,
            img.sections.size(), img.transferAddresses.size(), img.gstSymbols.size()));

        Options props = program.getOptions(Program.PROGRAM_INFO);
        props.setString("VMS Image Name", img.imageName);
        props.setString("VMS Image Ident", img.imageIdent);
        props.setString("VMS Image Type", img.imageTypeName());
        props.setString("VMS Image Format Version", img.majorId + "." + img.minorId);
        props.setString("VMS Linker ID", img.linkerId);
        if (!img.referencedShareables.isEmpty()) {
            props.setString("VMS Shareable Images", String.join(", ", img.referencedShareables));
        }

        AddressSpace ram = program.getAddressFactory().getDefaultAddressSpace();
        Memory memory = program.getMemory();
        SymbolTable symTab = program.getSymbolTable();
        Listing listing = program.getListing();

        // 1. Map all non-global Image Sections (ISDs)
        monitor.setMessage("Mapping VAX/VMS image sections...");
        for (VmsExeParser.ImageSection sec : img.sections) {
            monitor.checkCancelled();
            if (sec.isGlobal() || sec.pageCount <= 0 || sec.data == null) {
                continue;
            }
            Address start = ram.getAddress(sec.virtualAddress);
            String blkName;
            if (sec.isFixupVector()) {
                blkName = String.format("ISD_%02d_FIXUP", sec.index);
            } else if (sec.isVector()) {
                blkName = String.format("ISD_%02d_VECTOR", sec.index);
            } else if (sec.isDemandZero()) {
                blkName = String.format("ISD_%02d_DZRO", sec.index);
            } else if (!sec.isWritable()) {
                blkName = String.format("ISD_%02d_CODE", sec.index);
            } else {
                blkName = String.format("ISD_%02d_DATA", sec.index);
            }

            try {
                MemoryBlock blk;
                if (sec.isDemandZero()) {
                    blk = memory.createInitializedBlock(
                        blkName, start, sec.byteSize(), (byte) 0, monitor, false);
                } else {
                    blk = memory.createInitializedBlock(
                        blkName, start, new ByteArrayInputStream(sec.data), sec.data.length, monitor, false);
                }
                blk.setRead(true);
                blk.setWrite(sec.isWritable());
                // Executable if read-only code, transfer vector, or P0 section containing a transfer address
                boolean exec = !sec.isWritable() || sec.isVector()
                    || containsAny(start, sec.byteSize(), img.transferAddresses);
                blk.setExecute(exec);
                blk.setComment(String.format("VMS ISD #%d: pages=%d vbn=%d flags=%s",
                    sec.index, sec.pageCount, sec.vbn, sec.flagsString()));
            } catch (Exception e) {
                log.appendMsg("Warning mapping section " + blkName + " at " + start + ": " + e.getMessage());
            }
        }

        // 2. Apply any embedded Global Symbol Table (GST) symbols
        for (VmsObjParser.Symbol s : img.gstSymbols) {
            if (!s.isDefined) {
                continue;
            }
            Address a = ram.getAddress(s.value);
            if (!memory.contains(a)) {
                continue;
            }
            try {
                symTab.createLabel(a, s.name, SourceType.IMPORTED);
                if (s.isEntryMask) {
                    symTab.createLabel(a, s.name + "_entry", SourceType.IMPORTED);
                    symTab.addExternalEntryPoint(a.add(2));
                }
            } catch (Exception ignored) {
                // ignored
            }
        }

        // 3. Register Transfer Addresses (IHA$L_TFRADR1..3)
        int tIdx = 0;
        for (long tfrVa : img.transferAddresses) {
            tIdx++;
            // Skip OpenVMS SYS$IMGSTA debugger stub address in P1/S0 space if unmapped
            Address entryMaskAddr = ram.getAddress(tfrVa);
            if (!memory.contains(entryMaskAddr)) {
                log.appendMsg(String.format("Transfer address #%d at 0x%08x is external (e.g. SYS$IMGSTA)", tIdx, tfrVa));
                continue;
            }
            Address codeAddr = entryMaskAddr.add(2);
            String baseName = (img.imageName != null && !img.imageName.isEmpty())
                ? img.imageName.replaceAll("[^A-Za-z0-9_$]", "_") + "_entry_" + tIdx
                : "vax_entry_" + tIdx;
            try {
                symTab.createLabel(entryMaskAddr, baseName, SourceType.IMPORTED);
                symTab.createLabel(codeAddr, baseName.replace("_entry_", "_main_"), SourceType.IMPORTED);
                symTab.addExternalEntryPoint(codeAddr);
                listing.createData(entryMaskAddr, WordDataType.dataType);
                int mask = memory.getShort(entryMaskAddr) & 0xffff;
                listing.setComment(entryMaskAddr, CommentType.EOL,
                    String.format("VAX Image Transfer #%d Entry Mask: 0x%04x [%s]",
                        tIdx, mask, VmsObjParser.decodeEntryMask(mask)));
            } catch (Exception e) {
                log.appendException(e);
            }
        }
    }

    private static boolean containsAny(Address start, long size, List<Long> addrs) {
        long lo = start.getOffset();
        long hi = lo + size;
        for (long a : addrs) {
            if (a >= lo && a < hi) {
                return true;
            }
        }
        return false;
    }
}
