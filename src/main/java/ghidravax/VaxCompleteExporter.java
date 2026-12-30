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

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

import ghidra.app.decompiler.*;
import ghidra.app.util.DomainObjectService;
import ghidra.app.util.Option;
import ghidra.app.util.exporter.Exporter;
import ghidra.app.util.exporter.ExporterException;
import ghidra.framework.model.DomainObject;
import ghidra.framework.options.Options;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.reloc.Relocation;
import ghidra.program.model.symbol.*;
import ghidra.util.task.TaskMonitor;

/**
 * One-stop Ghidra exporter for VAX programs: spits out an annotated VAX .asm
 * disassembly (with entry masks, inline .case[i] tables, resolved symbols, and
 * F_FLOAT comments), a full Decompiler .c dump of every procedure, and 6 clean
 * CSV tables (psects, procedures, symbols, relocations, xrefs, and strings).
 */
public class VaxCompleteExporter extends Exporter {

    public VaxCompleteExporter() {
        super("VAX Complete Bundle (.asm + .c + .csv)", "asm", null);
    }

    @Override
    public boolean canExportDomainObject(Class<? extends DomainObject> domainObjectClass) {
        return Program.class.isAssignableFrom(domainObjectClass);
    }

    @Override
    public List<Option> getOptions(DomainObjectService domainObjectService) {
        return Collections.emptyList();
    }

    @Override
    public void setOptions(List<Option> options) {
        // No custom options required
    }

    @Override
    public boolean export(File file, DomainObject domainObj, AddressSetView addrSet, TaskMonitor monitor)
            throws ExporterException, IOException {
        if (!(domainObj instanceof Program)) {
            log.appendMsg("Domain object is not a Ghidra Program.");
            return false;
        }
        Program program = (Program) domainObj;
        File outDir = file.isDirectory() ? file : file.getParentFile();
        if (outDir == null) {
            outDir = new File(".");
        }
        String baseName = file.getName();
        if (baseName.endsWith(".asm")) {
            baseName = baseName.substring(0, baseName.length() - 4);
        }
        exportAll(program, outDir, baseName, monitor, null);
        return true;
    }

    public static class ExportSummary {
        public int procedureCount;
        public int instructionCount;
        public int decompiledOk;
        public int decompiledFailed;
        public int symbolCount;
        public int relocationCount;
        public int xrefCount;
        public int stringCount;
        public File asmFile;
        public File cFile;
        public File csvDir;
    }

    /**
     * Export full .asm disassembly, full .c decompilation, and all .csv tables
     * into `outDir` with prefix `baseName`.
     */
    public static ExportSummary exportAll(Program program, File outDir, String baseName,
            TaskMonitor monitor, PrintWriter progressOut) throws IOException {

        outDir.mkdirs();
        File csvDir = new File(outDir, "csv");
        csvDir.mkdirs();

        ExportSummary summary = new ExportSummary();
        summary.asmFile = new File(outDir, baseName + "_disasm.asm");
        summary.cFile = new File(outDir, baseName + "_decompiled.c");
        summary.csvDir = csvDir;

        Memory mem = program.getMemory();
        MemoryBlock codeBlk = mem.getBlock("$CODE");
        long codeBase = (codeBlk != null) ? codeBlk.getStart().getOffset() : 0L;

        // Collect all non-external procedures sorted by address
        List<Function> allFuncs = new ArrayList<>();
        FunctionIterator fi = program.getFunctionManager().getFunctions(true);
        while (fi.hasNext()) {
            Function f = fi.next();
            MemoryBlock b = mem.getBlock(f.getEntryPoint());
            if (b != null && !"EXTERNAL".equals(b.getName())) {
                allFuncs.add(f);
            }
        }
        summary.procedureCount = allFuncs.size();

        if (progressOut != null) {
            progressOut.println("[VAX Export] Exporting " + allFuncs.size() + " procedures to " + outDir);
        }

        // 1. Export annotated .asm disassembly
        monitor.setMessage("Exporting VAX disassembly (.asm)...");
        summary.instructionCount = exportAsm(program, allFuncs, codeBase, summary.asmFile, monitor);

        // 2. Export CSV tables
        monitor.setMessage("Exporting VAX CSV tables...");
        exportPsectsCsv(program, new File(csvDir, "psects.csv"));
        exportProceduresCsv(program, allFuncs, codeBase, new File(csvDir, "procedures.csv"));
        summary.symbolCount = exportSymbolsCsv(program, new File(csvDir, "symbols.csv"));
        summary.relocationCount = exportRelocationsCsv(program, codeBase, new File(csvDir, "relocations.csv"));
        summary.xrefCount = exportXrefsCsv(program, allFuncs, new File(csvDir, "xrefs.csv"));
        summary.stringCount = exportStringsAndTablesCsv(program, new File(csvDir, "strings_and_tables.csv"));

        // 3. Export complete C decompilation via Ghidra DecompInterface
        monitor.setMessage("Decompiling all VAX procedures to C...");
        int[] decStats = exportDecompiledC(program, allFuncs, codeBase, summary.cFile, monitor, progressOut);
        summary.decompiledOk = decStats[0];
        summary.decompiledFailed = decStats[1];

        return summary;
    }

    private static int exportAsm(Program program, List<Function> funcs, long codeBase,
            File asmFile, TaskMonitor monitor) throws IOException {

        Listing listing = program.getListing();
        Memory mem = program.getMemory();
        SymbolTable symTab = program.getSymbolTable();
        Options props = program.getOptions(Program.PROGRAM_INFO);

        int totalInsns = 0;
        try (PrintWriter out = new PrintWriter(new BufferedWriter(
                new OutputStreamWriter(new FileOutputStream(asmFile), StandardCharsets.UTF_8)))) {

            out.println("; ======================================================================");
            out.println("; DEC VAX Complete Disassembly - Generated by ghidra-vax-ng");
            out.println("; Program:  " + program.getName());
            String mod = props.getString("VMS Module Name", "");
            String lang = props.getString("VMS Language Processor", "");
            String cdate = props.getString("VMS Creation Date", "");
            if (!mod.isEmpty()) {
                out.println("; Module:   " + mod);
            }
            if (!lang.isEmpty()) {
                out.println("; Compiler: " + lang);
            }
            if (!cdate.isEmpty()) {
                out.println("; Date:     " + cdate);
            }
            out.println("; Procedures: " + funcs.size());
            out.println("; ======================================================================");
            out.println();

            for (Function func : funcs) {
                if (monitor.isCancelled()) {
                    break;
                }
                Address codeStart = func.getEntryPoint();
                Address maskAddr = codeStart.subtract(2);
                int mask = 0;
                try {
                    mask = mem.getShort(maskAddr) & 0xffff;
                } catch (Exception ignored) {
                    // ignored
                }

                AddressSetView body = func.getBody();
                long byteSize = body.getNumAddresses() + 2;
                int insnCount = 0;
                InstructionIterator cntIt = listing.getInstructions(body, true);
                while (cntIt.hasNext()) {
                    cntIt.next();
                    insnCount++;
                }
                totalInsns += insnCount;

                long psectOff = maskAddr.getOffset() - codeBase;
                out.println("; ============================================================");
                out.printf("; %s  va=0x%08x  offset=0x%05x  mask=0x%04x [%s]  size=%d  insns=%d%n",
                    func.getName(), maskAddr.getOffset(), psectOff, mask,
                    VmsObjParser.decodeEntryMask(mask), byteSize, insnCount);
                out.println("; ============================================================");

                InstructionIterator it = listing.getInstructions(body, true);
                while (it.hasNext()) {
                    if (monitor.isCancelled()) {
                        break;
                    }
                    Instruction insn = it.next();
                    Address addr = insn.getAddress();
                    long off = addr.getOffset() - codeBase;

                    // Format operand string with resolved symbol names where available
                    String mnem = insn.getMnemonicString();
                    StringBuilder ops = new StringBuilder();
                    for (int i = 0; i < insn.getNumOperands(); i++) {
                        if (i > 0) {
                            ops.append(", ");
                        }
                        String rep = formatOperand(insn, i, mem, symTab);
                        ops.append(rep);
                    }

                    String comment = insn.getComment(CommentType.EOL);
                    if (comment != null && !comment.isEmpty()) {
                        out.printf("  %05x: %-8s %-38s ; %s%n", off, mnem, ops.toString(), comment);
                    } else {
                        out.printf("  %05x: %-8s %s%n", off, mnem, ops.toString());
                    }

                    // If CASEB/CASEW/CASEL, print inline .case[i] table entries right underneath!
                    if ("CASEB".equals(mnem) || "CASEW".equals(mnem) || "CASEL".equals(mnem)) {
                        Address tbl = addr.add(insn.getLength());
                        int idx = 0;
                        while (true) {
                            Data d = listing.getDataAt(tbl.add(idx * 2L));
                            if (d == null) {
                                break;
                            }
                            String c = listing.getComment(CommentType.EOL, d.getAddress());
                            if (c == null || !c.startsWith(".case[")) {
                                break;
                            }
                            out.printf("           %s%n", c);
                            idx++;
                        }
                    }
                }
                out.println();
            }
        }
        return totalInsns;
    }

    private static String formatOperand(Instruction insn, int opIdx, Memory mem, SymbolTable symTab) {
        String rep = insn.getDefaultOperandRepresentation(opIdx);
        Reference[] refs = insn.getOperandReferences(opIdx);
        if (refs != null && refs.length > 0) {
            Address to = refs[0].getToAddress();
            Symbol sym = symTab.getPrimarySymbol(to);
            if (sym != null && !sym.isDynamic()) {
                return sym.getName().replace("_entry", "");
            }
            MemoryBlock blk = mem.getBlock(to);
            if (blk != null && "$LOCAL".equals(blk.getName())) {
                long off = to.getOffset() - blk.getStart().getOffset();
                if (rep.contains("[")) {
                    int bIdx = rep.indexOf('[');
                    return String.format("$LOCAL+0x%x%s", off, rep.substring(bIdx));
                }
                return String.format("$LOCAL+0x%x", off);
            }
        }
        return rep;
    }

    private static int[] exportDecompiledC(Program program, List<Function> funcs, long codeBase,
            File cFile, TaskMonitor monitor, PrintWriter progressOut) throws IOException {

        DecompInterface decomp = new DecompInterface();
        DecompileOptions opts = new DecompileOptions();
        decomp.setOptions(opts);
        decomp.toggleCCode(true);
        decomp.toggleSyntaxTree(false);
        decomp.setSimplificationStyle("decompile");
        decomp.openProgram(program);

        int ok = 0;
        int failed = 0;
        Memory mem = program.getMemory();

        try (PrintWriter out = new PrintWriter(new BufferedWriter(
                new OutputStreamWriter(new FileOutputStream(cFile), StandardCharsets.UTF_8)))) {

            out.println("/*");
            out.println(" * DEC VAX Complete C Decompilation - Generated by ghidra-vax-ng");
            out.println(" * Program:    " + program.getName());
            out.println(" * Procedures: " + funcs.size());
            out.println(" */");
            out.println();
            out.println("#include <stdint.h>");
            out.println("#include <stdbool.h>");
            out.println();

            // Emit forward prototypes for external VMS symbols
            MemoryBlock extBlk = mem.getBlock("EXTERNAL");
            if (extBlk != null) {
                out.println("/* External VAX/VMS RTL & System Services */");
                FunctionIterator efi = program.getFunctionManager().getFunctions(
                    new AddressSet(extBlk.getStart(), extBlk.getEnd()), true);
                while (efi.hasNext()) {
                    Function ef = efi.next();
                    out.printf("extern int %s();%n", ef.getName().replace('$', '_'));
                }
                out.println();
            }

            int idx = 0;
            for (Function func : funcs) {
                if (monitor.isCancelled()) {
                    break;
                }
                idx++;
                Address codeStart = func.getEntryPoint();
                Address maskAddr = codeStart.subtract(2);
                int mask = 0;
                try { mask = mem.getShort(maskAddr) & 0xffff; } catch (Exception ignored) {}

                out.println("/* ======================================================================");
                out.printf(" * %s (VA 0x%08x, offset 0x%05x, entry mask 0x%04x [%s])%n",
                    func.getName(), maskAddr.getOffset(), maskAddr.getOffset() - codeBase,
                    mask, VmsObjParser.decodeEntryMask(mask));
                out.println(" * ====================================================================== */");

                DecompileResults res = decomp.decompileFunction(func, 30, monitor);
                if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
                    out.println(res.getDecompiledFunction().getC());
                    ok++;
                } else {
                    String err = (res != null) ? res.getErrorMessage() : "unknown error";
                    out.printf("/* Decompilation failed for %s: %s */%n%n", func.getName(), err);
                    failed++;
                }

                if (progressOut != null && (idx % 50 == 0 || idx == funcs.size())) {
                    progressOut.printf("[VAX Export] Decompiled %d/%d procedures (%d ok, %d failed)%n",
                        idx, funcs.size(), ok, failed);
                    progressOut.flush();
                }
            }
        } finally {
            decomp.dispose();
        }
        return new int[] { ok, failed };
    }

    private static void exportPsectsCsv(Program program, File csvFile) throws IOException {
        try (PrintWriter out = new PrintWriter(new BufferedWriter(
                new OutputStreamWriter(new FileOutputStream(csvFile), StandardCharsets.UTF_8)))) {
            out.println("index,name,start_va,end_va,size_bytes,read,write,execute,comment");
            MemoryBlock[] blocks = program.getMemory().getBlocks();
            for (int i = 0; i < blocks.length; i++) {
                MemoryBlock b = blocks[i];
                out.printf("%d,%s,0x%08x,0x%08x,%d,%b,%b,%b,%s%n",
                    i, csv(b.getName()), b.getStart().getOffset(), b.getEnd().getOffset(),
                    b.getSize(), b.isRead(), b.isWrite(), b.isExecute(),
                    csv(b.getComment() != null ? b.getComment() : ""));
            }
        }
    }

    private static void exportProceduresCsv(Program program, List<Function> funcs, long codeBase,
            File csvFile) throws IOException {
        Listing listing = program.getListing();
        Memory mem = program.getMemory();
        try (PrintWriter out = new PrintWriter(new BufferedWriter(
                new OutputStreamWriter(new FileOutputStream(csvFile), StandardCharsets.UTF_8)))) {
            out.println("name,entry_mask_va,code_va,psect_offset,entry_mask_hex,saved_registers,byte_size,insn_count,caller_count,callee_count");
            for (Function f : funcs) {
                Address codeStart = f.getEntryPoint();
                Address maskAddr = codeStart.subtract(2);
                int mask = 0;
                try { mask = mem.getShort(maskAddr) & 0xffff; } catch (Exception ignored) {}
                int insns = 0;
                InstructionIterator it = listing.getInstructions(f.getBody(), true);
                while (it.hasNext()) { it.next(); insns++; }
                int callers = f.getCallingFunctions(TaskMonitor.DUMMY).size();
                int callees = f.getCalledFunctions(TaskMonitor.DUMMY).size();
                out.printf("%s,0x%08x,0x%08x,0x%05x,0x%04x,%s,%d,%d,%d,%d%n",
                    csv(f.getName()), maskAddr.getOffset(), codeStart.getOffset(),
                    maskAddr.getOffset() - codeBase, mask,
                    csv(VmsObjParser.decodeEntryMask(mask)),
                    f.getBody().getNumAddresses() + 2, insns, callers, callees);
            }
        }
    }

    private static int exportSymbolsCsv(Program program, File csvFile) throws IOException {
        Memory mem = program.getMemory();
        int count = 0;
        try (PrintWriter out = new PrintWriter(new BufferedWriter(
                new OutputStreamWriter(new FileOutputStream(csvFile), StandardCharsets.UTF_8)))) {
            out.println("name,address,block,psect_offset,symbol_type,source");
            SymbolIterator it = program.getSymbolTable().getAllSymbols(true);
            while (it.hasNext()) {
                Symbol s = it.next();
                if (s.isDynamic()) {
                    continue;
                }
                Address a = s.getAddress();
                MemoryBlock b = mem.getBlock(a);
                String bname = (b != null) ? b.getName() : "";
                long off = (b != null) ? (a.getOffset() - b.getStart().getOffset()) : a.getOffset();
                out.printf("%s,0x%08x,%s,0x%x,%s,%s%n",
                    csv(s.getName()), a.getOffset(), csv(bname), off,
                    csv(s.getSymbolType().toString()), csv(s.getSource().toString()));
                count++;
            }
        }
        return count;
    }

    private static int exportRelocationsCsv(Program program, long codeBase, File csvFile) throws IOException {
        int count = 0;
        try (PrintWriter out = new PrintWriter(new BufferedWriter(
                new OutputStreamWriter(new FileOutputStream(csvFile), StandardCharsets.UTF_8)))) {
            out.println("address,psect_offset,tir_type,target_va,target_symbol");
            Iterator<Relocation> it = program.getRelocationTable().getRelocations();
            while (it.hasNext()) {
                Relocation r = it.next();
                Address a = r.getAddress();
                long[] vals = r.getValues();
                long targetVa = (vals != null && vals.length > 0) ? vals[0] : 0L;
                out.printf("0x%08x,0x%05x,0x%02x,0x%08x,%s%n",
                    a.getOffset(), a.getOffset() - codeBase, r.getType(), targetVa,
                    csv(r.getSymbolName() != null ? r.getSymbolName() : ""));
                count++;
            }
        }
        return count;
    }

    private static int exportXrefsCsv(Program program, List<Function> funcs, File csvFile) throws IOException {
        Listing listing = program.getListing();
        ReferenceManager refMgr = program.getReferenceManager();
        FunctionManager funcMgr = program.getFunctionManager();
        SymbolTable symTab = program.getSymbolTable();
        int count = 0;
        try (PrintWriter out = new PrintWriter(new BufferedWriter(
                new OutputStreamWriter(new FileOutputStream(csvFile), StandardCharsets.UTF_8)))) {
            out.println("caller_func,call_site_va,mnemonic,callee_name,callee_va");
            for (Function f : funcs) {
                InstructionIterator it = listing.getInstructions(f.getBody(), true);
                while (it.hasNext()) {
                    Instruction insn = it.next();
                    String m = insn.getMnemonicString();
                    if (!"CALLS".equals(m) && !"CALLG".equals(m) && !"JSB".equals(m)
                            && !"BSBB".equals(m) && !"BSBW".equals(m)) {
                        continue;
                    }
                    for (Reference ref : refMgr.getReferencesFrom(insn.getAddress())) {
                        if (ref.getReferenceType().isCall()) {
                            Address to = ref.getToAddress();
                            Function callee = funcMgr.getFunctionAt(to);
                            String cname;
                            if (callee != null) {
                                cname = callee.getName();
                            } else {
                                Symbol s = symTab.getPrimarySymbol(to);
                                cname = (s != null) ? s.getName() : String.format("0x%08x", to.getOffset());
                            }
                            out.printf("%s,0x%08x,%s,%s,0x%08x%n",
                                csv(f.getName()), insn.getAddress().getOffset(), m,
                                csv(cname), to.getOffset());
                            count++;
                        }
                    }
                }
            }
        }
        return count;
    }

    private static int exportStringsAndTablesCsv(Program program, File csvFile) throws IOException {
        Memory mem = program.getMemory();
        int count = 0;
        try (PrintWriter out = new PrintWriter(new BufferedWriter(
                new OutputStreamWriter(new FileOutputStream(csvFile), StandardCharsets.UTF_8)))) {
            out.println("block,psect_offset,address,length,kind,text");
            for (MemoryBlock blk : mem.getBlocks()) {
                if ("EXTERNAL".equals(blk.getName()) || !blk.isInitialized()) {
                    continue;
                }
                int sz = (int) Math.min(blk.getSize(), 16 * 1024 * 1024);
                byte[] buf = new byte[sz];
                try {
                    blk.getBytes(blk.getStart(), buf);
                } catch (Exception e) {
                    continue;
                }
                int i = 0;
                while (i < buf.length) {
                    if (isPrintable(buf[i])) {
                        int start = i;
                        while (i < buf.length && isPrintable(buf[i])) {
                            i++;
                        }
                        int len = i - start;
                        if (len >= 4) {
                            String txt = new String(buf, start, Math.min(len, 120), StandardCharsets.US_ASCII);
                            long va = blk.getStart().getOffset() + start;
                            String kind = (blk.isExecute() && start < 0x6ae0) ? "STATIC_DATA_STRING"
                                : blk.isExecute() ? "CODE_EMBEDDED_STRING" : "LOCAL_DATA_STRING";
                            out.printf("%s,0x%05x,0x%08x,%d,%s,%s%n",
                                csv(blk.getName()), start, va, len, kind, csv(txt));
                            count++;
                        }
                    } else {
                        i++;
                    }
                }
            }
        }
        return count;
    }

    private static boolean isPrintable(byte b) {
        int c = b & 0xff;
        return c >= 0x20 && c <= 0x7e;
    }

    private static String csv(String s) {
        if (s == null) {
            return "";
        }
        if (s.contains(",") || s.contains("\"") || s.contains("\n") || s.contains("\r")) {
            return "\"" + s.replace("\"", "\"\"") + "\"";
        }
        return s;
    }
}
