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
// Export complete DEC VAX disassembly (.asm), C decompilation (.c), and CSV tables.
//@category VAX
//@author atsb

import java.io.File;
import java.io.PrintWriter;

import ghidra.app.script.GhidraScript;
import ghidravax.VaxCompleteExporter;

public class ExportVaxComplete extends GhidraScript {

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        File outDir;
        if (args != null && args.length >= 1 && !args[0].isEmpty()) {
            outDir = new File(args[0]);
        } else if (isRunningHeadless()) {
            outDir = new File("vax_export");
        } else {
            outDir = askDirectory("Select Output Directory for VAX Export (.asm, .c, .csv)", "Export");
        }

        String baseName = currentProgram.getName().replaceAll("\\.[^.]+$", "");
        println("Exporting VAX analysis bundle for " + currentProgram.getName() + " to " + outDir.getAbsolutePath());

        VaxCompleteExporter.ExportSummary s = VaxCompleteExporter.exportAll(
            currentProgram, outDir, baseName, monitor, new PrintWriter(System.out, true));

        println("=== VAX Export Complete ===");
        println("  Procedures:   " + s.procedureCount);
        println("  Instructions: " + s.instructionCount);
        println("  Decompiled C: " + s.decompiledOk + " ok, " + s.decompiledFailed + " failed -> " + s.cFile.getAbsolutePath());
        println("  Disassembly:  " + s.asmFile.getAbsolutePath());
        println("  CSV Tables:   " + s.csvDir.getAbsolutePath()
            + " (symbols=" + s.symbolCount + ", relocs=" + s.relocationCount
            + ", xrefs=" + s.xrefCount + ", strings=" + s.stringCount + ")");
    }
}
