// Ghidra headless post-script: export decompiled functions in rcr-compatible format.
// @category RCR
// @args output_dir

import java.io.BufferedWriter;
import java.io.File;
import java.io.FileWriter;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.DecompiledFunction;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.task.ConsoleTaskMonitor;

public class ghidra_rcr_export extends GhidraScript {

    private static String sanitize(String name, int maxLen) {
        if (name == null) return "func";
        String n = name.replaceAll("[<>:\"/\\\\|?*\\x00-\\x1f]", "_").trim();
        while (n.endsWith(".")) n = n.substring(0, n.length() - 1);
        if (n.isEmpty()) n = "func";
        if (n.length() > maxLen) n = n.substring(0, maxLen);
        return n;
    }

    private static String demangleName(Function func) {
        String name = func.getName();
        try {
            Symbol sym = func.getSymbol();
            if (sym != null) {
                String dn = sym.getName(true);
                if (dn != null && !dn.isEmpty()) name = dn;
            }
        } catch (Exception ignored) {}
        return name;
    }

    private static String collectAsm(Function func, Listing listing) {
        StringBuilder asm = new StringBuilder();
        try {
            InstructionIterator it = listing.getInstructions(func.getBody(), true);
            int count = 0;
            while (it.hasNext() && count < 4000) {
                Instruction ins = it.next();
                String addr = ins.getAddress().toString();
                String bytes = "";
                try {
                    byte[] b = ins.getBytes();
                    StringBuilder bs = new StringBuilder();
                    for (int i = 0; i < b.length && i < 16; i++) {
                        if (i > 0) bs.append(' ');
                        bs.append(String.format("%02x", b[i] & 0xff));
                    }
                    bytes = bs.toString();
                } catch (Exception ignored) {}
                String mnemonic = ins.toString();
                String comment = "";
                try {
                    String c0 = ins.getComment(CodeUnit.EOL_COMMENT);
                    String c1 = ins.getComment(CodeUnit.PRE_COMMENT);
                    String c2 = ins.getComment(CodeUnit.REPEATABLE_COMMENT);
                    String c = c0 != null ? c0 : (c1 != null ? c1 : c2);
                    if (c != null && !c.isEmpty()) comment = "  ; " + c.replace("\n", " ");
                } catch (Exception ignored) {}
                asm.append(String.format("%-12s %-32s %s%s\n", addr, bytes, mnemonic, comment));
                count++;
            }
            if (it.hasNext()) asm.append("; ... truncated ...\n");
        } catch (Exception e) {
            asm.append("; asm export error: ").append(e).append("\n");
        }
        return asm.toString();
    }

    private void exportFunction(Function func, DecompInterface decomp, String outDir, int[] counters) {
        try {
            String addrStr = func.getEntryPoint().toString();
            String addrHex;
            try {
                long v = Long.parseLong(addrStr.replace("0x", ""), 16);
                addrHex = String.format("%08x", v & 0xFFFFFFFFL);
            } catch (Exception e) {
                addrHex = addrStr.replace("0x", "").toLowerCase();
            }

            String rawName = func.getName();
            String demangled = demangleName(func);

            String cText = "";
            try {
                DecompileResults res = decomp.decompileFunction(func, 60, new ConsoleTaskMonitor());
                if (res != null && res.decompileCompleted()) {
                    DecompiledFunction df = res.getDecompiledFunction();
                    if (df != null) cText = df.getC();
                }
            } catch (Exception ignored) {}
            if (cText == null || cText.isEmpty()) {
                String sig = "";
                try { sig = func.getPrototypeString(true, true); } catch (Exception ignored) {}
                cText = "/* decompilation failed */\n" + sig + ";\n";
            }

            String asmText = collectAsm(func, currentProgram.getListing());

            String className = "";
            try {
                if (func.getParentNamespace() != null && !func.getParentNamespace().isGlobal()) {
                    className = func.getParentNamespace().getName(true);
                }
            } catch (Exception ignored) {}

            File subdir = new File(outDir, "functions");
            if (!className.isEmpty()) subdir = new File(subdir, sanitize(className, 120));
            if (!subdir.exists()) subdir.mkdirs();

            String fileName = sanitize(rawName, 120) + "_" + addrHex + ".cpp";
            File path = new File(subdir, fileName);

            StringBuilder sb = new StringBuilder();
            sb.append("/*\n");
            sb.append(" * Ghidra Decompiled Function\n");
            sb.append(" * ============================================================\n");
            sb.append(" * Address     : ").append(addrHex).append("\n");
            sb.append(" * Raw Name    : ").append(rawName).append("\n");
            sb.append(" * Demangled   : ").append(demangled).append("\n");
            if (!className.isEmpty()) sb.append(" * Class       : ").append(className).append("\n");
            try { sb.append(" * Prototype   : ").append(func.getPrototypeString(true, true)).append("\n"); } catch (Exception ignored) {}
            sb.append(" */\n\n");
            sb.append(cText).append("\n");
            sb.append("\n/*\n * ASM\n * ============================================================\n");
            sb.append(asmText);
            sb.append(" */\n");

            try (BufferedWriter w = new BufferedWriter(new FileWriter(path))) {
                w.write(sb.toString());
            }
            counters[0]++;
        } catch (Exception e) {
            counters[1]++;
            try { println("export error " + func.getEntryPoint() + ": " + e); } catch (Exception ignored) {}
        }
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) throw new Exception("usage: -postScript ghidra_rcr_export.java <output_dir>");
        String outDir = args[0];
        File out = new File(outDir);
        if (!out.exists()) out.mkdirs();

        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);

        FunctionManager fm = currentProgram.getFunctionManager();
        FunctionIterator funcs = fm.getFunctions(true);
        int[] counters = new int[]{0, 0}; // count, errors
        while (funcs.hasNext() && !monitor.isCancelled()) {
            Function func = funcs.next();
            exportFunction(func, decomp, outDir, counters);
            if (counters[0] % 500 == 0 && counters[0] > 0) {
                println("exported " + counters[0] + "...");
            }
        }

        try (BufferedWriter f = new BufferedWriter(new FileWriter(new File(outDir, "_index.txt")))) {
            f.write("exported_functions=" + counters[0] + "\nerrors=" + counters[1] + "\n");
        } catch (Exception ignored) {}

        println("RCR_EXPORT_DONE count=" + counters[0] + " errors=" + counters[1] + " out=" + outDir);
    }
}
