// Dump the decompiled C of every function in the program.
//
// The dump is the raw material for matching two binaries that were built
// by different compilers: the instruction shape of a function changes
// completely when the optimiser changes, but the logic behind it does
// not, so the decompiled C is what survives.
//
// The output is one JSON object per line, so it can be streamed into a
// database without holding the whole program in memory.
//
//   @category RCR
// @keybinding
// @menupath
// @toolbar

import java.io.BufferedWriter;
import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.util.Iterator;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;

public class DecompDump extends GhidraScript {

    private static String escape(String text) {
        StringBuilder out = new StringBuilder(text.length() + 16);
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            switch (c) {
                case '"': out.append("\\\""); break;
                case '\\': out.append("\\\\"); break;
                case '\n': out.append("\\n"); break;
                case '\r': out.append("\\r"); break;
                case '\t': out.append("\\t"); break;
                default:
                    if (c < 0x20) {
                        out.append(String.format("\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
            }
        }
        return out.toString();
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) {
            println("usage: DecompDump <output-file>");
            return;
        }
        File output = new File(args[0]);
        File parent = output.getParentFile();
        if (parent != null) {
            parent.mkdirs();
        }

        DecompInterface decompiler = new DecompInterface();
        DecompileOptions options = new DecompileOptions();
        decompiler.setOptions(options);
        decompiler.toggleCCode(true);
        decompiler.toggleSyntaxTree(true);
        decompiler.setSimplificationStyle("decompile");
        if (!decompiler.openProgram(currentProgram)) {
            println("ERROR: decompiler would not open the program");
            return;
        }

        long count = 0;
        long failed = 0;
        try (BufferedWriter writer = new BufferedWriter(
                new OutputStreamWriter(new FileOutputStream(output),
                        StandardCharsets.UTF_8), 1 << 16)) {
            FunctionIterator functions = currentProgram.getFunctionManager()
                    .getFunctions(true);
            while (functions.hasNext()) {
                if (monitor.isCancelled()) {
                    break;
                }
                Function function = functions.next();
                Address entry = function.getEntryPoint();
                // The offset from the image base, which is how rcr addresses
                // functions: a flat 32-bit number, not a virtual address.
                long offset = entry.subtract(currentProgram.getImageBase());
                String code = "";
                int status = 0;
                try {
                    DecompileResults results =
                            decompiler.decompileFunction(function, 60, monitor);
                    if (results != null && results.decompileCompleted()) {
                        code = results.getDecompiledFunction().getC();
                        status = 1;
                    } else {
                        failed++;
                    }
                } catch (Exception exc) {
                    failed++;
                }
                count++;
                writer.write("{\"addr\":\"");
                writer.write(entry.toString());
                writer.write("\",\"off\":");
                writer.write(Long.toString(offset));
                writer.write(",\"size\":");
                writer.write(Integer.toString((int) function.getBody().getNumAddresses()));
                writer.write(",\"ok\":");
                writer.write(Integer.toString(status));
                writer.write(",\"name\":\"");
                writer.write(escape(function.getName()));
                writer.write("\",\"c\":\"");
                writer.write(escape(code));
                writer.write("\"}\n");
                if ((count % 500) == 0) {
                    writer.flush();
                    println("decompiled " + count + " functions");
                }
            }
        } finally {
            decompiler.dispose();
        }
        println("wrote " + count + " functions (" + failed + " failed) to "
                + output.getAbsolutePath());
    }
}
