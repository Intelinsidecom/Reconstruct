// Ghidra headless post-script: create functions at exported ELF symbol addresses.
// @category RCR

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;

public class ghidra_create_symbol_functions extends GhidraScript {

    @Override
    public void run() throws Exception {
        FunctionManager fm = currentProgram.getFunctionManager();
        SymbolIterator symbols = currentProgram.getSymbolTable().getAllSymbols(true);

        int created = 0;
        int existed = 0;
        int skipped = 0;

        while (symbols.hasNext() && !monitor.isCancelled()) {
            Symbol symbol = symbols.next();
            Address address = symbol.getAddress();
            if (address == null) {
                skipped++;
                continue;
            }

            MemoryBlock block = currentProgram.getMemory().getBlock(address);
            if (block == null || !block.isExecute()) {
                skipped++;
                continue;
            }

            if (fm.getFunctionAt(address) != null || fm.getFunctionContaining(address) != null) {
                existed++;
                continue;
            }

            try {
                fm.createFunction(symbol.getName(), currentProgram.getGlobalNamespace(),
                                  address, null, SourceType.IMPORTED);
                created++;
            } catch (Exception ignored) {
                skipped++;
            }
        }

        println("SYMBOL_FUNCTIONS created=" + created + " existed=" + existed + " skipped=" + skipped);
    }
}
