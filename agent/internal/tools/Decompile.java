// Prints the C code of a program's own functions, or of those named as arguments: main, or an address such as 0x401196.
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import java.util.*;

public class Decompile extends GhidraScript {
    public void run() throws Exception {
        List<String> want = Arrays.asList(getScriptArgs());
        DecompInterface d = new DecompInterface();
        d.openProgram(currentProgram);
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            String at = "0x" + Long.toHexString(f.getEntryPoint().getOffset());
            if (want.isEmpty() ? f.isThunk() || f.getName().startsWith("_") || f.getName().endsWith("_clones") : !want.contains(f.getName()) && !want.contains(at)) continue;
            var c = d.decompileFunction(f, 60, monitor).getDecompiledFunction();
            System.out.println("// " + f.getName() + " @ " + at + (c == null ? ": not decompiled" : c.getC()));
        }
    }
}
