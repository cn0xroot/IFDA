// Headless post-script: exports the just-analyzed program to BinExport v2
// format (see ifda/re/bindiff.py) by calling the BinExport Ghidra
// extension's Exporter class directly -- there is no documented headless
// CLI for BinExport (its README only covers the GUI's right-click
// Export... menu), but Ghidra's Exporter interface is a plain Java API any
// GhidraScript can call once the extension's jar is on the classpath.
//
// Script args: [0] = output .BinExport path.
import ghidra.app.script.GhidraScript;
import ghidra.app.util.exporter.Exporter;
import com.google.security.binexport.BinExportExporter;
import java.io.File;

public class ifda_binexport extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String outPath = getScriptArgs()[0];
        Exporter exporter = new BinExportExporter();
        File outFile = new File(outPath);
        boolean ok = exporter.export(outFile, currentProgram,
            currentProgram.getAddressFactory().getAddressSet(), monitor);
        println("ifda_binexport ok=" + ok);
    }
}
