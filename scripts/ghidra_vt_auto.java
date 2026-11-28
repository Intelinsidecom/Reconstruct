/* ###
 * IP: GHIDRA
 */
// Headless Auto Version Tracking: current program is destination.
// @category RCR
// @args sessionFolder sessionName sourceProgramPath [outputMatchesFile]

import java.io.BufferedWriter;
import java.io.FileWriter;
import java.util.Collection;
import java.util.List;

import ghidra.app.script.GhidraScript;
import ghidra.feature.vt.api.db.VTSessionDB;
import ghidra.feature.vt.api.main.*;
import ghidra.feature.vt.api.util.VTOptions;
import ghidra.feature.vt.gui.actions.AutoVersionTrackingTask;
import ghidra.feature.vt.gui.util.VTOptionDefines;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.DomainFolder;
import ghidra.framework.options.ToolOptions;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskLauncher;

public class ghidra_vt_auto extends GhidraScript {

    private Program sourceProgram;
    private VTSession session;

    @Override
    public void cleanup(boolean success) {
        if (sourceProgram != null) sourceProgram.release(this);
        if (session != null) session.release(this);
        super.cleanup(success);
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 3) {
            throw new IllegalArgumentException(
                "usage: -postScript ghidra_vt_auto.java <sessionFolder> <sessionName> <sourceProgramPath> [matchesOutFile]");
        }
        String sessionFolderPath = args[0];
        String sessionName = args[1];
        String sourcePath = args[2];
        String matchesOut = args.length >= 4 ? args[3] : null;

        if (currentProgram == null) throw new IllegalStateException("No current destination program");
        Program destinationProgram = currentProgram;
        println("VT dest: " + destinationProgram.getName());
        println("VT source path: " + sourcePath);

        DomainFolder folder = getProjectRootFolder();
        if (sessionFolderPath != null && !sessionFolderPath.equals("/") && !sessionFolderPath.isEmpty()) {
            folder = getOrCreateFolder(folder, sessionFolderPath);
        }

        DomainFile sourceDF = resolveDomainFile(sourcePath);
        if (sourceDF == null) throw new IllegalArgumentException("Source program not found: " + sourcePath);
        sourceProgram = (Program) sourceDF.getDomainObject(this, true, false, monitor);
        println("VT source: " + sourceProgram.getName());

        // End script transaction so VT can lock
        end(true);

        session = new VTSessionDB(sessionName, sourceProgram, destinationProgram, this);
        if (folder.getFile(sessionName) == null) {
            folder.createFile(sessionName, session, monitor);
        }

        ToolOptions vtOptions = createDefaultOptions();
        AutoVersionTrackingTask task = new AutoVersionTrackingTask(session, vtOptions);
        TaskLauncher.launch(task);

        destinationProgram.save("AutoVT " + sessionName, monitor);
        session.save();

        println("VT status: " + task.getStatusMsg());

        if (matchesOut != null) {
            exportMatches(matchesOut);
        }
    }

    private DomainFile resolveDomainFile(String path) {
        String p = path.replace('\\', '/');
        if (!p.startsWith("/")) p = "/" + p;
        return state.getProject().getProjectData().getFile(p);
    }

    private DomainFolder getOrCreateFolder(DomainFolder root, String path) throws Exception {
        String p = path.replace('\\', '/');
        if (p.startsWith("/")) p = p.substring(1);
        if (p.isEmpty()) return root;
        DomainFolder cur = root;
        for (String part : p.split("/")) {
            if (part.isEmpty()) continue;
            DomainFolder next = cur.getFolder(part);
            if (next == null) next = cur.createFolder(part);
            cur = next;
        }
        return cur;
    }

    private ToolOptions createDefaultOptions() {
        ToolOptions toolOptions = new VTOptions("Dummy");
        toolOptions.setBoolean(VTOptionDefines.CREATE_IMPLIED_MATCHES_OPTION, true);
        toolOptions.setBoolean(VTOptionDefines.RUN_EXACT_SYMBOL_OPTION, true);
        toolOptions.setBoolean(VTOptionDefines.RUN_EXACT_DATA_OPTION, true);
        toolOptions.setBoolean(VTOptionDefines.RUN_EXACT_FUNCTION_BYTES_OPTION, true);
        toolOptions.setBoolean(VTOptionDefines.RUN_EXACT_FUNCTION_INST_OPTION, true);
        toolOptions.setBoolean(VTOptionDefines.RUN_DUPE_FUNCTION_OPTION, true);
        toolOptions.setBoolean(VTOptionDefines.RUN_REF_CORRELATORS_OPTION, true);

        toolOptions.setInt(VTOptionDefines.DATA_CORRELATOR_MIN_LEN_OPTION, 5);
        toolOptions.setInt(VTOptionDefines.SYMBOL_CORRELATOR_MIN_LEN_OPTION, 3);
        toolOptions.setInt(VTOptionDefines.FUNCTION_CORRELATOR_MIN_LEN_OPTION, 10);
        toolOptions.setInt(VTOptionDefines.DUPE_FUNCTION_CORRELATOR_MIN_LEN_OPTION, 10);

        toolOptions.setDouble(VTOptionDefines.REF_CORRELATOR_MIN_SCORE_OPTION, 0.95);
        toolOptions.setDouble(VTOptionDefines.REF_CORRELATOR_MIN_CONF_OPTION, 10.0);

        toolOptions.setBoolean(VTOptionDefines.APPLY_IMPLIED_MATCHES_OPTION, true);
        toolOptions.setInt(VTOptionDefines.MIN_VOTES_OPTION, 2);
        toolOptions.setInt(VTOptionDefines.MAX_CONFLICTS_OPTION, 0);
        return toolOptions;
    }

    private void exportMatches(String outPath) throws Exception {
        int count = 0;
        try (BufferedWriter w = new BufferedWriter(new FileWriter(outPath))) {
            w.write("[\n");
            boolean first = true;
            List<VTMatchSet> matchSets = session.getMatchSets();
            for (VTMatchSet ms : matchSets) {
                Collection<VTMatch> matches = ms.getMatches();
                for (VTMatch m : matches) {
                    if (monitor.isCancelled()) break;
                    VTAssociation a = m.getAssociation();
                    if (a == null) continue;
                    String src = a.getSourceAddress() == null ? "" : a.getSourceAddress().toString();
                    String dst = a.getDestinationAddress() == null ? "" : a.getDestinationAddress().toString();
                    String type = a.getType() == null ? "" : a.getType().toString();
                    String status = a.getStatus() == null ? "" : a.getStatus().toString();
                    double sim = 0.0;
                    double conf = 0.0;
                    try { sim = m.getSimilarityScore().getScore(); } catch (Exception ignored) {}
                    try { conf = m.getConfidenceScore().getScore(); } catch (Exception ignored) {}
                    if (!first) w.write(",\n");
                    first = false;
                    w.write(String.format(
                        "  {\"src\":\"%s\",\"dst\":\"%s\",\"type\":\"%s\",\"status\":\"%s\",\"sim\":%.6f,\"conf\":%.6f,\"set\":\"%s\"}",
                        esc(src), esc(dst), esc(type), esc(status), sim, conf, esc(ms.getProgramCorrelatorInfo().getName())));
                    count++;
                }
            }
            w.write("\n]\n");
        }
        println("VT matches exported: " + count + " -> " + outPath);
    }

    private static String esc(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }
}
