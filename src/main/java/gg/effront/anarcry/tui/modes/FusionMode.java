package gg.effront.anarcry.tui.modes;

import com.googlecode.lanterna.TerminalSize;
import com.googlecode.lanterna.TextColor;
import com.googlecode.lanterna.gui2.ActionListBox;
import com.googlecode.lanterna.gui2.BorderLayout;
import com.googlecode.lanterna.gui2.Borders;
import com.googlecode.lanterna.gui2.Button;
import com.googlecode.lanterna.gui2.Component;
import com.googlecode.lanterna.gui2.Direction;
import com.googlecode.lanterna.gui2.Label;
import com.googlecode.lanterna.gui2.LinearLayout;
import com.googlecode.lanterna.gui2.Panel;
import gg.effront.anarcry.model.Finding;
import gg.effront.anarcry.model.Severity;
import gg.effront.anarcry.report.FusionExporter;
import gg.effront.anarcry.report.FusionReport;
import gg.effront.anarcry.report.ReportEngine;

import java.io.IOException;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Set;
import java.util.function.Consumer;
import java.util.stream.Collectors;

/**
 * TUI Fusion Mode -- interleaved view of AnarCry and ARTEX findings with attack
 * chain display and export support.
 *
 * <p>
 * Layout:
 * </p>
 * <ul>
 * <li>TOP: Summary labels (AC=X ARTEX=Y Total=Z Chains=N)</li>
 * <li>CENTER: ActionListBox -- interleaved findings sorted by severity, tagged
 * [AC] or [AX]</li>
 * <li>BOTTOM: Buttons [C] Attack Chains, [E] Export, [F] Filter</li>
 * </ul>
 */
public class FusionMode {

    private static final DateTimeFormatter FMT = DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss");
    private static final List<Severity> ORDER = List.of(Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW,
            Severity.INFO);

    private List<Finding> localFindings = List.of();
    private List<Finding> remoteFindings = List.of();
    private String targetUrl = "";
    private String filter = "ALL"; // ALL, AC, AX

    private final Label summaryLabel;
    private final ActionListBox findingsList;
    private final Label hintLabel;
    private final Consumer<String> log;

    // Merged list for selection mapping
    private final List<TaggedFinding> displayedFindings = new ArrayList<>();

    private record TaggedFinding(Finding finding, String source) {
    }

    private FusionMode(Consumer<String> log) {
        this.log = log;
        this.summaryLabel = new Label("Fusion: AC=0 ARTEX=0 Total=0 Chains=0");
        this.summaryLabel.setForegroundColor(TextColor.ANSI.CYAN);
        this.findingsList = new ActionListBox();
        this.hintLabel = new Label(buildHint());
    }

    /**
     * Build the Fusion mode component.
     *
     * @param log
     *            callback for log messages
     * @return the Lanterna component
     */
    public static Component build(Consumer<String> log) {
        FusionMode mode = new FusionMode(log);
        return mode.buildComponent();
    }

    /**
     * Build the Fusion mode component with an accessor for later data updates.
     *
     * @param log
     *            callback for log messages
     * @param accessor
     *            receives the FusionMode instance for later setFindings calls
     * @return the Lanterna component
     */
    public static Component build(Consumer<String> log, Consumer<FusionMode> accessor) {
        FusionMode mode = new FusionMode(log);
        accessor.accept(mode);
        return mode.buildComponent();
    }

    private Component buildComponent() {
        var root = new Panel(new BorderLayout());

        // TOP: Summary
        var topPanel = new Panel(new LinearLayout(Direction.VERTICAL));
        topPanel.addComponent(summaryLabel);
        root.addComponent(topPanel, BorderLayout.Location.TOP);

        // CENTER: Findings list
        root.addComponent(findingsList, BorderLayout.Location.CENTER);

        // BOTTOM: Buttons and hint
        var bottomPanel = new Panel(new LinearLayout(Direction.VERTICAL));

        var btnPanel = new Panel(new LinearLayout(Direction.HORIZONTAL));
        btnPanel.addComponent(new Button("[C] Chains", this::showAttackChains));
        btnPanel.addComponent(new Button("[E] Export", this::showExportMenu));
        btnPanel.addComponent(new Button("[F] Filter", this::cycleFilter));
        bottomPanel.addComponent(btnPanel);

        bottomPanel.addComponent(hintLabel);

        root.addComponent(bottomPanel, BorderLayout.Location.BOTTOM);

        return root.withBorder(Borders.singleLine("Fusion View"));
    }

    // -------------------------------------------------------------------------
    // Public data API
    // -------------------------------------------------------------------------

    /**
     * Update findings from both sources and rebuild the display.
     *
     * @param local
     *            AnarCry findings
     * @param remote
     *            ARTEX findings
     */
    public void setFindings(List<Finding> local, List<Finding> remote) {
        this.localFindings = local != null ? local : List.of();
        this.remoteFindings = remote != null ? remote : List.of();
        rebuildDisplay();
    }

    /** Set the target URL for export operations. */
    public void setTargetUrl(String url) {
        this.targetUrl = url != null ? url : "";
    }

    // -------------------------------------------------------------------------
    // Display rebuild
    // -------------------------------------------------------------------------

    private void rebuildDisplay() {
        displayedFindings.clear();
        findingsList.clearItems();

        // Build tagged list
        List<TaggedFinding> all = new ArrayList<>();
        for (Finding f : localFindings) {
            all.add(new TaggedFinding(f, "AC"));
        }
        for (Finding f : remoteFindings) {
            all.add(new TaggedFinding(f, "AX"));
        }

        // Sort by severity (CRITICAL first)
        all.sort(Comparator.comparingInt(tf -> ORDER.indexOf(tf.finding.severity())));

        // Apply filter
        for (TaggedFinding tf : all) {
            if ("ALL".equals(filter) || filter.equals(tf.source)) {
                displayedFindings.add(tf);
            }
        }

        // Populate list
        for (TaggedFinding tf : displayedFindings) {
            Finding f = tf.finding;
            String label = String.format("[%s] [%-8s] %-12s -- %s (CVSS %.1f)", tf.source, f.severity().name(),
                    f.module(), truncate(f.title(), 40), f.cvssScore());
            findingsList.addItem(label, () -> showFindingDetail(tf));
        }

        // Update summary
        int chainCount = countAttackChains();
        summaryLabel.setText(String.format("Fusion: AC=%d  ARTEX=%d  Total=%d  Chains=%d", localFindings.size(),
                remoteFindings.size(), localFindings.size() + remoteFindings.size(), chainCount));
    }

    // -------------------------------------------------------------------------
    // Finding detail
    // -------------------------------------------------------------------------

    private void showFindingDetail(TaggedFinding tf) {
        Finding f = tf.finding;
        StringBuilder sb = new StringBuilder();
        sb.append("Source: ").append("AC".equals(tf.source) ? "AnarCry" : "ARTEX").append("\n");
        sb.append("Module: ").append(f.module()).append("\n");
        sb.append("Endpoint: ").append(f.endpoint()).append("\n");
        sb.append("Severity: ").append(f.severity().name()).append("\n");
        sb.append("CVSS: ").append(String.format("%.1f", f.cvssScore())).append("\n");
        sb.append("CWE: ").append(f.cweId()).append(" -- ").append(safe(f.cweTitle())).append("\n\n");
        sb.append("--- Evidence ---\n").append(safe(f.evidence())).append("\n\n");
        sb.append("--- Impact ---\n").append(safe(f.impact())).append("\n\n");
        sb.append("--- Reproduction ---\n").append(safe(f.reproduction())).append("\n\n");
        sb.append("--- Recommendation ---\n").append(safe(f.recommendation())).append("\n");

        log.accept("[Fusion] Detail: " + f.severity().name() + " " + f.module() + " -- " + f.title());
        log.accept(sb.toString());
    }

    // -------------------------------------------------------------------------
    // Attack chains
    // -------------------------------------------------------------------------

    private void showAttackChains() {
        FusionReport fusion = new FusionReport(localFindings, remoteFindings, targetUrl);
        String json = fusion.generateJson();
        List<String> chains = extractChainsFromJson(json);

        if (chains.isEmpty()) {
            log.accept("[Fusion] No attack chains detected.");
        } else {
            log.accept("[Fusion] Attack chains detected: " + chains.size());
            for (int i = 0; i < chains.size(); i++) {
                log.accept("  " + (i + 1) + ". " + chains.get(i));
            }
        }
    }

    private int countAttackChains() {
        if (localFindings.isEmpty() && remoteFindings.isEmpty()) {
            return 0;
        }
        FusionReport fusion = new FusionReport(localFindings, remoteFindings, targetUrl);
        String json = fusion.generateJson();
        return extractChainsFromJson(json).size();
    }

    // -------------------------------------------------------------------------
    // Filter
    // -------------------------------------------------------------------------

    private void cycleFilter() {
        filter = switch (filter) {
            case "ALL" -> "AC";
            case "AC" -> "AX";
            default -> "ALL";
        };
        hintLabel.setText(buildHint());
        rebuildDisplay();
    }

    private String buildHint() {
        return " [Enter] Detail  [C] Chains  [E] Export  [F] Filter: " + filter;
    }

    // -------------------------------------------------------------------------
    // Export
    // -------------------------------------------------------------------------

    private void showExportMenu() {
        if (localFindings.isEmpty() && remoteFindings.isEmpty()) {
            log.accept("[Fusion] No findings to export.");
            return;
        }

        String timestamp = LocalDateTime.now().format(FMT);
        Path reportsDir = ReportEngine.REPORTS_DIR;

        try {
            Path mdPath = reportsDir.resolve("fusion-report-" + timestamp + ".md");
            FusionExporter.exportMarkdown(localFindings, remoteFindings, targetUrl, mdPath);
            log.accept("[Fusion] Markdown exported: " + mdPath);

            Path jsonPath = reportsDir.resolve("fusion-report-" + timestamp + ".json");
            FusionExporter.exportJson(localFindings, remoteFindings, targetUrl, jsonPath);
            log.accept("[Fusion] JSON exported: " + jsonPath);

            Path sarifPath = reportsDir.resolve("fusion-sarif-" + timestamp + ".sarif.json");
            FusionExporter.exportSarif(localFindings, remoteFindings, targetUrl, sarifPath);
            log.accept("[Fusion] SARIF exported: " + sarifPath);

        } catch (IOException ex) {
            log.accept("[Fusion] Export failed: " + ex.getMessage());
        }
    }

    // -------------------------------------------------------------------------
    // Chain extraction helper (shared with FusionView)
    // -------------------------------------------------------------------------

    private static List<String> extractChainsFromJson(String json) {
        List<String> chains = new ArrayList<>();
        int idx = json.indexOf("\"attackChains\"");
        if (idx < 0) {
            return chains;
        }
        int arrStart = json.indexOf('[', idx);
        int arrEnd = json.indexOf(']', arrStart);
        if (arrStart < 0 || arrEnd < 0) {
            return chains;
        }
        String arrContent = json.substring(arrStart + 1, arrEnd);
        int pos = 0;
        while (pos < arrContent.length()) {
            int qStart = arrContent.indexOf('"', pos);
            if (qStart < 0) {
                break;
            }
            int qEnd = findClosingQuote(arrContent, qStart + 1);
            if (qEnd < 0) {
                break;
            }
            String chain = arrContent.substring(qStart + 1, qEnd).replace("\\\"", "\"").replace("\\n", "\n");
            chains.add(chain);
            pos = qEnd + 1;
        }
        return chains;
    }

    private static int findClosingQuote(String s, int from) {
        for (int i = from; i < s.length(); i++) {
            if (s.charAt(i) == '"' && (i == 0 || s.charAt(i - 1) != '\\')) {
                return i;
            }
        }
        return -1;
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private static String truncate(String s, int max) {
        if (s == null) {
            return "";
        }
        return s.length() <= max ? s : s.substring(0, max - 1) + "...";
    }

    private static String safe(String s) {
        return s != null && !s.isBlank() ? s : "(no data)";
    }
}
