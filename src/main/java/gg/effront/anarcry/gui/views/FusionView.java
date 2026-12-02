package gg.effront.anarcry.gui.views;

import gg.effront.anarcry.gui.PrivacyFilter;
import gg.effront.anarcry.model.Finding;
import gg.effront.anarcry.model.Severity;
import gg.effront.anarcry.report.FusionExporter;
import gg.effront.anarcry.report.FusionReport;
import gg.effront.anarcry.report.ReportEngine;

import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Desktop;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridLayout;
import java.io.IOException;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.ListSelectionModel;
import javax.swing.SwingConstants;
import javax.swing.SwingUtilities;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.TableRowSorter;

/**
 * Fusion View -- side-by-side comparison of AnarCry and ARTEX findings with
 * attack chain correlation and combined export.
 *
 * <p>
 * Layout:
 * </p>
 * <ul>
 * <li>NORTH: Summary panel (counts by source, severity distribution,
 * cross-validation)</li>
 * <li>CENTER: Horizontal JSplitPane with AnarCry table (left) and ARTEX table
 * (right), linked selection</li>
 * <li>SOUTH: JTabbedPane -- Attack Chains, Finding Detail, Export</li>
 * </ul>
 */
public class FusionView extends JPanel {

    private static final DateTimeFormatter FMT = DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss");
    private static final List<Severity> ORDER = List.of(Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW,
            Severity.INFO);

    private static final Color COLOR_CRITICAL = new Color(0xF8, 0x51, 0x49);
    private static final Color COLOR_HIGH = new Color(0xD2, 0x99, 0x22);
    private static final Color COLOR_MEDIUM = new Color(0xE3, 0xB3, 0x41);
    private static final Color COLOR_LOW = new Color(0x58, 0xA6, 0xFF);
    private static final Color COLOR_INFO = new Color(0x8B, 0x94, 0x9E);

    // Data
    private List<Finding> localFindings = List.of();
    private List<Finding> remoteFindings = List.of();
    private String targetUrl = "";

    // Summary panel
    private final JLabel totalLabel;
    private final JLabel localCountLabel;
    private final JLabel remoteCountLabel;
    private final JLabel crossValidationLabel;
    private final JPanel severityBarPanel;

    // Tables
    private final FusionTableModel localModel;
    private final FusionTableModel remoteModel;
    private final JTable localTable;
    private final JTable remoteTable;
    private boolean linkingSelection;

    // South pane
    private final JList<String> chainsList;
    private final JTextArea detailArea;
    private final JLabel detailHeader;

    public FusionView() {
        super(new BorderLayout(0, 4));

        // -----------------------------------------------------------------
        // NORTH: Summary
        // -----------------------------------------------------------------
        JPanel summaryPanel = new JPanel(new BorderLayout(8, 4));
        summaryPanel.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(0, 0, 1, 0, new Color(0x44, 0x44, 0x44)),
                BorderFactory.createEmptyBorder(8, 12, 8, 12)));

        JPanel countsPanel = new JPanel(new GridLayout(1, 4, 12, 0));
        totalLabel = makeSummaryLabel("Total: 0");
        localCountLabel = makeSummaryLabel("AnarCry: 0");
        remoteCountLabel = makeSummaryLabel("ARTEX: 0");
        crossValidationLabel = makeSummaryLabel("Cross-validated: 0");
        countsPanel.add(totalLabel);
        countsPanel.add(localCountLabel);
        countsPanel.add(remoteCountLabel);
        countsPanel.add(crossValidationLabel);
        summaryPanel.add(countsPanel, BorderLayout.NORTH);

        severityBarPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 2));
        summaryPanel.add(severityBarPanel, BorderLayout.SOUTH);

        add(summaryPanel, BorderLayout.NORTH);

        // -----------------------------------------------------------------
        // CENTER: Side-by-side tables
        // -----------------------------------------------------------------
        localModel = new FusionTableModel();
        remoteModel = new FusionTableModel();
        localTable = buildFindingsTable(localModel);
        remoteTable = buildFindingsTable(remoteModel);

        JPanel leftPanel = new JPanel(new BorderLayout());
        leftPanel.setBorder(BorderFactory.createTitledBorder("AnarCry Findings"));
        leftPanel.add(new JScrollPane(localTable), BorderLayout.CENTER);

        JPanel rightPanel = new JPanel(new BorderLayout());
        rightPanel.setBorder(BorderFactory.createTitledBorder("ARTEX Findings"));
        rightPanel.add(new JScrollPane(remoteTable), BorderLayout.CENTER);

        JSplitPane tablesSplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, leftPanel, rightPanel);
        tablesSplit.setResizeWeight(0.5);

        // Linked selection: clicking one side highlights related findings on the other
        localTable.getSelectionModel().addListSelectionListener(e -> {
            if (e.getValueIsAdjusting() || linkingSelection) {
                return;
            }
            int viewRow = localTable.getSelectedRow();
            if (viewRow < 0) {
                return;
            }
            int modelRow = localTable.convertRowIndexToModel(viewRow);
            if (modelRow >= 0 && modelRow < localFindings.size()) {
                Finding selected = localFindings.get(modelRow);
                showDetail(selected, "AnarCry");
                highlightRelated(remoteTable, remoteFindings, selected);
            }
        });

        remoteTable.getSelectionModel().addListSelectionListener(e -> {
            if (e.getValueIsAdjusting() || linkingSelection) {
                return;
            }
            int viewRow = remoteTable.getSelectedRow();
            if (viewRow < 0) {
                return;
            }
            int modelRow = remoteTable.convertRowIndexToModel(viewRow);
            if (modelRow >= 0 && modelRow < remoteFindings.size()) {
                Finding selected = remoteFindings.get(modelRow);
                showDetail(selected, "ARTEX");
                highlightRelated(localTable, localFindings, selected);
            }
        });

        // -----------------------------------------------------------------
        // SOUTH: Tabbed pane (Attack Chains, Finding Detail, Export)
        // -----------------------------------------------------------------
        JTabbedPane southTabs = new JTabbedPane();

        // Attack Chains tab
        chainsList = new JList<>();
        chainsList.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        chainsList.addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                // No-op for now -- chain selection is informational
            }
        });
        JPanel chainsPanel = new JPanel(new BorderLayout());
        chainsPanel.setBorder(BorderFactory.createEmptyBorder(4, 8, 4, 8));
        chainsPanel.add(new JScrollPane(chainsList), BorderLayout.CENTER);
        southTabs.addTab("Attack Chains", chainsPanel);

        // Finding Detail tab
        JPanel detailPanel = new JPanel(new BorderLayout(0, 4));
        detailPanel.setBorder(BorderFactory.createEmptyBorder(6, 8, 6, 8));
        detailHeader = new JLabel("Select a finding to view details");
        detailHeader.setFont(detailHeader.getFont().deriveFont(Font.BOLD, 13f));
        detailPanel.add(detailHeader, BorderLayout.NORTH);

        detailArea = new JTextArea();
        detailArea.setEditable(false);
        detailArea.setLineWrap(true);
        detailArea.setWrapStyleWord(true);
        detailArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        detailArea.setBorder(BorderFactory.createEmptyBorder(4, 6, 4, 6));
        detailPanel.add(new JScrollPane(detailArea), BorderLayout.CENTER);
        southTabs.addTab("Finding Detail", detailPanel);

        // Export tab
        JPanel exportPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 12, 8));
        exportPanel.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));

        JButton exportMdBtn = new JButton("Export Fusion Markdown");
        exportMdBtn.addActionListener(e -> doExportMarkdown());
        exportPanel.add(exportMdBtn);

        JButton exportJsonBtn = new JButton("Export Fusion JSON");
        exportJsonBtn.addActionListener(e -> doExportJson());
        exportPanel.add(exportJsonBtn);

        JButton exportSarifBtn = new JButton("Export Combined SARIF");
        exportSarifBtn.addActionListener(e -> doExportSarif());
        exportPanel.add(exportSarifBtn);

        southTabs.addTab("Export", exportPanel);

        JSplitPane mainSplit = new JSplitPane(JSplitPane.VERTICAL_SPLIT, tablesSplit, southTabs);
        mainSplit.setResizeWeight(0.55);

        add(mainSplit, BorderLayout.CENTER);
    }

    // -------------------------------------------------------------------------
    // Public API
    // -------------------------------------------------------------------------

    /**
     * Update the view with new finding lists. Thread-safe.
     *
     * @param local
     *            AnarCry findings
     * @param remote
     *            ARTEX findings
     */
    public void setFindings(List<Finding> local, List<Finding> remote) {
        this.localFindings = sortBySeverity(local);
        this.remoteFindings = sortBySeverity(remote);
        SwingUtilities.invokeLater(this::rebuildAll);
    }

    /** Set the target URL for export operations. */
    public void setTargetUrl(String url) {
        this.targetUrl = url != null ? url : "";
    }

    /** Reset the view to empty state. */
    public void clear() {
        this.localFindings = List.of();
        this.remoteFindings = List.of();
        SwingUtilities.invokeLater(this::rebuildAll);
    }

    /** Return all local findings. */
    public List<Finding> getLocalFindings() {
        return new ArrayList<>(localFindings);
    }

    /** Return all remote findings. */
    public List<Finding> getRemoteFindings() {
        return new ArrayList<>(remoteFindings);
    }

    // -------------------------------------------------------------------------
    // Rebuild UI
    // -------------------------------------------------------------------------

    private void rebuildAll() {
        // Update summary
        int localCount = localFindings.size();
        int remoteCount = remoteFindings.size();
        int total = localCount + remoteCount;

        totalLabel.setText("Total: " + total);
        localCountLabel.setText("AnarCry: " + localCount);
        remoteCountLabel.setText("ARTEX: " + remoteCount);

        Set<String> localModules = localFindings.stream().map(Finding::module).collect(Collectors.toSet());
        Set<String> remoteModules = remoteFindings.stream().map(Finding::module).collect(Collectors.toSet());
        long crossCount = localModules.stream().filter(remoteModules::contains).count();
        crossValidationLabel.setText("Cross-validated: " + crossCount + " modules");

        rebuildSeverityBar();

        // Update tables
        localModel.setFindings(localFindings);
        remoteModel.setFindings(remoteFindings);

        // Update attack chains
        List<Finding> allFindings = new ArrayList<>(localFindings);
        allFindings.addAll(remoteFindings);
        FusionReport fusion = new FusionReport(localFindings, remoteFindings, targetUrl);
        // Extract chain descriptions from the JSON output
        String json = fusion.generateJson();
        List<String> chains = extractChainsFromJson(json);
        chainsList.setListData(chains.toArray(new String[0]));

        // Clear detail
        detailHeader.setText("Select a finding to view details");
        detailHeader.setForeground(null);
        detailArea.setText("");
    }

    private void rebuildSeverityBar() {
        severityBarPanel.removeAll();

        List<Finding> all = new ArrayList<>(localFindings);
        all.addAll(remoteFindings);

        for (Severity s : ORDER) {
            long localC = localFindings.stream().filter(f -> f.severity() == s).count();
            long remoteC = remoteFindings.stream().filter(f -> f.severity() == s).count();
            long total = localC + remoteC;
            if (total > 0) {
                JLabel label = new JLabel(s.name() + ": " + localC + "/" + remoteC + " (" + total + ")");
                label.setForeground(colorFor(s));
                label.setFont(label.getFont().deriveFont(Font.BOLD, 11f));
                label.setBorder(BorderFactory.createEmptyBorder(0, 4, 0, 4));
                severityBarPanel.add(label);
            }
        }

        severityBarPanel.revalidate();
        severityBarPanel.repaint();
    }

    // -------------------------------------------------------------------------
    // Selection linking
    // -------------------------------------------------------------------------

    private void highlightRelated(JTable otherTable, List<Finding> otherFindings, Finding selected) {
        linkingSelection = true;
        try {
            otherTable.clearSelection();
            String endpoint = selected.endpoint();
            String module = selected.module();
            for (int i = 0; i < otherFindings.size(); i++) {
                Finding f = otherFindings.get(i);
                if (f.endpoint().equals(endpoint) || f.module().equals(module)) {
                    int viewRow = otherTable.convertRowIndexToView(i);
                    if (viewRow >= 0) {
                        otherTable.addRowSelectionInterval(viewRow, viewRow);
                    }
                }
            }
        } finally {
            linkingSelection = false;
        }
    }

    // -------------------------------------------------------------------------
    // Finding detail
    // -------------------------------------------------------------------------

    private void showDetail(Finding f, String source) {
        if (f == null) {
            detailHeader.setText("Select a finding to view details");
            detailHeader.setForeground(null);
            detailArea.setText("");
            return;
        }

        detailHeader.setText("[" + source + "] " + f.severity().name() + " -- " + safe(f.title()));
        detailHeader.setForeground(colorFor(f.severity()));

        StringBuilder sb = new StringBuilder();
        sb.append("Source: ").append(source).append("\n");
        sb.append("Module: ").append(f.module()).append("\n");
        sb.append("Endpoint: ").append(PrivacyFilter.apply(f.endpoint())).append("\n");
        sb.append("Severity: ").append(f.severity().name()).append("\n");
        sb.append("CVSS: ").append(String.format("%.1f", f.cvssScore()));
        sb.append(" (").append(safe(f.cvssVector())).append(")\n");
        sb.append("CWE: ").append(f.cweId()).append(" -- ").append(safe(f.cweTitle())).append("\n");
        sb.append("\n--- Evidence ---\n").append(safe(PrivacyFilter.apply(f.evidence()))).append("\n");
        sb.append("\n--- Impact ---\n").append(safe(PrivacyFilter.apply(f.impact()))).append("\n");
        sb.append("\n--- Reproduction ---\n").append(safe(PrivacyFilter.apply(f.reproduction()))).append("\n");
        sb.append("\n--- Recommendation ---\n").append(safe(PrivacyFilter.apply(f.recommendation()))).append("\n");

        detailArea.setText(sb.toString());
        detailArea.setCaretPosition(0);
    }

    // -------------------------------------------------------------------------
    // Export actions
    // -------------------------------------------------------------------------

    private void doExportMarkdown() {
        if (localFindings.isEmpty() && remoteFindings.isEmpty()) {
            showWarning("No findings to export.");
            return;
        }
        try {
            String timestamp = LocalDateTime.now().format(FMT);
            Path output = ReportEngine.REPORTS_DIR.resolve("fusion-report-" + timestamp + ".md");
            FusionExporter.exportMarkdown(localFindings, remoteFindings, targetUrl, output);
            showExportSuccess(output.toString());
        } catch (IOException ex) {
            showError("Export failed: " + ex.getMessage());
        }
    }

    private void doExportJson() {
        if (localFindings.isEmpty() && remoteFindings.isEmpty()) {
            showWarning("No findings to export.");
            return;
        }
        try {
            String timestamp = LocalDateTime.now().format(FMT);
            Path output = ReportEngine.REPORTS_DIR.resolve("fusion-report-" + timestamp + ".json");
            FusionExporter.exportJson(localFindings, remoteFindings, targetUrl, output);
            showExportSuccess(output.toString());
        } catch (IOException ex) {
            showError("Export failed: " + ex.getMessage());
        }
    }

    private void doExportSarif() {
        if (localFindings.isEmpty() && remoteFindings.isEmpty()) {
            showWarning("No findings to export.");
            return;
        }
        try {
            String timestamp = LocalDateTime.now().format(FMT);
            Path output = ReportEngine.REPORTS_DIR.resolve("fusion-sarif-" + timestamp + ".sarif.json");
            FusionExporter.exportSarif(localFindings, remoteFindings, targetUrl, output);
            showExportSuccess(output.toString());
        } catch (IOException ex) {
            showError("Export failed: " + ex.getMessage());
        }
    }

    private void showExportSuccess(String filePath) {
        int choice = JOptionPane.showOptionDialog(this, "Report exported to:\n" + filePath, "Export Successful",
                JOptionPane.DEFAULT_OPTION, JOptionPane.INFORMATION_MESSAGE, null, new Object[]{"Open Folder", "OK"},
                "OK");
        if (choice == 0) {
            try {
                Desktop.getDesktop().open(Path.of(filePath).getParent().toFile());
            } catch (Exception ignored) {
                // fall back silently
            }
        }
    }

    private void showWarning(String message) {
        JOptionPane.showMessageDialog(this, message, "Fusion Export", JOptionPane.WARNING_MESSAGE);
    }

    private void showError(String message) {
        JOptionPane.showMessageDialog(this, message, "Export Error", JOptionPane.ERROR_MESSAGE);
    }

    // -------------------------------------------------------------------------
    // Attack chain extraction
    // -------------------------------------------------------------------------

    /**
     * Extracts attack chain descriptions from the FusionReport JSON output. Uses a
     * simple parse since the chains are a JSON string array.
     */
    private static List<String> extractChainsFromJson(String json) {
        List<String> chains = new ArrayList<>();
        // Find the "attackChains" array and extract string entries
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
        // Split by quoted strings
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
    // Table infrastructure
    // -------------------------------------------------------------------------

    private JTable buildFindingsTable(FusionTableModel model) {
        JTable table = new JTable(model);
        table.setRowSorter(new TableRowSorter<>(model));
        table.setFillsViewportHeight(true);
        table.setAutoResizeMode(JTable.AUTO_RESIZE_LAST_COLUMN);
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);

        // Severity column renderer
        table.getColumnModel().getColumn(0).setCellRenderer(new SeverityCellRenderer());

        // CVSS column right-aligned
        DefaultTableCellRenderer rightRenderer = new DefaultTableCellRenderer();
        rightRenderer.setHorizontalAlignment(SwingConstants.RIGHT);
        table.getColumnModel().getColumn(4).setCellRenderer(rightRenderer);

        // Preferred widths
        table.getColumnModel().getColumn(0).setPreferredWidth(75);
        table.getColumnModel().getColumn(1).setPreferredWidth(80);
        table.getColumnModel().getColumn(2).setPreferredWidth(180);
        table.getColumnModel().getColumn(3).setPreferredWidth(250);
        table.getColumnModel().getColumn(4).setPreferredWidth(55);

        return table;
    }

    // -------------------------------------------------------------------------
    // Table model
    // -------------------------------------------------------------------------

    private static final String[] COLUMNS = {"Severity", "Module", "Endpoint", "Title", "CVSS"};

    private static class FusionTableModel extends AbstractTableModel {

        private List<Finding> findings = List.of();

        void setFindings(List<Finding> findings) {
            this.findings = findings;
            fireTableDataChanged();
        }

        @Override
        public int getRowCount() {
            return findings.size();
        }

        @Override
        public int getColumnCount() {
            return COLUMNS.length;
        }

        @Override
        public String getColumnName(int column) {
            return COLUMNS[column];
        }

        @Override
        public Class<?> getColumnClass(int columnIndex) {
            return switch (columnIndex) {
                case 0 -> Severity.class;
                case 4 -> Double.class;
                default -> String.class;
            };
        }

        @Override
        public Object getValueAt(int rowIndex, int columnIndex) {
            Finding f = findings.get(rowIndex);
            return switch (columnIndex) {
                case 0 -> f.severity();
                case 1 -> f.module();
                case 2 -> PrivacyFilter.apply(f.endpoint());
                case 3 -> f.title();
                case 4 -> f.cvssScore();
                default -> "";
            };
        }
    }

    // -------------------------------------------------------------------------
    // Cell renderer
    // -------------------------------------------------------------------------

    private static class SeverityCellRenderer extends DefaultTableCellRenderer {

        @Override
        public Component getTableCellRendererComponent(JTable tbl, Object value, boolean isSelected, boolean hasFocus,
                int row, int column) {
            JLabel label = (JLabel) super.getTableCellRendererComponent(tbl, value, isSelected, hasFocus, row, column);
            if (value instanceof Severity sev) {
                label.setText(sev.name());
                if (!isSelected) {
                    label.setForeground(colorFor(sev));
                }
            }
            return label;
        }
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private static JLabel makeSummaryLabel(String text) {
        JLabel label = new JLabel(text);
        label.setFont(label.getFont().deriveFont(Font.BOLD, 13f));
        label.setHorizontalAlignment(SwingConstants.CENTER);
        return label;
    }

    private static List<Finding> sortBySeverity(List<Finding> findings) {
        return findings.stream().sorted(Comparator.comparingInt(f -> ORDER.indexOf(f.severity()))).toList();
    }

    private static Color colorFor(Severity sev) {
        return switch (sev) {
            case CRITICAL -> COLOR_CRITICAL;
            case HIGH -> COLOR_HIGH;
            case MEDIUM -> COLOR_MEDIUM;
            case LOW -> COLOR_LOW;
            case INFO -> COLOR_INFO;
        };
    }

    private static String safe(String s) {
        return s != null && !s.isBlank() ? s : "(no data)";
    }
}
