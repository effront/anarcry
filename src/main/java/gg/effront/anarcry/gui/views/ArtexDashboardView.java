package gg.effront.anarcry.gui.views;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import gg.effront.anarcry.artex.ArtexClientApi;
import gg.effront.anarcry.artex.ArtexStatusService;
import gg.effront.anarcry.artex.HealthSnapshot;
import gg.effront.anarcry.artex.SseEvent;
import gg.effront.anarcry.artex.StatusListener;
import gg.effront.anarcry.gui.theme.AnarCryLaf;

import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridLayout;
import java.time.Instant;
import java.time.LocalTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.ListSelectionModel;
import javax.swing.SwingConstants;
import javax.swing.SwingUtilities;
import javax.swing.table.DefaultTableModel;

public class ArtexDashboardView extends JPanel implements StatusListener {

    private static final int MAX_ACTIVITY_ROWS = 500;
    private static final DateTimeFormatter TIME_FMT = DateTimeFormatter.ofPattern("HH:mm:ss");

    private static final Color COLOR_GREEN = new Color(0x2D, 0xA4, 0x4E);
    private static final Color COLOR_YELLOW = new Color(0xE3, 0xB3, 0x41);
    private static final Color COLOR_RED = new Color(0xF8, 0x51, 0x49);
    private static final Color COLOR_BLUE = new Color(0x58, 0xA6, 0xFF);
    private static final Color COLOR_MUTED = new Color(0x8B, 0x94, 0x9E);

    // Status cards
    private final JLabel artexStatusDot;
    private final JLabel artexStatusText;
    private final JLabel artexLatencyLabel;
    private final JLabel artexVersionLabel;

    private final JLabel mcpStatusDot;
    private final JLabel mcpStatusText;
    private final JLabel mcpDetailLabel;

    private final JLabel sseStatusDot;
    private final JLabel sseStatusText;
    private final JLabel sseEventCountLabel;

    private final JPanel mcpCard;
    private JButton sseBtnRef;

    // Tasks table
    private final DefaultTableModel tasksModel;
    private final JTable tasksTable;

    // Activity feed
    private final DefaultTableModel activityModel;
    private final JTable activityTable;
    private int sseEventCount;

    // Task detail (inline)
    private final JLabel taskDetailLine;

    private final java.util.List<JsonObject> taskDataCache = java.util.Collections
            .synchronizedList(new java.util.ArrayList<>());

    private volatile ArtexStatusService statusService;
    private volatile ArtexClientApi artexClient;

    public ArtexDashboardView() {
        super(new BorderLayout(0, 8));
        setBackground(bg());
        setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));

        // -- Status cards (NORTH) ------------------------------------------------
        JPanel cardsPanel = new JPanel(new GridLayout(1, 3, 12, 0));
        cardsPanel.setOpaque(false);

        artexStatusDot = statusDot(COLOR_RED);
        artexStatusText = new JLabel("Offline");
        artexLatencyLabel = new JLabel("--");
        artexVersionLabel = new JLabel("--");
        cardsPanel.add(
                buildStatusCard("ARTEX Server", artexStatusDot, artexStatusText, artexLatencyLabel, artexVersionLabel));

        mcpStatusDot = statusDot(COLOR_MUTED);
        mcpStatusText = new JLabel("Stopped");
        mcpDetailLabel = new JLabel("--");
        mcpCard = buildStatusCard("Local MCP", mcpStatusDot, mcpStatusText, mcpDetailLabel, null);
        mcpCard.setVisible(false);
        cardsPanel.add(mcpCard);

        sseStatusDot = statusDot(COLOR_MUTED);
        sseStatusText = new JLabel("Disconnected");
        sseEventCountLabel = new JLabel("Events: 0");
        cardsPanel.add(buildStatusCard("SSE Feed", sseStatusDot, sseStatusText, sseEventCountLabel, null));

        cardsPanel.setMaximumSize(new Dimension(Integer.MAX_VALUE, 110));
        add(cardsPanel, BorderLayout.NORTH);

        // -- Center: split with tasks list (left) + detail/activity (right) ------
        // Tasks table
        String[] taskCols = {"Name", "Status"};
        tasksModel = new DefaultTableModel(taskCols, 0) {
            @Override
            public boolean isCellEditable(int row, int column) {
                return false;
            }
        };
        tasksTable = new JTable(tasksModel);
        tasksTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        tasksTable.setFillsViewportHeight(true);
        tasksTable.setAutoResizeMode(JTable.AUTO_RESIZE_LAST_COLUMN);
        tasksTable.getColumnModel().getColumn(0).setPreferredWidth(250);
        tasksTable.getColumnModel().getColumn(1).setPreferredWidth(80);
        tasksTable.getColumnModel().getColumn(1).setMaxWidth(100);

        tasksTable.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                showSelectedTaskDetail();
                loadSelectedTaskActivity();
            }
        });

        JScrollPane tasksScroll = new JScrollPane(tasksTable);
        tasksScroll.setBorder(
                BorderFactory.createTitledBorder(BorderFactory.createLineBorder(AnarCryLaf.border()), "Tasks"));

        // Right side: task detail + activity feed
        JPanel rightPanel = new JPanel(new BorderLayout(0, 6));
        rightPanel.setOpaque(false);

        // Task detail (single inline bar)
        taskDetailLine = new JLabel("Select a task");
        taskDetailLine.setFont(taskDetailLine.getFont().deriveFont(Font.BOLD, 14f));
        taskDetailLine.setBorder(BorderFactory.createEmptyBorder(6, 10, 6, 10));
        rightPanel.add(taskDetailLine, BorderLayout.NORTH);

        // Activity feed
        String[] feedCols = {"Timestamp", "Type", "Source", "Detail"};
        activityModel = new DefaultTableModel(feedCols, 0) {
            @Override
            public boolean isCellEditable(int row, int column) {
                return false;
            }
        };
        activityTable = new JTable(activityModel);
        activityTable.setAutoResizeMode(JTable.AUTO_RESIZE_LAST_COLUMN);
        activityTable.getColumnModel().getColumn(0).setPreferredWidth(70);
        activityTable.getColumnModel().getColumn(0).setMaxWidth(90);
        activityTable.getColumnModel().getColumn(1).setPreferredWidth(60);
        activityTable.getColumnModel().getColumn(1).setMaxWidth(80);
        activityTable.getColumnModel().getColumn(2).setPreferredWidth(120);
        activityTable.getColumnModel().getColumn(2).setMaxWidth(180);
        activityTable.setFillsViewportHeight(true);

        JScrollPane feedScroll = new JScrollPane(activityTable);
        feedScroll.setBorder(
                BorderFactory.createTitledBorder(BorderFactory.createLineBorder(AnarCryLaf.border()), "Activity Feed"));
        rightPanel.add(feedScroll, BorderLayout.CENTER);

        JSplitPane splitPane = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, tasksScroll, rightPanel);
        splitPane.setDividerLocation(400);
        splitPane.setResizeWeight(0.35);
        add(splitPane, BorderLayout.CENTER);

        // -- Action buttons (SOUTH) ----------------------------------------------
        JPanel buttonPanel = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 4));
        buttonPanel.setOpaque(false);

        JButton refreshBtn = new JButton("Refresh");
        refreshBtn.addActionListener(e -> {
            refreshHealth();
            refreshTasks();
        });
        buttonPanel.add(refreshBtn);

        JButton sseBtn = new JButton("SSE (auto)");
        sseBtn.setEnabled(false);
        sseBtn.setToolTipText("SSE connects automatically when an ARTEX task is running");
        sseBtn.addActionListener(e -> toggleSse(sseBtn));
        buttonPanel.add(sseBtn);
        this.sseBtnRef = sseBtn;

        JButton clearBtn = new JButton("Clear Feed");
        clearBtn.addActionListener(e -> clearFeed());
        buttonPanel.add(clearBtn);

        add(buttonPanel, BorderLayout.SOUTH);

        AnarCryLaf.addThemeListener(() -> {
            setBackground(bg());
            repaint();
        });
    }

    // -- Public API ---------------------------------------------------------------

    public void setMcpCardVisible(boolean visible) {
        SwingUtilities.invokeLater(() -> mcpCard.setVisible(visible));
    }

    public void setArtexClient(ArtexClientApi client) {
        this.artexClient = client;
        refreshTasks();
    }

    public void setStatusService(ArtexStatusService service) {
        ArtexStatusService old = this.statusService;
        if (old != null) {
            old.removeListener(this);
        }
        this.statusService = service;
        if (service != null) {
            service.addListener(this);
            SwingUtilities.invokeLater(() -> {
                applyHealthSnapshot(service.getLastHealth());
                updateMcpStatus(service.getMcpStatus());
                updateSseStatus(service.isSseConnected());
            });
        }
    }

    public void refreshTasks() {
        ArtexClientApi client = this.artexClient;
        if (client == null) {
            return;
        }
        client.listTasks().thenAccept(response -> SwingUtilities.invokeLater(() -> {
            tasksModel.setRowCount(0);
            taskDataCache.clear();
            JsonArray tasks = response.getAsJsonArray("tasks");
            String activeId = response.has("active") && !response.get("active").isJsonNull()
                    ? response.get("active").getAsString()
                    : "";
            if (tasks == null) {
                return;
            }
            for (JsonElement elem : tasks) {
                JsonObject t = elem.getAsJsonObject();
                taskDataCache.add(t);
                String name = str(t, "name");
                String status = str(t, "status");
                if (str(t, "id").equals(activeId)) {
                    status = status + " *";
                }
                tasksModel.addRow(new Object[]{name, status});
            }
            if (tasksModel.getRowCount() > 0) {
                tasksTable.setRowSelectionInterval(0, 0);
            }
        })).exceptionally(ex -> null);
    }

    // -- StatusListener implementation --------------------------------------------

    @Override
    public void onHealthUpdate(HealthSnapshot snapshot) {
        SwingUtilities.invokeLater(() -> applyHealthSnapshot(snapshot));
    }

    @Override
    public void onSseEvent(SseEvent event) {
        SwingUtilities.invokeLater(() -> {
            addActivityRow(event);
            sseEventCount++;
            sseEventCountLabel.setText("Events: " + sseEventCount);
        });
    }

    @Override
    public void onMcpEvent(String description) {
        SwingUtilities.invokeLater(() -> {
            addActivityRow("mcp", "MCP", description);
            ArtexStatusService svc = statusService;
            if (svc != null) {
                updateMcpStatus(svc.getMcpStatus());
            }
        });
    }

    // -- Internal updates ---------------------------------------------------------

    private void applyHealthSnapshot(HealthSnapshot snap) {
        if (snap.reachable()) {
            artexStatusDot.setForeground(COLOR_GREEN);
            artexStatusText.setText("Connected");
            artexLatencyLabel.setText("Latency: " + snap.latencyMs() + "ms");
            String ver = snap.serverVersion();
            artexVersionLabel.setText(ver != null && !ver.isEmpty() ? "Version: " + ver : "--");
        } else {
            artexStatusDot.setForeground(COLOR_RED);
            artexStatusText.setText("Offline");
            artexLatencyLabel.setText("--");
            artexVersionLabel.setText("--");
        }
    }

    private void updateMcpStatus(String status) {
        if (status.startsWith("Running")) {
            mcpStatusDot.setForeground(COLOR_GREEN);
            mcpStatusText.setText("Running");
            mcpDetailLabel.setText(status);
        } else {
            mcpStatusDot.setForeground(COLOR_MUTED);
            mcpStatusText.setText("Stopped");
            mcpDetailLabel.setText("--");
        }
    }

    private void updateSseStatus(boolean connected) {
        if (connected) {
            sseStatusDot.setForeground(COLOR_GREEN);
            sseStatusText.setText("Connected");
            if (sseBtnRef != null) {
                sseBtnRef.setEnabled(true);
                sseBtnRef.setText("Disconnect SSE");
            }
        } else {
            sseStatusDot.setForeground(COLOR_MUTED);
            sseStatusText.setText("Disconnected");
            if (sseBtnRef != null) {
                sseBtnRef.setEnabled(false);
                sseBtnRef.setText("SSE (auto)");
            }
        }
    }

    private void showSelectedTaskDetail() {
        int row = tasksTable.getSelectedRow();
        if (row < 0 || row >= taskDataCache.size()) {
            taskDetailLine.setText("Select a task");
            return;
        }
        JsonObject t = taskDataCache.get(row);
        taskDetailLine.setText(str(t, "name") + "   |   " + str(t, "status") + "   |   Findings: " + formatFindings(t)
                + "   |   Goals: " + formatGoals(t));
    }

    private void loadSelectedTaskActivity() {
        ArtexClientApi client = this.artexClient;
        int row = tasksTable.getSelectedRow();
        if (client == null || row < 0 || row >= taskDataCache.size()) {
            return;
        }
        String taskId = str(taskDataCache.get(row), "id");
        if (taskId.isEmpty()) {
            return;
        }
        client.getTaskActivity(taskId, 100).thenAccept(response -> SwingUtilities.invokeLater(() -> {
            activityModel.setRowCount(0);
            JsonArray items = response.getAsJsonArray("items");
            if (items == null) {
                return;
            }
            for (JsonElement elem : items) {
                JsonObject a = elem.getAsJsonObject();
                String ts = str(a, "ts");
                if (ts.length() > 19) {
                    ts = ts.substring(11, 19);
                }
                String kind = str(a, "kind");
                String worker = str(a, "worker");
                String tool = str(a, "tool");
                String summary = str(a, "summary");
                String source = worker.isEmpty() ? "artex" : worker;
                if (!tool.isEmpty()) {
                    source = source + "/" + tool;
                }
                activityModel.addRow(new Object[]{ts, kind, source, summary});
            }
        })).exceptionally(ex -> null);
    }

    private void addActivityRow(SseEvent event) {
        String timestamp = formatTime(Instant.now());
        String type = extractType(event.eventType());
        String source = extractSource(event.eventType());
        String detail = event.data();
        addActivityRow(timestamp, type, source, detail);
    }

    private void addActivityRow(String type, String source, String detail) {
        addActivityRow(formatTime(Instant.now()), type, source, detail);
    }

    private void addActivityRow(String timestamp, String type, String source, String detail) {
        activityModel.addRow(new Object[]{timestamp, type, source, detail});
        while (activityModel.getRowCount() > MAX_ACTIVITY_ROWS) {
            activityModel.removeRow(0);
        }
        int last = activityTable.getRowCount() - 1;
        if (last >= 0) {
            activityTable.scrollRectToVisible(activityTable.getCellRect(last, 0, true));
        }
    }

    // -- Button actions -----------------------------------------------------------

    private void refreshHealth() {
        ArtexStatusService svc = statusService;
        if (svc != null) {
            applyHealthSnapshot(svc.getLastHealth());
            updateMcpStatus(svc.getMcpStatus());
        }
    }

    private void toggleSse(JButton button) {
        ArtexStatusService svc = statusService;
        if (svc == null) {
            return;
        }
        if (svc.isSseConnected()) {
            svc.disconnectSse();
            updateSseStatus(false);
        }
    }

    private void clearFeed() {
        activityModel.setRowCount(0);
        sseEventCount = 0;
        sseEventCountLabel.setText("Events: 0");
    }

    // -- JSON helpers -------------------------------------------------------------

    private static String str(JsonObject obj, String key) {
        return obj.has(key) && !obj.get(key).isJsonNull() ? obj.get(key).getAsString() : "";
    }

    private static int num(JsonObject obj, String key) {
        return obj.has(key) && !obj.get(key).isJsonNull() ? obj.get(key).getAsInt() : 0;
    }

    private static String formatFindings(JsonObject task) {
        if (!task.has("findings") || task.get("findings").isJsonNull()) {
            return "0";
        }
        JsonObject f = task.getAsJsonObject("findings");
        int c = num(f, "critical");
        int h = num(f, "high");
        int m = num(f, "medium");
        int l = num(f, "low");
        int total = c + h + m + l;
        if (total == 0) {
            return "0";
        }
        StringBuilder sb = new StringBuilder();
        sb.append(total).append(" (");
        boolean first = true;
        if (c > 0) {
            sb.append("C:").append(c);
            first = false;
        }
        if (h > 0) {
            if (!first) {
                sb.append(" ");
            }
            sb.append("H:").append(h);
            first = false;
        }
        if (m > 0) {
            if (!first) {
                sb.append(" ");
            }
            sb.append("M:").append(m);
            first = false;
        }
        if (l > 0) {
            if (!first) {
                sb.append(" ");
            }
            sb.append("L:").append(l);
        }
        sb.append(")");
        return sb.toString();
    }

    private static String formatGoals(JsonObject task) {
        int total = num(task, "goals_total");
        int met = num(task, "goals_met");
        if (total == 0) {
            return "--";
        }
        return met + "/" + total;
    }

    // -- UI helpers ---------------------------------------------------------------

    private static JPanel buildStatusCard(String title, JLabel dot, JLabel statusLabel, JLabel detailLabel1,
            JLabel detailLabel2) {
        JPanel card = new JPanel();
        card.setLayout(new BoxLayout(card, BoxLayout.Y_AXIS));
        card.setBackground(bg());
        card.setBorder(BorderFactory.createCompoundBorder(BorderFactory.createLineBorder(AnarCryLaf.border(), 1),
                BorderFactory.createEmptyBorder(8, 12, 8, 12)));

        JLabel titleLabel = new JLabel(title);
        titleLabel.setFont(titleLabel.getFont().deriveFont(Font.BOLD, 12f));
        titleLabel.setForeground(fg());
        titleLabel.setAlignmentX(LEFT_ALIGNMENT);
        card.add(titleLabel);
        card.add(Box.createVerticalStrut(6));

        JPanel statusRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
        statusRow.setOpaque(false);
        statusRow.setAlignmentX(LEFT_ALIGNMENT);
        statusRow.add(dot);
        statusLabel.setFont(statusLabel.getFont().deriveFont(Font.BOLD, 13f));
        statusLabel.setForeground(fg());
        statusRow.add(statusLabel);
        card.add(statusRow);
        card.add(Box.createVerticalStrut(4));

        detailLabel1.setFont(detailLabel1.getFont().deriveFont(Font.PLAIN, 11f));
        detailLabel1.setForeground(COLOR_MUTED);
        detailLabel1.setAlignmentX(LEFT_ALIGNMENT);
        card.add(detailLabel1);

        if (detailLabel2 != null) {
            card.add(Box.createVerticalStrut(2));
            detailLabel2.setFont(detailLabel2.getFont().deriveFont(Font.PLAIN, 11f));
            detailLabel2.setForeground(COLOR_MUTED);
            detailLabel2.setAlignmentX(LEFT_ALIGNMENT);
            card.add(detailLabel2);
        }

        return card;
    }

    private static JLabel statusDot(Color color) {
        JLabel dot = new JLabel("●", SwingConstants.CENTER);
        dot.setFont(dot.getFont().deriveFont(Font.PLAIN, 14f));
        dot.setForeground(color);
        return dot;
    }

    private static String extractType(String eventType) {
        if (eventType == null) {
            return "unknown";
        }
        int dot = eventType.indexOf('.');
        return dot >= 0 ? eventType.substring(0, dot) : eventType;
    }

    private static String extractSource(String eventType) {
        if (eventType == null) {
            return "ARTEX";
        }
        return "ARTEX";
    }

    private static String formatTime(Instant instant) {
        return LocalTime.ofInstant(instant, ZoneId.systemDefault()).format(TIME_FMT);
    }

    private static Color bg() {
        return AnarCryLaf.isDark() ? new Color(0x1E, 0x1E, 0x2E) : new Color(0xF0, 0xF0, 0xF0);
    }

    private static Color fg() {
        return AnarCryLaf.fg();
    }
}
