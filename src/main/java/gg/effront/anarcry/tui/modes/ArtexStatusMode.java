package gg.effront.anarcry.tui.modes;

import com.googlecode.lanterna.TerminalSize;
import com.googlecode.lanterna.TextColor;
import com.googlecode.lanterna.gui2.BorderLayout;
import com.googlecode.lanterna.gui2.Borders;
import com.googlecode.lanterna.gui2.Button;
import com.googlecode.lanterna.gui2.Component;
import com.googlecode.lanterna.gui2.Direction;
import com.googlecode.lanterna.gui2.EmptySpace;
import com.googlecode.lanterna.gui2.Label;
import com.googlecode.lanterna.gui2.LinearLayout;
import com.googlecode.lanterna.gui2.Panel;
import com.googlecode.lanterna.gui2.TextBox;
import gg.effront.anarcry.artex.ArtexStatusService;
import gg.effront.anarcry.artex.HealthSnapshot;
import gg.effront.anarcry.artex.SseEvent;
import gg.effront.anarcry.artex.StatusListener;

import java.time.Instant;
import java.time.LocalTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;

/**
 * TUI mode displaying ARTEX gateway health, MCP server status, and an SSE
 * activity log. Follows the existing Lanterna mode patterns
 * ({@link TargetMode}, {@link RepeaterMode}) -- exposes a static
 * {@code build()} method returning a {@link Component}.
 *
 * <p>
 * The returned component implements {@link StatusListener} so it can be
 * registered with {@link ArtexStatusService} for live updates. TUI callers must
 * dispatch updates on the GUI thread via
 * {@code gui.getGUIThread().invokeLater()}.
 */
public class ArtexStatusMode {

    private static final int MAX_LOG_LINES = 200;
    private static final DateTimeFormatter TIME_FMT = DateTimeFormatter.ofPattern("HH:mm:ss");

    /**
     * Builds the ARTEX status panel and returns a wrapper that holds both the
     * Lanterna component and a {@link StatusListener} for live updates.
     *
     * @param statusService
     *            the shared status service (may be null if not yet initialized)
     * @return build result containing the component and listener
     */
    public static BuildResult build(ArtexStatusService statusService) {
        var root = new Panel(new BorderLayout());

        // -- TOP: Status summary labels ------------------------------------------
        var statusPanel = new Panel(new LinearLayout(Direction.VERTICAL));

        Label artexLabel = new Label("  ARTEX: [offline]");
        artexLabel.setForegroundColor(TextColor.ANSI.RED);
        statusPanel.addComponent(artexLabel);

        Label mcpLabel = new Label("  MCP: stopped");
        mcpLabel.setForegroundColor(TextColor.ANSI.WHITE);
        statusPanel.addComponent(mcpLabel);

        Label sseLabel = new Label("  SSE: disconnected [0 events]");
        sseLabel.setForegroundColor(TextColor.ANSI.WHITE);
        statusPanel.addComponent(sseLabel);

        statusPanel.addComponent(new EmptySpace(new TerminalSize(1, 1)));

        root.addComponent(statusPanel.withBorder(Borders.singleLine("Status")), BorderLayout.Location.TOP);

        // -- CENTER: Activity log ------------------------------------------------
        var logBox = new TextBox(new TerminalSize(80, 15), TextBox.Style.MULTI_LINE);
        logBox.setReadOnly(true);
        logBox.setText("ARTEX activity log -- waiting for events...");

        root.addComponent(new Panel(new LinearLayout(Direction.VERTICAL))
                .addComponent(logBox, LinearLayout.createLayoutData(LinearLayout.Alignment.Fill))
                .withBorder(Borders.singleLine("Activity Log")), BorderLayout.Location.CENTER);

        // -- BOTTOM: Action buttons ----------------------------------------------
        var buttonPanel = new Panel(new LinearLayout(Direction.HORIZONTAL));

        buttonPanel.addComponent(new Button("[H] Health", () -> {
            if (statusService != null) {
                HealthSnapshot snap = statusService.getLastHealth();
                updateArtexLabel(artexLabel, snap);
                updateMcpLabel(mcpLabel, statusService);
                updateSseLabel(sseLabel, statusService);
            }
        }));

        buttonPanel.addComponent(new EmptySpace(new TerminalSize(2, 1)));

        buttonPanel.addComponent(new Button("[S] SSE Toggle", () -> {
            if (statusService != null) {
                if (statusService.isSseConnected()) {
                    statusService.disconnectSse();
                    sseLabel.setText("  SSE: disconnected");
                    sseLabel.setForegroundColor(TextColor.ANSI.WHITE);
                }
                // Connect requires task parameters -- handled by scan orchestration
            }
        }));

        buttonPanel.addComponent(new EmptySpace(new TerminalSize(2, 1)));

        buttonPanel.addComponent(new Button("[C] Clear", () -> {
            logBox.setText("");
        }));

        root.addComponent(buttonPanel, BorderLayout.Location.BOTTOM);

        // -- StatusListener for live updates -------------------------------------
        // Track event count in a mutable holder since lambdas need effectively final
        int[] eventCount = {0};

        StatusListener listener = new StatusListener() {
            @Override
            public void onHealthUpdate(HealthSnapshot snapshot) {
                updateArtexLabel(artexLabel, snapshot);
            }

            @Override
            public void onSseEvent(SseEvent event) {
                eventCount[0]++;
                String time = formatTime(Instant.now());
                String type = extractType(event.eventType());
                String line = "[" + time + "] " + type + ": " + event.data();
                appendLog(logBox, line);
                sseLabel.setText("  SSE: connected [" + eventCount[0] + " events]");
                sseLabel.setForegroundColor(TextColor.ANSI.GREEN);
            }

            @Override
            public void onMcpEvent(String description) {
                String time = formatTime(Instant.now());
                String line = "[" + time + "] mcp: " + description;
                appendLog(logBox, line);
                if (statusService != null) {
                    updateMcpLabel(mcpLabel, statusService);
                }
            }
        };

        // Register with service if available
        if (statusService != null) {
            statusService.addListener(listener);
            // Show current state
            updateArtexLabel(artexLabel, statusService.getLastHealth());
            updateMcpLabel(mcpLabel, statusService);
            updateSseLabel(sseLabel, statusService);
        }

        Component component = root.withBorder(Borders.singleLine("ARTEX Status"));
        return new BuildResult(component, listener);
    }

    // -- Update helpers -----------------------------------------------------------

    private static void updateArtexLabel(Label label, HealthSnapshot snap) {
        if (snap != null && snap.reachable()) {
            label.setText("  ARTEX: [connected] " + snap.latencyMs() + "ms");
            label.setForegroundColor(TextColor.ANSI.GREEN);
        } else {
            label.setText("  ARTEX: [offline]");
            label.setForegroundColor(TextColor.ANSI.RED);
        }
    }

    private static void updateMcpLabel(Label label, ArtexStatusService service) {
        if (service.isMcpRunning()) {
            label.setText("  MCP: " + service.getMcpStatus());
            label.setForegroundColor(TextColor.ANSI.GREEN);
        } else {
            label.setText("  MCP: stopped");
            label.setForegroundColor(TextColor.ANSI.WHITE);
        }
    }

    private static void updateSseLabel(Label label, ArtexStatusService service) {
        if (service.isSseConnected()) {
            label.setText("  SSE: connected");
            label.setForegroundColor(TextColor.ANSI.GREEN);
        } else {
            label.setText("  SSE: disconnected");
            label.setForegroundColor(TextColor.ANSI.WHITE);
        }
    }

    private static void appendLog(TextBox logBox, String line) {
        String current = logBox.getText();
        // Count lines and trim if over max
        String[] lines = current.split("\n", -1);
        StringBuilder sb = new StringBuilder();
        int start = Math.max(0, lines.length - MAX_LOG_LINES + 1);
        for (int i = start; i < lines.length; i++) {
            if (!sb.isEmpty()) {
                sb.append('\n');
            }
            sb.append(lines[i]);
        }
        if (!sb.isEmpty()) {
            sb.append('\n');
        }
        sb.append(line);
        logBox.setText(sb.toString());
    }

    private static String extractType(String eventType) {
        if (eventType == null) {
            return "unknown";
        }
        int dot = eventType.indexOf('.');
        return dot >= 0 ? eventType.substring(0, dot) : eventType;
    }

    private static String formatTime(Instant instant) {
        return LocalTime.ofInstant(instant, ZoneId.systemDefault()).format(TIME_FMT);
    }

    /**
     * Result of {@link #build} containing both the Lanterna component and the
     * {@link StatusListener} that should be registered with the status service. The
     * listener must be dispatched on the Lanterna GUI thread.
     */
    public record BuildResult(Component component, StatusListener listener) {
    }
}
