package gg.effront.anarcry.tui.modes;

import com.googlecode.lanterna.TerminalSize;
import com.googlecode.lanterna.TextColor;
import com.googlecode.lanterna.gui2.Borders;
import com.googlecode.lanterna.gui2.Button;
import com.googlecode.lanterna.gui2.CheckBox;
import com.googlecode.lanterna.gui2.Component;
import com.googlecode.lanterna.gui2.Direction;
import com.googlecode.lanterna.gui2.EmptySpace;
import com.googlecode.lanterna.gui2.Label;
import com.googlecode.lanterna.gui2.LinearLayout;
import com.googlecode.lanterna.gui2.Panel;
import com.googlecode.lanterna.gui2.TextBox;
import gg.effront.anarcry.artex.ArtexClient;
import gg.effront.anarcry.artex.ArtexConfig;
import gg.effront.anarcry.artex.ArtexConfigStore;
import gg.effront.anarcry.mcp.McpServer;
import gg.effront.anarcry.tui.PasteableTextBox;

import gg.effront.anarcry.EnvLoader;

import java.io.IOException;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;

/**
 * TUI mode for ARTEX Middleware configuration. Provides the same functionality
 * as the GUI ArtexConfigView -- connection settings, test, save, and MCP server
 * lifecycle.
 *
 * <p>
 * Follows the same static {@code build()} pattern as {@link TargetMode} and
 * {@link RepeaterMode}.
 */
public class ArtexConfigMode {

    private static final AtomicReference<McpServer> SHARED_MCP_SERVER = new AtomicReference<>();

    /** Build the ARTEX config panel (no env preload). */
    public static Component build(Consumer<String> log) {
        return build(log, null);
    }

    /** Build the ARTEX config panel, merging .env.local values when available. */
    public static Component build(Consumer<String> log, EnvLoader env) {
        ArtexConfigStore store = ArtexConfigStore.load();
        if (env != null) {
            store.mergeFromEnv(env.artexUrl(), env.artexUser(), env.artexPassword());
        }

        var p = new Panel(new LinearLayout(Direction.VERTICAL));

        p.addComponent(new EmptySpace(new TerminalSize(1, 1)));

        // -- Server URL
        addFieldLabel(p, "Server URL:");
        var urlBox = new PasteableTextBox(new TerminalSize(60, 1));
        urlBox.setText(store.baseUrl());
        p.addComponent(urlBox);

        p.addComponent(new EmptySpace(new TerminalSize(1, 1)));

        // -- Username
        addFieldLabel(p, "Username:");
        var userBox = new PasteableTextBox(new TerminalSize(30, 1));
        userBox.setText(store.username());
        p.addComponent(userBox);

        p.addComponent(new EmptySpace(new TerminalSize(1, 1)));

        // -- Password
        addFieldLabel(p, "Password:");
        var passBox = new PasteableTextBox(new TerminalSize(30, 1));
        passBox.setMask('*');
        passBox.setText(store.password());
        p.addComponent(passBox);

        p.addComponent(new EmptySpace(new TerminalSize(1, 1)));

        // -- Timeouts (compact row)
        addFieldLabel(p, "Connect Timeout (s):");
        var ctBox = new TextBox(new TerminalSize(8, 1));
        ctBox.setText(String.valueOf(store.connectTimeoutSeconds()));
        p.addComponent(ctBox);

        addFieldLabel(p, "Read Timeout (s):");
        var rtBox = new TextBox(new TerminalSize(8, 1));
        rtBox.setText(String.valueOf(store.readTimeoutSeconds()));
        p.addComponent(rtBox);

        p.addComponent(new EmptySpace(new TerminalSize(1, 1)));

        // -- Auto-connect
        var autoCheck = new CheckBox("Auto-connect on startup");
        autoCheck.setChecked(store.autoConnect());
        p.addComponent(autoCheck);

        // -- Local MCP toggle + settings (hidden by default)
        var mcpCheck = new CheckBox("Enable local MCP server");
        mcpCheck.setChecked(store.mcpEnabled());
        p.addComponent(mcpCheck);

        var mcpPanel = new Panel(new LinearLayout(Direction.VERTICAL));
        addFieldLabel(mcpPanel, "MCP Port:");
        var portBox = new TextBox(new TerminalSize(8, 1));
        portBox.setText(String.valueOf(store.mcpPort()));
        mcpPanel.addComponent(portBox);
        addFieldLabel(mcpPanel, "Max Concurrent:");
        var maxBox = new TextBox(new TerminalSize(8, 1));
        maxBox.setText(String.valueOf(store.mcpMaxConcurrent()));
        mcpPanel.addComponent(maxBox);
        mcpPanel.setVisible(store.mcpEnabled());
        mcpCheck.addListener(checked -> mcpPanel.setVisible(checked));
        p.addComponent(mcpPanel);

        p.addComponent(new EmptySpace(new TerminalSize(1, 1)));

        // -- Status line
        Label statusLine = new Label("");
        statusLine.setForegroundColor(TextColor.ANSI.WHITE);

        // -- Buttons
        var buttons = new Panel(new LinearLayout(Direction.HORIZONTAL));

        buttons.addComponent(new Button("Test", () -> {
            String url = urlBox.getText().trim();
            String pass = passBox.getText().trim();
            if (url.isBlank() || pass.isBlank()) {
                statusLine.setText("[!] URL and password required");
                statusLine.setForegroundColor(TextColor.ANSI.YELLOW);
                return;
            }
            statusLine.setText("[~] Testing connection...");
            statusLine.setForegroundColor(TextColor.ANSI.WHITE);
            Thread.startVirtualThread(() -> {
                try {
                    ArtexConfig cfg = new ArtexConfig(url, userBox.getText().trim(), pass,
                            parseIntSafe(ctBox.getText(), 10), parseIntSafe(rtBox.getText(), 30));
                    ArtexClient client = new ArtexClient(cfg);
                    boolean ok = client.ping().join();
                    client.close();
                    statusLine.setText(ok ? "[+] Connected" : "[!] Server unreachable");
                    statusLine.setForegroundColor(ok ? TextColor.ANSI.GREEN : TextColor.ANSI.RED);
                } catch (Exception ex) {
                    statusLine.setText("[!] Error: " + ex.getMessage());
                    statusLine.setForegroundColor(TextColor.ANSI.RED);
                }
            });
        }));

        buttons.addComponent(new EmptySpace(new TerminalSize(2, 1)));

        buttons.addComponent(new Button("Save", () -> {
            ArtexConfigStore s = new ArtexConfigStore();
            s.setBaseUrl(urlBox.getText().trim());
            s.setUsername(userBox.getText().trim());
            s.setPassword(passBox.getText().trim());
            s.setConnectTimeoutSeconds(parseIntSafe(ctBox.getText(), 10));
            s.setReadTimeoutSeconds(parseIntSafe(rtBox.getText(), 30));
            s.setMcpPort(parseIntSafe(portBox.getText(), 9900));
            s.setMcpMaxConcurrent(parseIntSafe(maxBox.getText(), 4));
            s.setAutoConnect(autoCheck.isChecked());
            s.setMcpEnabled(mcpCheck.isChecked());
            try {
                s.save();
                statusLine.setText("[+] Config saved");
                statusLine.setForegroundColor(TextColor.ANSI.GREEN);
            } catch (IOException ex) {
                statusLine.setText("[!] Save failed: " + ex.getMessage());
                statusLine.setForegroundColor(TextColor.ANSI.RED);
            }
        }));

        var mcpButton = new Button("MCP Start/Stop", () -> {
            McpServer server = SHARED_MCP_SERVER.get();
            if (server != null) {
                server.close();
                SHARED_MCP_SERVER.set(null);
                statusLine.setText("[~] MCP server stopped");
                statusLine.setForegroundColor(TextColor.ANSI.WHITE);
                log.accept("[~] MCP server stopped from ARTEX config");
            } else {
                int port = parseIntSafe(portBox.getText(), 9900);
                int maxConcurrent = parseIntSafe(maxBox.getText(), 4);
                try {
                    McpServer newServer = new McpServer(port, maxConcurrent, 120, log);
                    newServer.start();
                    SHARED_MCP_SERVER.set(newServer);
                    statusLine.setText("[+] MCP server running on :" + port);
                    statusLine.setForegroundColor(TextColor.ANSI.GREEN);
                } catch (IOException ex) {
                    statusLine.setText("[!] MCP start failed: " + ex.getMessage());
                    statusLine.setForegroundColor(TextColor.ANSI.RED);
                }
            }
        });
        mcpButton.setVisible(store.mcpEnabled());
        mcpCheck.addListener(checked -> mcpButton.setVisible(checked));
        buttons.addComponent(new EmptySpace(new TerminalSize(2, 1)));
        buttons.addComponent(mcpButton);

        p.addComponent(buttons);
        p.addComponent(new EmptySpace(new TerminalSize(1, 1)));
        p.addComponent(statusLine);

        p.addComponent(new EmptySpace(new TerminalSize(1, 1)));
        Label hint = new Label("  F12: this panel  |  F2: back to scan");
        hint.setForegroundColor(TextColor.ANSI.WHITE);
        p.addComponent(hint);

        return p.withBorder(Borders.singleLine("ARTEX Config -- F12"));
    }

    /** Returns the shared MCP server instance started from TUI, or null. */
    public static McpServer getSharedMcpServer() {
        return SHARED_MCP_SERVER.get();
    }

    private static void addFieldLabel(Panel p, String label) {
        Label lbl = new Label("  " + label);
        lbl.setForegroundColor(TextColor.ANSI.BLUE);
        p.addComponent(lbl);
    }

    private static int parseIntSafe(String text, int defaultVal) {
        try {
            return Integer.parseInt(text.trim());
        } catch (NumberFormatException e) {
            return defaultVal;
        }
    }
}
