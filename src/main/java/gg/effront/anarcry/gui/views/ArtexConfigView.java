package gg.effront.anarcry.gui.views;

import gg.effront.anarcry.artex.ArtexClient;
import gg.effront.anarcry.artex.ArtexConfig;
import gg.effront.anarcry.artex.ArtexConfigStore;
import gg.effront.anarcry.mcp.McpServer;

import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.io.IOException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Consumer;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JSpinner;
import javax.swing.JTextField;
import javax.swing.SpinnerNumberModel;
import javax.swing.SwingUtilities;

/**
 * ARTEX Middleware configuration panel for the Swing GUI. Allows the user to
 * configure connection settings, test connectivity, persist config, and
 * start/stop the embedded MCP server.
 *
 * <p>
 * Labels reference "ARTEX Middleware" / "MCP Gateway" because the middleware is
 * a generic MCP gateway -- not AnarCry-specific.
 */
public class ArtexConfigView extends JPanel {

    private final JTextField urlField;
    private final JTextField usernameField;
    private final JPasswordField passwordField;
    private final JSpinner connectTimeoutSpinner;
    private final JSpinner readTimeoutSpinner;
    private final JSpinner mcpPortSpinner;
    private final JSpinner maxConcurrentSpinner;
    private final JCheckBox autoConnectCheckbox;
    private final JCheckBox mcpEnabledCheckbox;
    private final JPanel mcpForm;

    private final JLabel statusDot;
    private final JLabel statusLabel;
    private final JButton testButton;
    private final JButton saveButton;
    private final JButton mcpToggleButton;

    private McpServer mcpServer;
    private Consumer<String> logCallback = msg -> {
    };
    private Consumer<Boolean> onStatusChange;

    private final ExecutorService bgExecutor = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "artex-config-bg");
        t.setDaemon(true);
        return t;
    });

    public ArtexConfigView() {
        setLayout(new BorderLayout(0, 10));
        setBorder(BorderFactory.createEmptyBorder(12, 16, 12, 16));

        // -- Header ----------------------------------------------------------
        JPanel header = new JPanel();
        header.setLayout(new BoxLayout(header, BoxLayout.X_AXIS));

        JLabel title = new JLabel("ARTEX Middleware Configuration");
        title.setFont(title.getFont().deriveFont(16f));
        header.add(title);
        header.add(Box.createHorizontalStrut(16));

        statusDot = new JLabel("●");
        statusDot.setForeground(Color.GRAY);
        header.add(statusDot);
        header.add(Box.createHorizontalStrut(6));

        statusLabel = new JLabel("Not connected");
        statusLabel.setForeground(Color.GRAY);
        header.add(statusLabel);
        header.add(Box.createHorizontalGlue());

        add(header, BorderLayout.NORTH);

        // -- Two section panels side by side ---------------------------------
        JPanel sections = new JPanel(new GridBagLayout());
        GridBagConstraints sc = new GridBagConstraints();
        sc.fill = GridBagConstraints.BOTH;
        sc.weightx = 1.0;
        sc.weighty = 1.0;
        sc.insets = new Insets(0, 0, 0, 8);

        // == Connection section ==
        JPanel connForm = new JPanel(new GridBagLayout());
        connForm.setBorder(BorderFactory.createCompoundBorder(BorderFactory.createTitledBorder("Connection"),
                BorderFactory.createEmptyBorder(8, 10, 8, 10)));
        GridBagConstraints lc = new GridBagConstraints();
        lc.anchor = GridBagConstraints.EAST;
        lc.insets = new Insets(6, 4, 6, 10);
        lc.gridx = 0;
        GridBagConstraints fc = new GridBagConstraints();
        fc.anchor = GridBagConstraints.WEST;
        fc.fill = GridBagConstraints.HORIZONTAL;
        fc.weightx = 1.0;
        fc.gridx = 1;
        fc.insets = new Insets(6, 0, 6, 4);

        int row = 0;
        lc.gridy = row;
        fc.gridy = row;
        connForm.add(new JLabel("Server URL:"), lc);
        urlField = new JTextField(30);
        connForm.add(urlField, fc);
        row++;

        lc.gridy = row;
        fc.gridy = row;
        connForm.add(new JLabel("Username:"), lc);
        usernameField = new JTextField("ARTEX", 20);
        connForm.add(usernameField, fc);
        row++;

        lc.gridy = row;
        fc.gridy = row;
        connForm.add(new JLabel("Password:"), lc);
        passwordField = new JPasswordField(20);
        connForm.add(passwordField, fc);
        row++;

        lc.gridy = row;
        fc.gridy = row;
        connForm.add(new JLabel("Connect Timeout:"), lc);
        connectTimeoutSpinner = new JSpinner(new SpinnerNumberModel(10, 1, 120, 1));
        connectTimeoutSpinner.setPreferredSize(new Dimension(120, 32));
        JPanel ctPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        ctPanel.add(connectTimeoutSpinner);
        ctPanel.add(new JLabel("seconds"));
        connForm.add(ctPanel, fc);
        row++;

        lc.gridy = row;
        fc.gridy = row;
        connForm.add(new JLabel("Read Timeout:"), lc);
        readTimeoutSpinner = new JSpinner(new SpinnerNumberModel(30, 1, 300, 1));
        readTimeoutSpinner.setPreferredSize(new Dimension(120, 32));
        JPanel rtPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        rtPanel.add(readTimeoutSpinner);
        rtPanel.add(new JLabel("seconds"));
        connForm.add(rtPanel, fc);
        row++;

        lc.gridy = row;
        fc.gridy = row;
        connForm.add(new JLabel("Auto-connect:"), lc);
        autoConnectCheckbox = new JCheckBox("Connect on startup");
        connForm.add(autoConnectCheckbox, fc);
        row++;

        lc.gridy = row;
        fc.gridy = row;
        connForm.add(new JLabel("Local MCP:"), lc);
        mcpEnabledCheckbox = new JCheckBox("Enable local MCP server");
        mcpEnabledCheckbox
                .setToolTipText("Expose AnarCry tools via MCP so external agents can connect and invoke scans");
        connForm.add(mcpEnabledCheckbox, fc);

        sc.gridx = 0;
        sc.gridy = 0;
        sections.add(connForm, sc);

        // == MCP Server section (hidden by default) ==
        mcpForm = new JPanel(new GridBagLayout());
        mcpEnabledCheckbox.addActionListener(e -> mcpForm.setVisible(mcpEnabledCheckbox.isSelected()));
        mcpForm.setBorder(BorderFactory.createCompoundBorder(BorderFactory.createTitledBorder("Local MCP Server"),
                BorderFactory.createEmptyBorder(8, 10, 8, 10)));
        mcpForm.setVisible(false);
        GridBagConstraints ml = new GridBagConstraints();
        ml.anchor = GridBagConstraints.EAST;
        ml.insets = new Insets(6, 4, 6, 10);
        ml.gridx = 0;
        GridBagConstraints mf = new GridBagConstraints();
        mf.anchor = GridBagConstraints.WEST;
        mf.fill = GridBagConstraints.HORIZONTAL;
        mf.weightx = 1.0;
        mf.gridx = 1;
        mf.insets = new Insets(6, 0, 6, 4);

        int mrow = 0;
        ml.gridy = mrow;
        mf.gridy = mrow;
        mcpForm.add(new JLabel("Port:"), ml);
        mcpPortSpinner = new JSpinner(new SpinnerNumberModel(9900, 1024, 65535, 1));
        mcpPortSpinner.setPreferredSize(new Dimension(120, 32));
        mcpForm.add(mcpPortSpinner, mf);
        mrow++;

        ml.gridy = mrow;
        mf.gridy = mrow;
        mcpForm.add(new JLabel("Max Concurrent:"), ml);
        maxConcurrentSpinner = new JSpinner(new SpinnerNumberModel(4, 1, 16, 1));
        maxConcurrentSpinner.setPreferredSize(new Dimension(120, 32));
        mcpForm.add(maxConcurrentSpinner, mf);
        mrow++;

        ml.gridy = mrow;
        mf.gridy = mrow;
        mcpToggleButton = new JButton("Start MCP Server");
        mcpToggleButton.setPreferredSize(new Dimension(180, 36));
        mcpToggleButton.addActionListener(e -> toggleMcpServer());
        mf.fill = GridBagConstraints.NONE;
        mcpForm.add(mcpToggleButton, mf);
        mf.fill = GridBagConstraints.HORIZONTAL;

        // Vertical glue to push MCP fields to top
        mrow++;
        ml.gridy = mrow;
        ml.weighty = 1.0;
        mcpForm.add(Box.createVerticalGlue(), ml);
        ml.weighty = 0;

        sc.gridx = 1;
        sc.gridy = 0;
        sc.insets = new Insets(0, 0, 0, 0);
        sections.add(mcpForm, sc);

        JPanel centerWrapper = new JPanel(new BorderLayout());
        centerWrapper.add(sections, BorderLayout.NORTH);
        add(centerWrapper, BorderLayout.CENTER);

        // -- Buttons ---------------------------------------------------------
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 10, 6));

        testButton = new JButton("Test Connection");
        testButton.setPreferredSize(new Dimension(160, 36));
        testButton.addActionListener(e -> testConnection());
        buttons.add(testButton);

        saveButton = new JButton("Save");
        saveButton.setPreferredSize(new Dimension(100, 36));
        saveButton.addActionListener(e -> saveConfig());
        buttons.add(saveButton);

        add(buttons, BorderLayout.SOUTH);
    }

    // -- Public API ----------------------------------------------------------

    /** Load persisted config into the form fields and probe if configured. */
    public void loadConfig(ArtexConfigStore store) {
        urlField.setText(store.baseUrl());
        usernameField.setText(store.username());
        passwordField.setText(store.password());
        connectTimeoutSpinner.setValue(store.connectTimeoutSeconds());
        readTimeoutSpinner.setValue(store.readTimeoutSeconds());
        mcpPortSpinner.setValue(store.mcpPort());
        maxConcurrentSpinner.setValue(store.mcpMaxConcurrent());
        autoConnectCheckbox.setSelected(store.autoConnect());
        mcpEnabledCheckbox.setSelected(store.mcpEnabled());
        mcpForm.setVisible(store.mcpEnabled());

        if (store.isConfigured()) {
            probeConnectionAsync(store);
        }
    }

    private void probeConnectionAsync(ArtexConfigStore store) {
        setStatus("Checking...", Color.GRAY);
        bgExecutor.submit(() -> {
            try {
                ArtexClient client = new ArtexClient(store.toArtexConfig());
                boolean ok = client.ping().join();
                client.close();
                SwingUtilities.invokeLater(() -> {
                    if (ok) {
                        setStatus("Connected", new Color(0, 160, 0));
                        if (onStatusChange != null) {
                            onStatusChange.accept(true);
                        }
                    } else {
                        setStatus("Server unreachable", Color.RED);
                    }
                });
            } catch (Exception ex) {
                SwingUtilities.invokeLater(() -> setStatus("Offline", Color.GRAY));
            }
        });
    }

    /** Set a log callback for MCP server events. */
    public void setLogCallback(Consumer<String> callback) {
        this.logCallback = callback != null ? callback : msg -> {
        };
    }

    /** Callback fired when ARTEX connection status changes (true = reachable). */
    public void setOnStatusChange(Consumer<Boolean> callback) {
        this.onStatusChange = callback;
    }

    /** Inject an externally managed MCP server instance (for shared lifecycle). */
    public void setMcpServer(McpServer server) {
        this.mcpServer = server;
        updateMcpButton();
    }

    /** Returns the current MCP server instance, or null if not running. */
    public McpServer getMcpServer() {
        return mcpServer;
    }

    // -- Actions -------------------------------------------------------------

    private void testConnection() {
        String url = urlField.getText().trim();
        String pass = new String(passwordField.getPassword()).trim();

        if (url.isBlank() || pass.isBlank()) {
            setStatus("URL and password required", Color.ORANGE);
            return;
        }

        setStatus("Testing...", Color.GRAY);
        testButton.setEnabled(false);

        bgExecutor.submit(() -> {
            try {
                ArtexConfig cfg = new ArtexConfig(url, usernameField.getText().trim(), pass,
                        (int) connectTimeoutSpinner.getValue(), (int) readTimeoutSpinner.getValue());
                ArtexClient client = new ArtexClient(cfg);
                boolean ok = client.ping().join();
                client.close();

                SwingUtilities.invokeLater(() -> {
                    if (ok) {
                        setStatus("Connected", new Color(0, 160, 0));
                        if (onStatusChange != null) {
                            onStatusChange.accept(true);
                        }
                    } else {
                        setStatus("Server unreachable", Color.RED);
                        if (onStatusChange != null) {
                            onStatusChange.accept(false);
                        }
                    }
                    testButton.setEnabled(true);
                });
            } catch (Exception ex) {
                SwingUtilities.invokeLater(() -> {
                    setStatus("Error: " + ex.getMessage(), Color.RED);
                    if (onStatusChange != null) {
                        onStatusChange.accept(false);
                    }
                    testButton.setEnabled(true);
                });
            }
        });
    }

    private void saveConfig() {
        ArtexConfigStore store = new ArtexConfigStore();
        store.setBaseUrl(urlField.getText().trim());
        store.setUsername(usernameField.getText().trim());
        store.setPassword(new String(passwordField.getPassword()).trim());
        store.setConnectTimeoutSeconds((int) connectTimeoutSpinner.getValue());
        store.setReadTimeoutSeconds((int) readTimeoutSpinner.getValue());
        store.setMcpPort((int) mcpPortSpinner.getValue());
        store.setMcpMaxConcurrent((int) maxConcurrentSpinner.getValue());
        store.setAutoConnect(autoConnectCheckbox.isSelected());
        store.setMcpEnabled(mcpEnabledCheckbox.isSelected());

        try {
            store.save();
            setStatus("Config saved", new Color(0, 160, 0));
        } catch (IOException ex) {
            setStatus("Save failed: " + ex.getMessage(), Color.RED);
        }
    }

    private void toggleMcpServer() {
        if (mcpServer != null) {
            // Stop
            mcpServer.close();
            mcpServer = null;
            logCallback.accept("[~] MCP server stopped from ARTEX config panel");
            updateMcpButton();
            setStatus("MCP server stopped", Color.GRAY);
        } else {
            // Start
            int port = (int) mcpPortSpinner.getValue();
            int maxConcurrent = (int) maxConcurrentSpinner.getValue();
            try {
                mcpServer = new McpServer(port, maxConcurrent, 120, logCallback);
                mcpServer.start();
                updateMcpButton();
                setStatus("MCP server running on :" + port, new Color(0, 160, 0));
            } catch (IOException ex) {
                setStatus("MCP start failed: " + ex.getMessage(), Color.RED);
            }
        }
    }

    // -- UI helpers ----------------------------------------------------------

    private void setStatus(String text, Color color) {
        statusDot.setForeground(color);
        statusLabel.setText(text);
        statusLabel.setForeground(color);
    }

    private void updateMcpButton() {
        if (mcpServer != null) {
            mcpToggleButton.setText("Stop MCP Server");
        } else {
            mcpToggleButton.setText("Start MCP Server");
        }
    }
}
