package gg.effront.anarcry.gui;

import gg.effront.anarcry.EnvLoader;
import gg.effront.anarcry.Version;
import gg.effront.anarcry.gui.components.FindingDetailPanel;
import gg.effront.anarcry.gui.components.FindingsTable;
import gg.effront.anarcry.gui.components.GuiModulesPanel;
import gg.effront.anarcry.gui.components.GuiStatusBar;
import gg.effront.anarcry.gui.components.LogPane;
import gg.effront.anarcry.gui.theme.AnarCryLaf;
import gg.effront.anarcry.gui.views.DashboardView;
import gg.effront.anarcry.gui.views.ExportDialog;
import gg.effront.anarcry.gui.views.FindingDetailDialog;
import gg.effront.anarcry.gui.views.FindingsView;
import gg.effront.anarcry.gui.views.GlobalSearchDialog;
import gg.effront.anarcry.gui.views.PreferencesDialog;
import gg.effront.anarcry.artex.ArtexClient;
import gg.effront.anarcry.artex.ArtexConfigStore;
import gg.effront.anarcry.artex.ArtexStatusService;
import gg.effront.anarcry.gui.views.ArtexConfigView;
import gg.effront.anarcry.gui.views.ArtexDashboardView;
import gg.effront.anarcry.gui.views.FusionView;
import gg.effront.anarcry.gui.views.AssistantView;
import gg.effront.anarcry.gui.views.ApiClientView;
import gg.effront.anarcry.gui.views.DbExplorerView;
import gg.effront.anarcry.gui.views.FtpExplorerView;
import gg.effront.anarcry.gui.views.FuzzerView;
import gg.effront.anarcry.gui.views.RepeaterView;
import gg.effront.anarcry.gui.views.ReportView;
import gg.effront.anarcry.gui.views.SiteMapView;
import gg.effront.anarcry.gui.views.TargetView;
import gg.effront.anarcry.model.Finding;
import gg.effront.anarcry.model.Severity;
import gg.effront.anarcry.scanner.DiscoveredPaths;
import gg.effront.anarcry.scanner.ScanEvent;

import java.awt.BorderLayout;
import java.time.Duration;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.KeyEventDispatcher;
import java.awt.KeyboardFocusManager;
import java.awt.event.InputEvent;
import java.awt.event.KeyEvent;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import javax.swing.JFrame;
import javax.swing.JPanel;
import javax.swing.JMenu;
import javax.swing.JTable;
import javax.swing.JMenuBar;
import javax.swing.JMenuItem;
import javax.swing.JOptionPane;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.KeyStroke;
import javax.swing.SwingUtilities;
import javax.swing.text.JTextComponent;

public class AnarCryGui {

    private static final String FRAME_TITLE = Version.label();
    private static final int FRAME_WIDTH = 1920;
    private static final int FRAME_HEIGHT = 1080;
    private static final int MODULES_PANEL_WIDTH = 260;
    private static final int LOG_DIVIDER_LOCATION = 350;

    private JFrame frame;
    private GuiController controller;
    private GuiModulesPanel modulesPanel;
    private LogPane logPane;
    private GuiStatusBar statusBar;

    private DashboardView dashboardView;
    private FindingsView findingsView;
    private FindingsTable scanFindingsTable;
    private FindingDetailPanel scanDetailPanel;
    private TargetView targetView;
    private SiteMapView siteMapView;
    private RepeaterView repeaterView;
    private ReportView reportView;
    private ApiClientView apiClientView;
    private DbExplorerView dbExplorerView;
    private FuzzerView fuzzerView;
    private FtpExplorerView ftpExplorerView;
    private ArtexConfigView artexConfigView;
    private ArtexDashboardView artexDashboardView;
    private FusionView fusionView;
    private AssistantView assistantView;

    private JTabbedPane tabs;
    private JSplitPane mainSplit;
    private final JPanel emptyPanel = new JPanel();
    private static final Set<Integer> SCAN_TAB_INDICES = Set.of(1, 2, 3);
    private GlobalSearchDialog globalSearchDialog;

    private final List<Finding> allFindings = Collections.synchronizedList(new ArrayList<>());
    private final Map<Severity, Integer> severityCounts = new EnumMap<>(Severity.class);
    private Runnable startScanAction;

    public void start(EnvLoader env) {
        if ("Light".equals(AppSettings.get().theme)) {
            AnarCryLaf.installLight();
        } else {
            AnarCryLaf.install();
        }

        SplashScreen splash = new SplashScreen();
        splash.show();

        logPane = new LogPane();
        statusBar = new GuiStatusBar();
        modulesPanel = new GuiModulesPanel();
        dashboardView = new DashboardView();
        findingsView = new FindingsView();
        findingsView.setJwtSupplier(modulesPanel::getJwt);
        scanFindingsTable = new FindingsTable();
        scanDetailPanel = new FindingDetailPanel();
        targetView = new TargetView();
        siteMapView = new SiteMapView();
        repeaterView = new RepeaterView();
        fuzzerView = new FuzzerView();
        reportView = new ReportView();
        apiClientView = new ApiClientView();
        dbExplorerView = new DbExplorerView();
        ftpExplorerView = new FtpExplorerView();
        artexConfigView = new ArtexConfigView();
        artexDashboardView = new ArtexDashboardView();
        fusionView = new FusionView();
        assistantView = new AssistantView();

        resetSeverityCounts();

        controller = new GuiController(logPane::log, this::onFinding);

        wireScanCallbacks();
        wireModulesPanelActions();

        assistantView.setFindingsSupplier(() -> new ArrayList<>(allFindings));
        assistantView.setContextSupplier(controller::getLastContext);
        assistantView.setDiscoveredPathsSupplier(() -> {
            DiscoveredPaths dp = controller.getDiscoveredPaths();
            return dp != null ? dp : new DiscoveredPaths();
        });

        targetView.setOnApply(() -> {
            modulesPanel.setTarget(targetView.getTarget());
            modulesPanel.setJwt(targetView.getJwt());
            modulesPanel.setJwt2(targetView.getJwt2());
            repeaterView.setTargetUrl(targetView.getTarget());
            controller.setScopeHosts(targetView.getScopeHosts());
            controller.setSessionCookie(targetView.getSessionCookie());
        });

        if (env != null) {
            prefillFromEnv(env);
        }
        assistantView.configure(env != null ? env.asMap() : java.util.Map.of());

        ArtexConfigStore artexStore = ArtexConfigStore.load();
        if (env != null) {
            artexStore.mergeFromEnv(env.artexUrl(), env.artexUser(), env.artexPassword());
        }
        artexConfigView.setOnStatusChange(reachable -> {
            statusBar.setArtexEnabled(reachable);
            if (reachable) {
                modulesPanel.setArtexEnabled(true);
                ArtexConfigStore freshStore = ArtexConfigStore.load();
                if (freshStore.isConfigured()) {
                    ArtexClient client = new ArtexClient(freshStore.toArtexConfig());
                    artexDashboardView.setArtexClient(client);
                    ArtexStatusService svc = new ArtexStatusService(client, logPane::log);
                    artexDashboardView.setStatusService(svc);
                    svc.startPolling(Duration.ofSeconds(15));
                }
            }
        });
        artexConfigView.loadConfig(artexStore);
        artexConfigView.setLogCallback(logPane::log);

        artexDashboardView.setMcpCardVisible(artexStore.mcpEnabled());
        if (artexStore.isConfigured()) {
            ArtexClient artexClient = new ArtexClient(artexStore.toArtexConfig());
            artexDashboardView.setArtexClient(artexClient);
            ArtexStatusService artexStatusService = new ArtexStatusService(artexClient, logPane::log);
            artexDashboardView.setStatusService(artexStatusService);
            artexStatusService.startPolling(Duration.ofSeconds(15));
        }

        repeaterView.setSendToFuzzerCallback((method, url, headers, body) -> {
            fuzzerView.loadRequest(method, url, headers, body);
            SwingUtilities.invokeLater(() -> tabs.setSelectedComponent(fuzzerView));
        });

        fuzzerView.setSendToRepeaterCallback((url, rawRequest) -> {
            repeaterView.setTargetUrl(url);
            SwingUtilities.invokeLater(() -> tabs.setSelectedComponent(repeaterView));
        });

        SwingUtilities.invokeLater(() -> {
            buildAndShowFrame();
            splash.dismiss();
        });
    }

    private void onFinding(Finding f) {
        allFindings.add(f);
        findingsView.addFinding(f);
        scanFindingsTable.addFinding(f);
        dashboardView.update(new ArrayList<>(allFindings));
        incrementSeverityCount(f.severity());
    }

    private void wireScanCallbacks() {
        controller.setOnScanEvent(event -> {
            if (event.type() == ScanEvent.Type.SCAN_START) {
                SwingUtilities.invokeLater(() -> statusBar.setModuleTotal(event.total()));
            } else if (event.type() == ScanEvent.Type.MODULE_DONE) {
                SwingUtilities.invokeLater(() -> statusBar.moduleCompleted());
            }
        });

        controller.setOnScanStart(() -> SwingUtilities.invokeLater(() -> {
            statusBar.setScanning(true);
            modulesPanel.setScanning(true);
            allFindings.clear();
            findingsView.clear();
            scanFindingsTable.clear();
            scanDetailPanel.clear();
            dashboardView.clear();
            siteMapView.clear();
            reportView.clear();
            logPane.clear();
            resetSeverityCounts();
            statusBar.setSeverityCounts(0, 0, 0, 0, 0);
            statusBar.resetProgress();
            String target = modulesPanel.getTarget();
            siteMapView.setRootUrl(target);
            repeaterView.setTargetUrl(target);
        }));

        controller.setOnScanFinish(() -> {
            DiscoveredPaths dp = controller.getDiscoveredPaths();
            List<Finding> snapshot = new ArrayList<>(allFindings);
            SwingUtilities.invokeLater(() -> {
                statusBar.setScanning(false);
                modulesPanel.setScanning(false);
                reportView.update(snapshot, modulesPanel.getTarget());
                if (dp != null) {
                    for (String path : dp.paths()) {
                        siteMapView.addPath(path);
                    }
                }
                populateExplorersFromFindings(snapshot);
            });
        });
    }

    private void wireModulesPanelActions() {
        startScanAction = () -> {
            String target = modulesPanel.getTarget();
            statusBar.setTarget(target);
            boolean artexEnabled = modulesPanel.isArtexEnabled();
            if (artexEnabled) {
                statusBar.setTarget(target + " [ARTEX]");
            }
            controller.startScan(target, modulesPanel.getAuthType(), modulesPanel.getJwt(), modulesPanel.getJwt2(),
                    modulesPanel.getEnabledModules(), siteMapView::addRecord, modulesPanel.isExploitationEnabled(),
                    logPane.isDebugEnabled(), artexEnabled);
        };

        modulesPanel.setOnStart(startScanAction);
        modulesPanel.setOnStop(controller::stopScan);
    }

    private void prefillFromEnv(EnvLoader env) {
        if (env.hasTarget()) {
            modulesPanel.setTarget(env.target());
            targetView.setTarget(env.target());
            repeaterView.setTargetUrl(env.target());
        }
        modulesPanel.setJwt(env.jwt1());
        modulesPanel.setJwt2(env.jwt2());
        targetView.setJwt(env.jwt1());
        targetView.setJwt2(env.jwt2());
        if (!env.scopeHosts().isBlank()) {
            targetView.setScopeHosts(env.scopeHosts().replace(",", "\n"));
        }
        if (!env.sessionCookie().isBlank()) {
            targetView.setSessionCookie(env.sessionCookie());
        }
    }

    private void buildAndShowFrame() {
        frame = new JFrame(FRAME_TITLE);
        frame.setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        frame.setIconImages(loadAppIcons());
        frame.setJMenuBar(buildMenuBar());

        installFindingDetailHandler(scanFindingsTable);
        wireSelectionDetail(scanFindingsTable, scanDetailPanel);

        JSplitPane findingsSplit = new JSplitPane(JSplitPane.VERTICAL_SPLIT, scanFindingsTable, scanDetailPanel);
        findingsSplit.setResizeWeight(0.45);

        JSplitPane scanSplit = new JSplitPane(JSplitPane.VERTICAL_SPLIT, logPane, findingsSplit);
        scanSplit.setResizeWeight(0.35);
        scanSplit.setDividerLocation(LOG_DIVIDER_LOCATION);

        tabs = new JTabbedPane();
        tabs.addTab("Dashboard", dashboardView);
        tabs.addTab("Scan", scanSplit);
        tabs.addTab("Target", targetView);
        tabs.addTab("Findings", findingsView);
        tabs.addTab("Report", reportView);
        tabs.addTab("Repeater", repeaterView);
        tabs.addTab("Fuzzer", fuzzerView);
        tabs.addTab("SiteMap", siteMapView);
        tabs.addTab("API Client", apiClientView);
        tabs.addTab("DB Explorer", dbExplorerView);
        tabs.addTab("FTP Explorer", ftpExplorerView);
        tabs.addTab("ARTEX", artexConfigView);
        tabs.addTab("ARTEX Status", artexDashboardView);
        tabs.addTab("Fusion", fusionView);
        tabs.addTab("Assistant", assistantView);
        tabs.setSelectedIndex(1);

        globalSearchDialog = new GlobalSearchDialog(frame);
        globalSearchDialog.setFindingsSupplier(() -> new ArrayList<>(allFindings));
        globalSearchDialog.setSiteMapSupplier(() -> siteMapView.getPaths());
        globalSearchDialog.setApiRequestsSupplier(() -> apiClientView.getRequestNames());
        globalSearchDialog.setOnSelect(result -> {
            switch (result.category()) {
                case FINDING -> {
                    tabs.setSelectedComponent(findingsView);
                    findingsView.focusSearch();
                }
                case SITEMAP -> tabs.setSelectedComponent(siteMapView);
                case API_REQUEST -> tabs.setSelectedComponent(apiClientView);
            }
        });

        statusBar.setOnSearchClick(() -> globalSearchDialog.showSearch());

        statusBar.setOnCookiesClick(() -> openPreferences("General"));

        statusBar.setOnProxyClick(() -> openPreferences("Proxy"));

        statusBar.setOnSettingsClick(() -> openPreferences(null));

        statusBar.setOnThemeClick(this::applyThemeToggle);

        statusBar.setOnKeybindingsClick(() -> openPreferences("Keybindings"));

        statusBar.setOnGithubClick(() -> {
            try {
                java.awt.Desktop.getDesktop().browse(java.net.URI.create("https://github.com/effront/anarcry"));
            } catch (Exception ignored) {
            }
        });

        statusBar.setOnLicenseClick(() -> openPreferences("License"));

        statusBar.setOnArtexClick(() -> {
            boolean wasOn = modulesPanel.isArtexEnabled();
            boolean configured = ArtexConfigStore.load().isConfigured();
            if (!configured) {
                statusBar.setArtexEnabled(false);
                modulesPanel.setArtexEnabled(false);
                tabs.setSelectedComponent(artexConfigView);
                return;
            }
            modulesPanel.setArtexEnabled(!wasOn);
            statusBar.setArtexEnabled(!wasOn);
        });
        statusBar.setArtexEnabled(false);

        apiClientView.setProxyStatusCallback(on -> statusBar.setProxyEnabled(on));

        emptyPanel.setPreferredSize(new Dimension(0, 0));
        mainSplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, modulesPanel, tabs);
        mainSplit.setDividerLocation(MODULES_PANEL_WIDTH);

        tabs.addChangeListener(e -> onTabChanged());

        frame.getContentPane().setLayout(new BorderLayout());
        frame.getContentPane().add(mainSplit, BorderLayout.CENTER);
        frame.getContentPane().add(statusBar, BorderLayout.SOUTH);

        installKeyShortcuts();

        String savedRes = AppSettings.get().resolution;
        if ("Maximized".equals(savedRes)) {
            frame.setSize(FRAME_WIDTH, FRAME_HEIGHT);
            frame.setExtendedState(frame.getExtendedState() | JFrame.MAXIMIZED_BOTH);
        } else if (savedRes != null && savedRes.contains("x")) {
            String[] parts = savedRes.split("x");
            frame.setSize(Integer.parseInt(parts[0].trim()), Integer.parseInt(parts[1].trim()));
        } else {
            frame.setSize(FRAME_WIDTH, FRAME_HEIGHT);
        }
        frame.setLocationRelativeTo(null);
        frame.setVisible(true);
    }

    private static java.util.List<java.awt.Image> loadAppIcons() {
        java.util.List<java.awt.Image> icons = new ArrayList<>();
        for (String name : new String[]{"/icons/app-icon-64.png", "/icons/app-icon-128.png",
                "/icons/app-icon-256.png"}) {
            java.net.URL url = AnarCryGui.class.getResource(name);
            if (url != null) {
                icons.add(new javax.swing.ImageIcon(url).getImage());
            }
        }
        return icons;
    }

    private void wireSelectionDetail(FindingsTable table, FindingDetailPanel detail) {
        JTable jTable = table.getTable();
        jTable.getSelectionModel().addListSelectionListener(e -> {
            if (e.getValueIsAdjusting()) {
                return;
            }
            int viewRow = jTable.getSelectedRow();
            if (viewRow < 0) {
                detail.clear();
                return;
            }
            int modelRow = jTable.convertRowIndexToModel(viewRow);
            List<Finding> all = table.getFindings();
            if (modelRow >= 0 && modelRow < all.size()) {
                detail.show(all.get(modelRow));
            }
        });
    }

    private void installFindingDetailHandler(FindingsTable table) {
        JTable jTable = table.getTable();
        jTable.addMouseListener(new MouseAdapter() {

            @Override
            public void mouseClicked(MouseEvent e) {
                if (e.getClickCount() == 2) {
                    int viewRow = jTable.getSelectedRow();
                    if (viewRow < 0) {
                        return;
                    }
                    int modelRow = jTable.convertRowIndexToModel(viewRow);
                    List<Finding> all = table.getFindings();
                    if (modelRow >= 0 && modelRow < all.size()) {
                        new FindingDetailDialog(frame, all.get(modelRow), modulesPanel.getJwt()).setVisible(true);
                    }
                }
            }
        });
    }

    private void installKeyShortcuts() {
        KeyboardFocusManager.getCurrentKeyboardFocusManager().addKeyEventDispatcher(new KeyEventDispatcher() {

            @Override
            public boolean dispatchKeyEvent(KeyEvent e) {
                if (e.getID() != KeyEvent.KEY_PRESSED) {
                    return false;
                }
                if (frame == null || !frame.isActive()) {
                    return false;
                }
                Component focused = KeyboardFocusManager.getCurrentKeyboardFocusManager().getFocusOwner();
                boolean inText = focused instanceof JTextComponent;

                int code = e.getKeyCode();
                int mods = e.getModifiersEx();
                boolean noMods = mods == 0;

                boolean ctrl = (mods & InputEvent.CTRL_DOWN_MASK) == InputEvent.CTRL_DOWN_MASK
                        && (mods & InputEvent.SHIFT_DOWN_MASK) == 0;
                boolean ctrlShift = (mods
                        & (InputEvent.CTRL_DOWN_MASK | InputEvent.SHIFT_DOWN_MASK)) == (InputEvent.CTRL_DOWN_MASK
                                | InputEvent.SHIFT_DOWN_MASK);

                if (code >= KeyEvent.VK_F1 && code <= KeyEvent.VK_F8 && noMods) {
                    tabs.setSelectedIndex(code - KeyEvent.VK_F1);
                    return true;
                }
                if (ctrl && code == KeyEvent.VK_K) {
                    globalSearchDialog.showSearch();
                    return true;
                }
                if (ctrl && code == KeyEvent.VK_COMMA) {
                    openPreferences(null);
                    return true;
                }
                if (ctrlShift && code == KeyEvent.VK_P) {
                    PrivacyFilter.toggle();
                    return true;
                }

                if (inText) {
                    return false;
                }

                if (noMods && (code == KeyEvent.VK_E)) {
                    openExportDialog();
                    return true;
                }
                return false;
            }
        });
    }

    private void openExportDialog() {
        List<Finding> findings = new ArrayList<>(allFindings);
        if (findings.isEmpty()) {
            JOptionPane.showMessageDialog(frame, "No findings to export.", "Export", JOptionPane.WARNING_MESSAGE);
            return;
        }
        new ExportDialog(frame, findings, modulesPanel.getTarget()).setVisible(true);
    }

    private JMenuBar buildMenuBar() {
        JMenuBar bar = new JMenuBar();
        bar.add(buildFileMenu());
        bar.add(buildScanMenu());
        bar.add(buildExportMenu());
        bar.add(buildViewMenu());
        bar.add(buildHelpMenu());
        return bar;
    }

    private JMenu buildFileMenu() {
        JMenu menu = new JMenu("File");
        menu.setMnemonic(KeyEvent.VK_F);

        JMenuItem exit = new JMenuItem("Exit");
        exit.setAccelerator(KeyStroke.getKeyStroke(KeyEvent.VK_Q, InputEvent.CTRL_DOWN_MASK));
        exit.addActionListener(e -> dispose());
        menu.add(exit);

        return menu;
    }

    private JMenu buildScanMenu() {
        JMenu menu = new JMenu("Scan");
        menu.setMnemonic(KeyEvent.VK_S);

        JMenuItem start = new JMenuItem("Start Scan");
        start.setAccelerator(KeyStroke.getKeyStroke(KeyEvent.VK_ENTER, InputEvent.CTRL_DOWN_MASK));
        start.addActionListener(e -> startScanAction.run());
        menu.add(start);

        JMenuItem stop = new JMenuItem("Stop Scan");
        stop.setAccelerator(KeyStroke.getKeyStroke(KeyEvent.VK_PERIOD, InputEvent.CTRL_DOWN_MASK));
        stop.addActionListener(e -> controller.stopScan());
        menu.add(stop);

        return menu;
    }

    private JMenu buildExportMenu() {
        JMenu menu = new JMenu("Export");
        menu.setMnemonic(KeyEvent.VK_E);

        JMenuItem exportFindings = new JMenuItem("Export Findings...");
        exportFindings.setAccelerator(
                KeyStroke.getKeyStroke(KeyEvent.VK_E, InputEvent.CTRL_DOWN_MASK | InputEvent.SHIFT_DOWN_MASK));
        exportFindings.addActionListener(e -> openExportDialog());
        menu.add(exportFindings);

        return menu;
    }

    private JMenu buildViewMenu() {
        JMenu menu = new JMenu("View");
        menu.setMnemonic(KeyEvent.VK_V);

        JMenuItem privacyItem = new JMenuItem("Toggle Privacy Mode");
        privacyItem.setAccelerator(
                KeyStroke.getKeyStroke(KeyEvent.VK_P, InputEvent.CTRL_DOWN_MASK | InputEvent.SHIFT_DOWN_MASK));
        privacyItem.addActionListener(e -> PrivacyFilter.toggle());
        menu.add(privacyItem);

        JMenuItem toggleTheme = new JMenuItem("Toggle Theme");
        toggleTheme.setAccelerator(
                KeyStroke.getKeyStroke(KeyEvent.VK_T, InputEvent.CTRL_DOWN_MASK | InputEvent.SHIFT_DOWN_MASK));
        toggleTheme.addActionListener(e -> applyThemeToggle());
        menu.add(toggleTheme);

        menu.addSeparator();

        JMenuItem prefs = new JMenuItem("Preferences...");
        prefs.addActionListener(e -> openPreferences(null));
        menu.add(prefs);

        return menu;
    }

    private JMenu buildHelpMenu() {
        JMenu menu = new JMenu("Help");
        menu.setMnemonic(KeyEvent.VK_H);

        JMenuItem about = new JMenuItem("About AnarCry");
        about.addActionListener(e -> JOptionPane.showMessageDialog(frame,
                Version.label() + "\nSecurity Scanner\nAuthorized testing only.", "About",
                JOptionPane.INFORMATION_MESSAGE));
        menu.add(about);

        return menu;
    }

    private void applyThemeToggle() {
        AnarCryLaf.toggle();
        SwingUtilities.updateComponentTreeUI(frame);
        // modulesPanel is detached from the frame when non-scan tabs are active,
        // so updateComponentTreeUI misses it -- update it separately.
        if (!modulesPanel.isShowing()) {
            SwingUtilities.updateComponentTreeUI(modulesPanel);
        }
        AnarCryLaf.fireThemeChanged(frame);
        if (!modulesPanel.isShowing()) {
            AnarCryLaf.fireThemeChanged(modulesPanel);
        }
    }

    private void onTabChanged() {
        int idx = tabs.getSelectedIndex();
        if (SCAN_TAB_INDICES.contains(idx)) {
            if (!modulesPanel.equals(mainSplit.getLeftComponent())) {
                mainSplit.setLeftComponent(modulesPanel);
                mainSplit.setDividerLocation(MODULES_PANEL_WIDTH);
            }
        } else {
            if (!emptyPanel.equals(mainSplit.getLeftComponent())) {
                mainSplit.setLeftComponent(emptyPanel);
                mainSplit.setDividerLocation(0);
            }
        }
    }

    private void populateExplorersFromFindings(List<Finding> findings) {
        for (Finding f : findings) {
            if (!"Infra".equals(f.module())) {
                continue;
            }
            String endpoint = f.endpoint();
            String title = f.title();
            int colonIdx = endpoint.lastIndexOf(':');
            if (colonIdx <= 0) {
                continue;
            }
            String host = endpoint.substring(0, colonIdx);
            int port;
            try {
                port = Integer.parseInt(endpoint.substring(colonIdx + 1));
            } catch (NumberFormatException e) {
                continue;
            }

            if (title.contains("Redis")) {
                dbExplorerView.addDiscoveredService(host, port, "Redis");
            } else if (title.contains("MongoDB")) {
                dbExplorerView.addDiscoveredService(host, port, "MongoDB");
            } else if (title.contains("MySQL")) {
                dbExplorerView.addDiscoveredService(host, port, "MySQL");
            } else if (title.contains("PostgreSQL")) {
                dbExplorerView.addDiscoveredService(host, port, "PostgreSQL");
            } else if (title.contains("MSSQL")) {
                dbExplorerView.addDiscoveredService(host, port, "MSSQL");
            } else if (title.contains("Oracle")) {
                dbExplorerView.addDiscoveredService(host, port, "Oracle");
            } else if (title.contains("SSH")) {
                ftpExplorerView.addDiscoveredService(host, port, "SFTP");
            } else if (title.contains("FTP")) {
                ftpExplorerView.addDiscoveredService(host, port, "FTP");
            }
        }
    }

    private void resetSeverityCounts() {
        for (Severity s : Severity.values()) {
            severityCounts.put(s, 0);
        }
    }

    private void incrementSeverityCount(Severity severity) {
        SwingUtilities.invokeLater(() -> {
            severityCounts.merge(severity, 1, Integer::sum);
            statusBar.setSeverityCounts(severityCounts.getOrDefault(Severity.CRITICAL, 0),
                    severityCounts.getOrDefault(Severity.HIGH, 0), severityCounts.getOrDefault(Severity.MEDIUM, 0),
                    severityCounts.getOrDefault(Severity.LOW, 0), severityCounts.getOrDefault(Severity.INFO, 0));
        });
    }

    private void openPreferences(String category) {
        PreferencesDialog dlg = category != null
                ? new PreferencesDialog(frame, category)
                : new PreferencesDialog(frame);
        dlg.setOnApply(() -> {
            java.net.ProxySelector proxy = buildProxySelector(dlg);
            javax.net.ssl.SSLContext sslCtx = buildSslContext(dlg.getCertEntries(), dlg.getCustomCaCertPath(),
                    dlg.isKeepDefaultCa(), dlg.isSslVerificationEnabled());
            apiClientView.setNetworkConfig(proxy, sslCtx, dlg.isProxyEnabled());
        });
        dlg.setVisible(true);
    }

    private static java.net.ProxySelector buildProxySelector(PreferencesDialog dlg) {
        if (!dlg.isProxyEnabled() || dlg.getProxyHost().isBlank()) {
            return null;
        }
        String protocol = dlg.getProxyProtocol();
        java.net.Proxy.Type proxyType = "socks5".equalsIgnoreCase(protocol)
                ? java.net.Proxy.Type.SOCKS
                : java.net.Proxy.Type.HTTP;
        java.net.InetSocketAddress addr = new java.net.InetSocketAddress(dlg.getProxyHost(), dlg.getProxyPort());
        String user = dlg.getProxyUsername();
        char[] pass = dlg.getProxyPassword();
        if (user != null && !user.isBlank()) {
            java.net.Authenticator.setDefault(new java.net.Authenticator() {

                @Override
                protected java.net.PasswordAuthentication getPasswordAuthentication() {
                    if (getRequestorType() == RequestorType.PROXY) {
                        return new java.net.PasswordAuthentication(user, pass);
                    }
                    return null;
                }
            });
        }
        return new java.net.ProxySelector() {

            @Override
            public java.util.List<java.net.Proxy> select(java.net.URI uri) {
                return java.util.List.of(new java.net.Proxy(proxyType, addr));
            }

            @Override
            public void connectFailed(java.net.URI uri, java.net.SocketAddress sa, java.io.IOException ioe) {
            }
        };
    }

    private static javax.net.ssl.SSLContext buildSslContext(java.util.List<PreferencesDialog.CertEntry> certs,
            String caCertPath, boolean keepDefaultCa, boolean sslVerification) {
        try {
            if (!sslVerification) {
                javax.net.ssl.SSLContext sc = javax.net.ssl.SSLContext.getInstance("TLS");
                sc.init(null, new javax.net.ssl.TrustManager[]{new javax.net.ssl.X509TrustManager() {

                    @Override
                    public void checkClientTrusted(java.security.cert.X509Certificate[] chain, String authType) {
                    }

                    @Override
                    public void checkServerTrusted(java.security.cert.X509Certificate[] chain, String authType) {
                    }

                    @Override
                    public java.security.cert.X509Certificate[] getAcceptedIssuers() {
                        return new java.security.cert.X509Certificate[0];
                    }
                }}, new java.security.SecureRandom());
                return sc;
            }

            java.util.List<javax.net.ssl.KeyManager> allKeyManagers = new java.util.ArrayList<>();
            for (PreferencesDialog.CertEntry ce : certs) {
                if (!ce.enabled()) {
                    continue;
                }
                try {
                    javax.net.ssl.KeyManagerFactory kmf;
                    if ("PKCS12".equals(ce.type())) {
                        java.security.KeyStore ks = java.security.KeyStore.getInstance("PKCS12");
                        char[] pp = ce.passphrase().isEmpty() ? null : ce.passphrase().toCharArray();
                        try (java.io.FileInputStream fis = new java.io.FileInputStream(ce.certFile())) {
                            ks.load(fis, pp);
                        }
                        kmf = javax.net.ssl.KeyManagerFactory
                                .getInstance(javax.net.ssl.KeyManagerFactory.getDefaultAlgorithm());
                        kmf.init(ks, pp);
                    } else {
                        java.security.cert.CertificateFactory cf = java.security.cert.CertificateFactory
                                .getInstance("X.509");
                        java.security.cert.X509Certificate cert;
                        try (java.io.FileInputStream fis = new java.io.FileInputStream(ce.certFile())) {
                            cert = (java.security.cert.X509Certificate) cf.generateCertificate(fis);
                        }
                        java.security.PrivateKey pk = loadPemPrivateKey(ce.keyFile());
                        java.security.KeyStore ks = java.security.KeyStore.getInstance("JKS");
                        ks.load(null, null);
                        char[] pp = ce.passphrase().isEmpty()
                                ? "changeit".toCharArray()
                                : ce.passphrase().toCharArray();
                        ks.setKeyEntry(ce.domain(), pk, pp, new java.security.cert.Certificate[]{cert});
                        kmf = javax.net.ssl.KeyManagerFactory
                                .getInstance(javax.net.ssl.KeyManagerFactory.getDefaultAlgorithm());
                        kmf.init(ks, pp);
                    }
                    allKeyManagers.addAll(java.util.Arrays.asList(kmf.getKeyManagers()));
                } catch (Exception ex) {
                    System.err.println("Failed to load client cert for " + ce.domain() + ": " + ex.getMessage());
                }
            }

            javax.net.ssl.TrustManagerFactory tmf = javax.net.ssl.TrustManagerFactory
                    .getInstance(javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm());
            if (caCertPath != null && !caCertPath.isEmpty()
                    && java.nio.file.Files.exists(java.nio.file.Path.of(caCertPath))) {
                java.security.KeyStore ts = java.security.KeyStore.getInstance("JKS");
                ts.load(null, null);
                if (keepDefaultCa) {
                    javax.net.ssl.TrustManagerFactory defTmf = javax.net.ssl.TrustManagerFactory
                            .getInstance(javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm());
                    defTmf.init((java.security.KeyStore) null);
                    for (javax.net.ssl.TrustManager tm : defTmf.getTrustManagers()) {
                        if (tm instanceof javax.net.ssl.X509TrustManager xtm) {
                            for (java.security.cert.X509Certificate c : xtm.getAcceptedIssuers()) {
                                ts.setCertificateEntry(c.getSubjectX500Principal().getName(), c);
                            }
                        }
                    }
                }
                java.security.cert.CertificateFactory cf = java.security.cert.CertificateFactory.getInstance("X.509");
                try (java.io.FileInputStream fis = new java.io.FileInputStream(caCertPath)) {
                    int i = 0;
                    for (java.security.cert.Certificate c : cf.generateCertificates(fis)) {
                        ts.setCertificateEntry("custom-ca-" + i++, c);
                    }
                }
                tmf.init(ts);
            } else {
                tmf.init((java.security.KeyStore) null);
            }

            if (allKeyManagers.isEmpty() && (caCertPath == null || caCertPath.isEmpty())) {
                return null;
            }

            javax.net.ssl.SSLContext sc = javax.net.ssl.SSLContext.getInstance("TLS");
            javax.net.ssl.KeyManager[] kms = allKeyManagers.isEmpty()
                    ? null
                    : allKeyManagers.toArray(new javax.net.ssl.KeyManager[0]);
            sc.init(kms, tmf.getTrustManagers(), new java.security.SecureRandom());
            return sc;
        } catch (Exception ex) {
            System.err.println("Failed to build SSLContext: " + ex.getMessage());
            return null;
        }
    }

    private static java.security.PrivateKey loadPemPrivateKey(String path) throws Exception {
        String pem = java.nio.file.Files.readString(java.nio.file.Path.of(path));
        String base64 = pem.replaceAll("-----[A-Z ]+-----", "").replaceAll("\\s", "");
        byte[] der = java.util.Base64.getDecoder().decode(base64);
        java.security.spec.PKCS8EncodedKeySpec spec = new java.security.spec.PKCS8EncodedKeySpec(der);
        for (String algo : new String[]{"RSA", "EC", "Ed25519"}) {
            try {
                return java.security.KeyFactory.getInstance(algo).generatePrivate(spec);
            } catch (java.security.spec.InvalidKeySpecException ignored) {
            }
        }
        throw new java.security.spec.InvalidKeySpecException("Unsupported private key type in " + path);
    }

    private void dispose() {
        if (frame != null) {
            frame.dispose();
        }
    }
}
