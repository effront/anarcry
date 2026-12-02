package gg.effront.anarcry.artex;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Persistence layer for ARTEX middleware configuration. Loads and saves
 * connection settings to {@code ~/.anarcry/artex.json}.
 *
 * <p>
 * Fields map to the ARTEX middleware (generic MCP gateway) connection -- not
 * AnarCry-specific. Other applications can connect to the same middleware.
 */
public final class ArtexConfigStore {

    private static final Path CONFIG_DIR = Path.of(System.getProperty("user.home"), ".anarcry");
    private static final Path CONFIG_FILE = CONFIG_DIR.resolve("artex.json");
    private static final Gson GSON = new GsonBuilder().setPrettyPrinting().create();

    // -- Persisted fields (snake_case for JSON) ----------------------------------

    private String base_url = "";
    private String username = "ARTEX";
    private String password = "";
    private int connect_timeout_seconds = 10;
    private int read_timeout_seconds = 30;
    private boolean mcp_enabled = false;
    private int mcp_port = 9900;
    private int mcp_max_concurrent = 4;
    private boolean auto_connect = false;

    // -- Factory / persistence ---------------------------------------------------

    /** Load config from disk, or return defaults if the file does not exist. */
    public static ArtexConfigStore load() {
        if (!Files.exists(CONFIG_FILE)) {
            return new ArtexConfigStore();
        }
        try {
            String json = Files.readString(CONFIG_FILE);
            ArtexConfigStore store = GSON.fromJson(json, ArtexConfigStore.class);
            return store != null ? store : new ArtexConfigStore();
        } catch (IOException | com.google.gson.JsonSyntaxException e) {
            System.err.println("[!] Failed to load artex.json: " + e.getMessage());
            return new ArtexConfigStore();
        }
    }

    /**
     * Merge values from .env.local (via EnvLoader) into this store. Only overwrites
     * fields that are currently empty/default and that the env provides non-blank
     * values for. This lets persisted artex.json take precedence while .env.local
     * seeds the initial config.
     */
    public void mergeFromEnv(String envUrl, String envUser, String envPassword) {
        if ((base_url == null || base_url.isBlank()) && envUrl != null && !envUrl.isBlank()) {
            base_url = envUrl;
        }
        if (("ARTEX".equals(username) || username == null || username.isBlank()) && envUser != null
                && !envUser.isBlank()) {
            username = envUser;
        }
        if ((password == null || password.isBlank()) && envPassword != null && !envPassword.isBlank()) {
            password = envPassword;
        }
    }

    /** Persist current settings to ~/.anarcry/artex.json. */
    public void save() throws IOException {
        Files.createDirectories(CONFIG_DIR);
        Files.writeString(CONFIG_FILE, GSON.toJson(this));
    }

    /** Convert to the existing {@link ArtexConfig} record used by ArtexClient. */
    public ArtexConfig toArtexConfig() {
        return new ArtexConfig(base_url, username, password, connect_timeout_seconds, read_timeout_seconds);
    }

    /**
     * Returns true when the minimum required fields (base_url and password) are
     * set, meaning the middleware connection can be attempted.
     */
    public boolean isConfigured() {
        return base_url != null && !base_url.isBlank() && password != null && !password.isBlank();
    }

    // -- Accessors ---------------------------------------------------------------

    public String baseUrl() {
        return base_url;
    }

    public void setBaseUrl(String baseUrl) {
        this.base_url = baseUrl != null ? baseUrl : "";
    }

    public String username() {
        return username;
    }

    public void setUsername(String username) {
        this.username = username != null ? username : "ARTEX";
    }

    public String password() {
        return password;
    }

    public void setPassword(String password) {
        this.password = password != null ? password : "";
    }

    public int connectTimeoutSeconds() {
        return connect_timeout_seconds;
    }

    public void setConnectTimeoutSeconds(int seconds) {
        this.connect_timeout_seconds = Math.max(1, Math.min(seconds, 120));
    }

    public int readTimeoutSeconds() {
        return read_timeout_seconds;
    }

    public void setReadTimeoutSeconds(int seconds) {
        this.read_timeout_seconds = Math.max(1, Math.min(seconds, 300));
    }

    public int mcpPort() {
        return mcp_port;
    }

    public void setMcpPort(int port) {
        this.mcp_port = Math.max(1024, Math.min(port, 65535));
    }

    public int mcpMaxConcurrent() {
        return mcp_max_concurrent;
    }

    public void setMcpMaxConcurrent(int max) {
        this.mcp_max_concurrent = Math.max(1, Math.min(max, 16));
    }

    public boolean mcpEnabled() {
        return mcp_enabled;
    }

    public void setMcpEnabled(boolean enabled) {
        this.mcp_enabled = enabled;
    }

    public boolean autoConnect() {
        return auto_connect;
    }

    public void setAutoConnect(boolean auto) {
        this.auto_connect = auto;
    }
}
