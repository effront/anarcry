package gg.effront.anarcry.artex;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.annotations.SerializedName;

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

    // -- Persisted fields
    // -----------------------------------------------------------

    @SerializedName("base_url")
    private String baseUrlField = "";

    private String username = "ARTEX"; // NOSONAR S2068 -- default placeholder, user sets via config/env
    private String password = ""; // NOSONAR S2068 -- empty default, real value from artex.json or .env.local

    @SerializedName("connect_timeout_seconds")
    private int connectTimeoutField = 10;

    @SerializedName("read_timeout_seconds")
    private int readTimeoutField = 30;

    @SerializedName("mcp_enabled")
    private boolean mcpEnabledField = false;

    @SerializedName("mcp_port")
    private int mcpPortField = 9900;

    @SerializedName("mcp_max_concurrent")
    private int mcpMaxConcurrentField = 4;

    @SerializedName("auto_connect")
    private boolean autoConnectField = false;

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
        if ((baseUrlField == null || baseUrlField.isBlank()) && envUrl != null && !envUrl.isBlank()) {
            baseUrlField = envUrl;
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
        return new ArtexConfig(baseUrlField, username, password, connectTimeoutField, readTimeoutField);
    }

    /**
     * Returns true when the minimum required fields (base_url and password) are
     * set, meaning the middleware connection can be attempted.
     */
    public boolean isConfigured() {
        return baseUrlField != null && !baseUrlField.isBlank() && password != null && !password.isBlank();
    }

    // -- Accessors ---------------------------------------------------------------

    public String baseUrl() {
        return baseUrlField;
    }

    public void setBaseUrl(String baseUrl) {
        this.baseUrlField = baseUrl != null ? baseUrl : "";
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
        return connectTimeoutField;
    }

    public void setConnectTimeoutSeconds(int seconds) {
        this.connectTimeoutField = Math.max(1, Math.min(seconds, 120));
    }

    public int readTimeoutSeconds() {
        return readTimeoutField;
    }

    public void setReadTimeoutSeconds(int seconds) {
        this.readTimeoutField = Math.max(1, Math.min(seconds, 300));
    }

    public int mcpPort() {
        return mcpPortField;
    }

    public void setMcpPort(int port) {
        this.mcpPortField = Math.max(1024, Math.min(port, 65535));
    }

    public int mcpMaxConcurrent() {
        return mcpMaxConcurrentField;
    }

    public void setMcpMaxConcurrent(int max) {
        this.mcpMaxConcurrentField = Math.max(1, Math.min(max, 16));
    }

    public boolean mcpEnabled() {
        return mcpEnabledField;
    }

    public void setMcpEnabled(boolean enabled) {
        this.mcpEnabledField = enabled;
    }

    public boolean autoConnect() {
        return autoConnectField;
    }

    public void setAutoConnect(boolean auto) {
        this.autoConnectField = auto;
    }
}
