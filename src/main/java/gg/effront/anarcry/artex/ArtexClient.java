package gg.effront.anarcry.artex;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Java HTTP client for the ARTEX pentest platform REST API.
 *
 * <p>
 * Thread-safe -- a single instance can be shared across virtual threads. Uses
 * JWT bearer auth with automatic re-login on 401. Implements
 * {@link ArtexClientApi} with CompletableFuture-wrapped async methods.
 */
public class ArtexClient implements ArtexClientApi {

    private final ArtexConfig config;
    private final HttpClient httpClient;
    private final Gson gson;
    private final Duration readTimeout;

    // JWT state -- guarded by tokenLock for thread safety
    private final ReentrantLock tokenLock = new ReentrantLock();
    private volatile String token;

    public ArtexClient(ArtexConfig config) {
        this.config = config;
        this.gson = new Gson();
        this.readTimeout = Duration.ofSeconds(config.readTimeoutSeconds());
        this.httpClient = HttpClient.newBuilder().version(HttpClient.Version.HTTP_2)
                .connectTimeout(Duration.ofSeconds(config.connectTimeoutSeconds()))
                .followRedirects(HttpClient.Redirect.NORMAL).build();
    }

    // -- Authentication -----------------------------------------------------------

    /** Authenticate against ARTEX and store the JWT token. */
    public void login() {
        tokenLock.lock();
        try {
            JsonObject body = new JsonObject();
            body.addProperty("username", config.username());
            body.addProperty("password", config.password());

            HttpResponse<String> resp = sendRaw("POST", "/api/auth/login",
                    HttpRequest.BodyPublishers.ofString(gson.toJson(body)), false);

            if (resp.statusCode() != 200) {
                throw new ArtexException("Login failed (HTTP " + resp.statusCode() + ")", resp.statusCode(),
                        resp.body());
            }

            JsonObject json = gson.fromJson(resp.body(), JsonObject.class);
            if (json == null || !json.has("token")) {
                throw new ArtexException("Login response missing 'token' field", resp.statusCode(), resp.body());
            }
            this.token = json.get("token").getAsString();
        } catch (ArtexException e) {
            throw e;
        } catch (Exception e) {
            throw new ArtexException("Login failed: " + e.getMessage(), e);
        } finally {
            tokenLock.unlock();
        }
    }

    /** Returns true if the client currently holds a JWT token. */
    public boolean isAuthenticated() {
        return token != null && !token.isBlank();
    }

    // -- Tasks (ArtexClientApi) ---------------------------------------------------

    @Override
    public CompletableFuture<String> createTask(String name, String description, String goal) {
        return CompletableFuture.supplyAsync(() -> {
            JsonObject body = new JsonObject();
            body.addProperty("description", description);
            body.addProperty("goal", goal);
            if (name != null && !name.isBlank()) {
                body.addProperty("name", name);
            }

            HttpResponse<String> resp = execute("POST", "/api/tasks",
                    HttpRequest.BodyPublishers.ofString(gson.toJson(body)));

            JsonObject json = gson.fromJson(resp.body(), JsonObject.class);
            if (json != null && json.has("id")) {
                return json.get("id").getAsString();
            }
            throw new ArtexException("createTask response missing 'id' field", resp.statusCode(), resp.body());
        });
    }

    @Override
    public CompletableFuture<Void> setScope(String taskId, JsonObject scopeConfig) {
        return CompletableFuture.runAsync(() -> execute("POST", "/api/tasks/" + taskId + "/scope",
                HttpRequest.BodyPublishers.ofString(gson.toJson(scopeConfig))));
    }

    @Override
    public CompletableFuture<JsonObject> getTaskStatus(String taskId) {
        return CompletableFuture.supplyAsync(() -> {
            HttpResponse<String> resp = execute("GET", "/api/tasks/" + taskId, null);
            return gson.fromJson(resp.body(), JsonObject.class);
        });
    }

    /** Transition task to running state via POST /api/active. */
    @Override
    public CompletableFuture<Void> startTask(String taskId) {
        return CompletableFuture.runAsync(() -> {
            JsonObject body = new JsonObject();
            body.addProperty("id", taskId);
            execute("POST", "/api/active", HttpRequest.BodyPublishers.ofString(gson.toJson(body)));
        });
    }

    /** Pause a running task via POST /api/tasks/{id}/control. */
    @Override
    public CompletableFuture<Void> pauseTask(String taskId) {
        return CompletableFuture.runAsync(() -> {
            JsonObject body = new JsonObject();
            body.addProperty("action", "pause");
            execute("POST", "/api/tasks/" + taskId + "/control",
                    HttpRequest.BodyPublishers.ofString(gson.toJson(body)));
        });
    }

    /** Resume a paused task via POST /api/tasks/{id}/control. */
    @Override
    public CompletableFuture<Void> resumeTask(String taskId) {
        return CompletableFuture.runAsync(() -> {
            JsonObject body = new JsonObject();
            body.addProperty("action", "resume");
            execute("POST", "/api/tasks/" + taskId + "/control",
                    HttpRequest.BodyPublishers.ofString(gson.toJson(body)));
        });
    }

    /** Stop a task via POST /api/tasks/{id}/control. */
    @Override
    public CompletableFuture<Void> stopTask(String taskId) {
        return CompletableFuture.runAsync(() -> {
            JsonObject body = new JsonObject();
            body.addProperty("action", "stop");
            execute("POST", "/api/tasks/" + taskId + "/control",
                    HttpRequest.BodyPublishers.ofString(gson.toJson(body)));
        });
    }

    // -- Findings (ArtexClientApi) ------------------------------------------------

    /** Push findings via POST /api/exploration/findings with task_id in body. */
    @Override
    public CompletableFuture<Void> pushFindings(String taskId, JsonArray findings) {
        return CompletableFuture.runAsync(() -> {
            JsonObject body = new JsonObject();
            body.addProperty("task_id", taskId);
            body.add("findings", findings);
            execute("POST", "/api/exploration/findings", HttpRequest.BodyPublishers.ofString(gson.toJson(body)));
        });
    }

    @Override
    public CompletableFuture<JsonArray> pullFindings(String taskId) {
        return CompletableFuture.supplyAsync(() -> {
            HttpResponse<String> resp = execute("GET", "/api/exploration/findings?task=" + taskId, null);
            JsonObject json = gson.fromJson(resp.body(), JsonObject.class);
            if (json != null && json.has("findings")) {
                return json.getAsJsonArray("findings");
            }
            return new JsonArray();
        });
    }

    // -- Assets (ArtexClientApi) --------------------------------------------------

    /** Push assets via POST /api/assets with task_id wrapper. */
    @Override
    public CompletableFuture<Void> pushAssets(String taskId, JsonArray assets) {
        return CompletableFuture.runAsync(() -> {
            JsonObject body = new JsonObject();
            body.addProperty("task_id", taskId);
            body.add("assets", assets);
            execute("POST", "/api/assets", HttpRequest.BodyPublishers.ofString(gson.toJson(body)));
        });
    }

    // -- Health (ArtexClientApi) --------------------------------------------------

    @Override
    public CompletableFuture<Boolean> ping() {
        return CompletableFuture.supplyAsync(() -> {
            try {
                HttpResponse<String> resp = execute("GET", "/api/health", null);
                return resp.statusCode() == 200;
            } catch (ArtexException e) {
                return false;
            }
        });
    }

    @Override
    public CompletableFuture<List<String>> supportedVulnClasses() {
        return CompletableFuture.supplyAsync(() -> {
            HttpResponse<String> resp = execute("GET", "/api/exploration/vulnclasses", null);
            JsonArray arr = gson.fromJson(resp.body(), JsonArray.class);
            List<String> classes = new ArrayList<>();
            if (arr != null) {
                for (JsonElement elem : arr) {
                    classes.add(elem.getAsString());
                }
            }
            return classes;
        });
    }

    // -- Internal HTTP layer ------------------------------------------------------

    /**
     * Execute an authenticated API call with automatic 401 re-login retry. On first
     * 401, login() is called and the request is retried exactly once.
     */
    private HttpResponse<String> execute(String method, String path, HttpRequest.BodyPublisher bodyPublisher) {
        ensureAuthenticated();
        try {
            HttpResponse<String> resp = sendRaw(method, path, bodyPublisher, true);

            // Auto re-login on 401 and retry once
            if (resp.statusCode() == 401) {
                login();
                resp = sendRaw(method, path, bodyPublisher, true);
                if (resp.statusCode() == 401) {
                    throw new ArtexException("Authentication failed after re-login", 401, resp.body());
                }
            }

            if (resp.statusCode() >= 400) {
                throw new ArtexException(method + " " + path + " failed (HTTP " + resp.statusCode() + ")",
                        resp.statusCode(), resp.body());
            }
            return resp;
        } catch (ArtexException e) {
            throw e;
        } catch (Exception e) {
            throw new ArtexException(method + " " + path + " failed: " + e.getMessage(), e);
        }
    }

    private void ensureAuthenticated() {
        if (!isAuthenticated()) {
            login();
        }
    }

    /**
     * Send a raw HTTP request to the ARTEX API.
     *
     * @param method
     *            HTTP method
     * @param path
     *            API path (e.g. "/api/tasks")
     * @param bodyPublisher
     *            request body (null for GET)
     * @param withAuth
     *            true to include Authorization header
     */
    private HttpResponse<String> sendRaw(String method, String path, HttpRequest.BodyPublisher bodyPublisher,
            boolean withAuth) throws Exception {

        HttpRequest.Builder builder = HttpRequest.newBuilder().uri(URI.create(config.baseUrl() + path))
                .timeout(readTimeout).header("Content-Type", "application/json").header("Accept", "application/json");

        if (withAuth && token != null) {
            builder.header("Authorization", "Bearer " + token);
        }

        if (bodyPublisher == null) {
            builder.GET();
        } else {
            builder.method(method, bodyPublisher);
        }

        return httpClient.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }

    /** Close the underlying HTTP client. */
    public void close() {
        httpClient.close();
    }
}
