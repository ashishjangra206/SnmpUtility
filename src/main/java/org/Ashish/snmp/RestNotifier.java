package org.Ashish.snmp;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

final class RestNotifier {
    private static final Logger LOG = LogManager.getLogger(RestNotifier.class);
    private final String endpoint;
    private final int connectTimeoutMs;
    private final int readTimeoutMs;
    private final ExecutorService pool = Executors.newFixedThreadPool(4);

    RestNotifier(String endpoint) {
        this(endpoint, 5000, 8000);
    }

    RestNotifier(String endpoint, int connectTimeoutMs, int readTimeoutMs) {
        this.endpoint = endpoint;
        this.connectTimeoutMs = connectTimeoutMs;
        this.readTimeoutMs = readTimeoutMs;
    }

    void sendAsync(final String oid, final String name, final String value, final String source) {
        pool.submit(new Runnable() {
            @Override public void run() {
                send(oid, name, value, source);
            }
        });
    }

    void send(String oid, String name, String value, String source) {
        HttpURLConnection conn = null;
        try {
            URL url = new URL(endpoint);
            conn = (HttpURLConnection) url.openConnection();
            conn.setConnectTimeout(connectTimeoutMs);
            conn.setReadTimeout(readTimeoutMs);
            conn.setRequestMethod("POST");
            conn.setRequestProperty("Content-Type", "application/json");
            conn.setDoOutput(true);

            String payload = buildJson(oid, name, value, source);
            byte[] data = payload.getBytes("UTF-8");

            OutputStream os = conn.getOutputStream();
            os.write(data);
            os.flush();
            os.close();

            int code = conn.getResponseCode();
            LOG.info("REST notified for OID {} ({}), HTTP {}", oid, name, Integer.valueOf(code));
        } catch (Exception ex) {
            LOG.error("REST notify failed for OID {} ({}): {}", oid, name, ex.toString(), ex);
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    void shutdown() {
        try {
            pool.shutdown();
            pool.awaitTermination(5, TimeUnit.SECONDS);
        } catch (InterruptedException ignore) {
        }
    }

    private static String buildJson(String oid, String name, String value, String source) {
        return "{"
            + "\"oid\":\"" + esc(oid) + "\","
            + "\"name\":\"" + esc(name) + "\","
            + "\"value\":\"" + esc(value) + "\","
            + "\"source\":\"" + esc(source) + "\","
            + "\"ts\":" + System.currentTimeMillis()
            + "}";
    }

    private static String esc(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }
}