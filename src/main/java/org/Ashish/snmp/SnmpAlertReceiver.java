package org.Ashish.snmp;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Properties;

public class SnmpAlertReceiver {
    private static final Logger LOG = LogManager.getLogger(SnmpAlertReceiver.class);

    public static void main(String[] args) throws Exception {
        String configPath = (args != null && args.length > 0) ? args[0] : "config.properties";
        Properties props = ConfigLoader.load(configPath);

        int port = Integer.parseInt(props.getProperty("receiver.port", "8080"));
        String contextPath = props.getProperty("receiver.path", "/snmp-alert");

        HttpServer server = HttpServer.create(new InetSocketAddress(port), 0);
        server.createContext(contextPath, new AlertHandler());
        server.setExecutor(null);
        server.start();
        LOG.info("SNMP alert receiver started on http://0.0.0.0:{}{}", Integer.valueOf(port), contextPath);
        Thread.currentThread().join();
    }

    static class AlertHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) {
            try {
                if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                    exchange.getResponseHeaders().add("Allow", "POST");
                    exchange.sendResponseHeaders(405, -1);
                    return;
                }
                String body = readBody(exchange.getRequestBody());
                LOG.info("Alert received: {}", body);

                String response = "{\"status\":\"ok\"}";
                byte[] bytes = response.getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().set("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, bytes.length);
                try (OutputStream os = exchange.getResponseBody()) {
                    os.write(bytes);
                }
            } catch (Exception e) {
                LOG.error("Error handling alert: {}", e.toString(), e);
                try { exchange.sendResponseHeaders(500, -1); } catch (Exception ignore) {}
            } finally {
                exchange.close();
            }
        }

        private String readBody(InputStream is) throws Exception {
            byte[] buf = new byte[8192];
            StringBuilder sb = new StringBuilder();
            int r;
            while ((r = is.read(buf)) != -1) {
                sb.append(new String(buf, 0, r, StandardCharsets.UTF_8));
            }
            return sb.toString();
        }
    }
}