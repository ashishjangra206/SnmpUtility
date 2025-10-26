package org.Ashish.snmp;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import java.io.FileInputStream;
import java.io.InputStream;
import java.util.HashMap;
import java.util.Map;
import java.util.Properties;

public final class ConfigLoader {
    private static final Logger LOG = LogManager.getLogger(ConfigLoader.class);

    private ConfigLoader() {}

    public static Properties load(String pathOrClasspath) throws Exception {
        Properties p = new Properties();

        // Try filesystem path first
        try (InputStream in = new FileInputStream(pathOrClasspath)) {
            p.load(in);
            LOG.info("Loaded config from file: {}", pathOrClasspath);
            return p;
        } catch (Exception ignore) {
            LOG.debug("Config not found at filesystem path: {}", pathOrClasspath);
        }

        // Fallback to classpath
        try (InputStream in = ConfigLoader.class.getClassLoader().getResourceAsStream(pathOrClasspath)) {
            if (in != null) {
                p.load(in);
                LOG.info("Loaded config from classpath: {}", pathOrClasspath);
                return p;
            }
        } catch (Exception e) {
            LOG.error("Failed loading config from classpath: {}", e.toString(), e);
        }

        throw new IllegalArgumentException("Unable to load config: " + pathOrClasspath);
    }

    public static Map<String, String> loadOids(Properties props) {
        Map<String, String> oids = new HashMap<String, String>();
        for (String key : props.stringPropertyNames()) {
            if (key != null && key.startsWith("oid.")) {
                String oid = key.substring("oid.".length()).trim();
                String name = props.getProperty(key, "").trim();
                if (!oid.isEmpty()) {
                    oids.put(oid, name.isEmpty() ? oid : name);
                }
            }
        }
        LOG.info("Configured OIDs: {}", Integer.valueOf(oids.size()));
        return oids;
    }
}