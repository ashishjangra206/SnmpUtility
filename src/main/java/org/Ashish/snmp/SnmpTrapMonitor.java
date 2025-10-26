package org.Ashish.snmp;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.snmp4j.CommandResponder;
import org.snmp4j.CommandResponderEvent;
import org.snmp4j.PDU;
import org.snmp4j.Snmp;
import org.snmp4j.TransportMapping;
import org.snmp4j.mp.MPv1;
import org.snmp4j.mp.MPv2c;
import org.snmp4j.mp.MPv3;
import org.snmp4j.security.SecurityModels;
import org.snmp4j.security.SecurityProtocols;
import org.snmp4j.security.USM;
import org.snmp4j.smi.OctetString;
import org.snmp4j.smi.UdpAddress;
import org.snmp4j.smi.VariableBinding;
import org.snmp4j.transport.DefaultUdpTransportMapping;

import java.util.Date;
import java.util.Map;
import java.util.Properties;
import java.util.Vector;
import java.util.concurrent.ConcurrentHashMap;

public class SnmpTrapMonitor implements CommandResponder {
    private static final Logger LOG = LogManager.getLogger(SnmpTrapMonitor.class);

    private final Map<String, String> monitoredOids;
    private final Map<String, String> lastValues = new ConcurrentHashMap<String, String>();
    private final RestNotifier notifier;
    private final String bindAddr;
    private final int bindPort;

    private Snmp snmp;

    public SnmpTrapMonitor(Properties props) throws Exception {
        this.monitoredOids = ConfigLoader.loadOids(props);
        String endpoint = props.getProperty("rest.endpoint", "http://localhost:8080/snmp-alert");
        this.notifier = new RestNotifier(endpoint);
        this.bindAddr = props.getProperty("snmp.trap.address", "0.0.0.0");
        this.bindPort = Integer.parseInt(props.getProperty("snmp.trap.port", "161")); // default 161
    }

    public void start() throws Exception {
        UdpAddress addr = new UdpAddress(this.bindAddr + "/" + this.bindPort);
        TransportMapping<UdpAddress> transport = new DefaultUdpTransportMapping(addr);
        this.snmp = new Snmp(transport);

        this.snmp.getMessageDispatcher().addMessageProcessingModel(new MPv1());
        this.snmp.getMessageDispatcher().addMessageProcessingModel(new MPv2c());
        this.snmp.getMessageDispatcher().addMessageProcessingModel(new MPv3());

        USM usm = new USM(SecurityProtocols.getInstance(), new OctetString(MPv3.createLocalEngineID()), 0);
        SecurityModels.getInstance().addSecurityModel(usm);

        this.snmp.addCommandResponder(this);
        transport.listen();

        LOG.info("Trap listener on {}:{}, monitoring {} OIDs",
                this.bindAddr, Integer.valueOf(this.bindPort), Integer.valueOf(this.monitoredOids.size()));
    }

    public void stop() {
        try {
            if (snmp != null) snmp.close();
            notifier.shutdown();
            LOG.info("Trap listener stopped");
        } catch (Exception ex) {
            LOG.error("Error during stop: {}", ex.toString(), ex);
        }
    }

    @Override
    public void processPdu(CommandResponderEvent event) {
        try {
            if (event == null || event.getPDU() == null) return;

            PDU pdu = event.getPDU();
            @SuppressWarnings("unchecked")
            Vector<? extends VariableBinding> vbs = (Vector<? extends VariableBinding>) pdu.getVariableBindings();
            if (vbs == null) return;

            String from = String.valueOf(event.getPeerAddress());
            LOG.info("Trap received from {} type={} at {}", from, Integer.valueOf(pdu.getType()), new Date());

            for (int i = 0; i < vbs.size(); i++) {
                VariableBinding vb = vbs.get(i);
                String oid = vb.getOid().toString();
                String val = vb.getVariable() == null ? "" : vb.getVariable().toString();

                if (!monitoredOids.containsKey(oid)) {
                    LOG.debug("OID not monitored: {} -> {}", oid, val);
                    continue;
                }

                String prev = lastValues.get(oid);
                if (prev == null || !prev.equals(val)) {
                    lastValues.put(oid, val);
                    String name = monitoredOids.get(oid);
                    LOG.info("Change detected: {} ({}) '{}' -> '{}'", name, oid, prev, val);
                    notifier.sendAsync(oid, name, val, from);
                } else {
                    LOG.debug("No change for {} ({}): '{}'", monitoredOids.get(oid), oid, val);
                }
            }
        } catch (Exception ex) {
            LOG.error("Error processing PDU: {}", ex.toString(), ex);
        }
    }

    public static void main(String[] args) throws Exception {
        String configPath = (args != null && args.length > 0) ? args[0] : "config.properties";
        Properties props = ConfigLoader.load(configPath);

        final SnmpTrapMonitor monitor = new SnmpTrapMonitor(props);
        monitor.start();

        Runtime.getRuntime().addShutdownHook(new Thread(new Runnable() {
            @Override public void run() { monitor.stop(); }
        }));

        // Keep alive
        Thread.currentThread().join();
    }
}