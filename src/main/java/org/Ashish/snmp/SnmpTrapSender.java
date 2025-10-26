package org.Ashish.snmp;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.snmp4j.CommunityTarget;
import org.snmp4j.PDU;
import org.snmp4j.Snmp;
import org.snmp4j.TransportMapping;
import org.snmp4j.mp.SnmpConstants;
import org.snmp4j.smi.Address;
import org.snmp4j.smi.GenericAddress;
import org.snmp4j.smi.OID;
import org.snmp4j.smi.OctetString;
import org.snmp4j.smi.TimeTicks;
import org.snmp4j.smi.VariableBinding;
import org.snmp4j.transport.DefaultUdpTransportMapping;

import java.lang.management.ManagementFactory;
import java.util.Properties;

public class SnmpTrapSender {
    private static final Logger LOG = LogManager.getLogger(SnmpTrapSender.class);

    public static void main(String[] args) throws Exception {
        String configPath = (args != null && args.length > 0) ? args[0] : "config.properties";
        Properties props = ConfigLoader.load(configPath);

        String host = props.getProperty("sender.host", "127.0.0.1");
        int port = Integer.parseInt(props.getProperty("sender.port", "161"));
        String community = props.getProperty("sender.community", "public");
        String oid = props.getProperty("sender.oid", "1.3.6.1.2.1.1.5.0");
        String value = props.getProperty("sender.value", "Host-" + System.currentTimeMillis());

        Address targetAddress = GenericAddress.parse("udp:" + host + "/" + port);

        TransportMapping<?> transport = new DefaultUdpTransportMapping();
        Snmp snmp = new Snmp(transport);
        transport.listen();

        CommunityTarget target = new CommunityTarget();
        target.setCommunity(new OctetString(community));
        target.setVersion(SnmpConstants.version2c);
        target.setAddress(targetAddress);
        target.setRetries(1);
        target.setTimeout(1500);

        long uptimeMs = ManagementFactory.getRuntimeMXBean().getUptime();
        long ticks = uptimeMs / 10; // hundredths of a second, fits into Unsigned32

        PDU pdu = new PDU();
        pdu.setType(PDU.NOTIFICATION);
        pdu.add(new VariableBinding(SnmpConstants.sysUpTime, new TimeTicks(ticks)));
        pdu.add(new VariableBinding(SnmpConstants.snmpTrapOID, new OID("1.3.6.1.6.3.1.1.5.3"))); // example: linkDown
        pdu.add(new VariableBinding(new OID(oid), new OctetString(value)));

        snmp.send(pdu, target);
        snmp.close();
        LOG.info("Test trap sent to {}:{} => {} = {}", host, Integer.valueOf(port), oid, value);
    }
}