const fs = require('fs');
const PcapNgParser = require('pcap-ng-parser');
const pcapp = require('pcap-parser');
const db = require('./database');

async function analyzePcap(filePath) {
    return new Promise((resolve, reject) => {
        const isPcapNg = filePath.toLowerCase().endsWith('.pcapng');

        // Tracking states for detections
        const sourceIpPorts = {}; // source_ip -> Set(dest_port)
        const bruteForceTracker = {}; // source_ip -> count
        const connectionsTracker = {}; // unique connection keys -> data
        let highestSeverity = 'Low'; // Track the maximum severity in this file

        let packetCount = 0;

        const processPacketData = (buffer) => {
            packetCount++;

            // Simple packet parsing based on offsets
            // Ethernet header: 14 bytes
            if (buffer.length < 34) return; // Too short for IP header

            const protocolVersion = buffer[14] >> 4;
            if (protocolVersion !== 4) return; // Only process IPv4 for simplicity

            const ipHeaderLen = (buffer[14] & 0x0F) * 4;
            const ipProtocol = buffer[23]; // 6 for TCP, 17 for UDP

            const srcIp = `${buffer[26]}.${buffer[27]}.${buffer[28]}.${buffer[29]}`;
            const dstIp = `${buffer[30]}.${buffer[31]}.${buffer[32]}.${buffer[33]}`;

            const protocolStr = ipProtocol === 6 ? 'TCP' : (ipProtocol === 17 ? 'UDP' : 'Other');
            const connectionKey = `${srcIp}-${dstIp}-${protocolStr}`;
            if (!connectionsTracker[connectionKey]) {
                connectionsTracker[connectionKey] = { srcIp, dstIp, protocol: protocolStr, count: 0 };
            }
            connectionsTracker[connectionKey].count++;

            if (ipProtocol === 6) { // TCP
                const tcpOffset = 14 + ipHeaderLen;
                if (buffer.length < tcpOffset + 20) return; // Malformed TCP

                const srcPort = buffer.readUInt16BE(tcpOffset);
                const dstPort = buffer.readUInt16BE(tcpOffset + 2);
                const flags = buffer[tcpOffset + 13];

                // SYN flag is 0x02
                const isSyn = (flags & 0x02) !== 0;
                const isAck = (flags & 0x10) !== 0;

                // Detect Port Scanning (SYN without ACK to many ports)
                if (isSyn && !isAck) {
                    if (!sourceIpPorts[srcIp]) sourceIpPorts[srcIp] = new Set();
                    sourceIpPorts[srcIp].add(dstPort);
                }

                // Basic credential parsing: look for "Authorization: Basic" or plain-text credentials in payload
                const payloadOffset = tcpOffset + ((buffer[tcpOffset + 12] >> 4) * 4);
                if (payloadOffset < buffer.length) {
                    const payload = buffer.toString('ascii', payloadOffset);

                    if (payload.includes('Authorization: Basic')) {
                        reportAlert('Credential Leakage', 'High', srcIp, dstIp, 'Discovered unencrypted Basic Auth attempt over HTTP.');
                        highestSeverity = 'High';
                    } else if (payload.includes('USER ') && payload.includes('PASS ')) {
                        reportAlert('Credential Leakage', 'High', srcIp, dstIp, 'Discovered plain-text FTP/Telnet credentials.');
                        highestSeverity = 'High';
                    }

                    if (payload.includes('401 Unauthorized') || payload.includes('530 Login incorrect') || payload.includes('Failed password')) {
                        if (!bruteForceTracker[srcIp]) bruteForceTracker[srcIp] = 0;
                        bruteForceTracker[srcIp]++;
                    }
                }
            }
        };

        const onEnd = async () => {

            try {
                // Post-processing for aggregated detections
                await db.query('UPDATE stats SET total_packets = total_packets + ?', [packetCount]);

                // Detect Port Scanning thresholds
                for (const [srcIp, ports] of Object.entries(sourceIpPorts)) {
                    if (ports.size > 15) { // Threshold for scanning
                        await reportAlert('Port Scanning', 'Medium', srcIp, 'Multiple', `Detected SYN scans against ${ports.size} distinct ports.`);
                        if (highestSeverity === 'Low') highestSeverity = 'Medium';
                    }
                }

                // Log network connections
                for (const key of Object.keys(connectionsTracker)) {
                    const conn = connectionsTracker[key];
                    await db.query(
                        `INSERT INTO connections (source_ip, target_ip, protocol, packet_count) VALUES (?, ?, ?, ?)
                         ON DUPLICATE KEY UPDATE packet_count = packet_count + VALUES(packet_count)`,
                        [conn.srcIp, conn.dstIp, conn.protocol, conn.count]
                    );
                }

                // Detect Brute Force thresholds
                for (const [srcIp, attempts] of Object.entries(bruteForceTracker)) {
                    if (attempts > 5) { // Threshold for brute force
                        await reportAlert('Brute Force', 'High', srcIp, 'Multiple', `Detected ${attempts} failed authentication attempts.`);
                        highestSeverity = 'High';
                    }
                }

                // Ensure the Threat Intel table is populated for every upload
                await reportAlert('Info', 'Low', 'System', 'System', `Successfully analyzed PCAP. Processed ${packetCount} total packets.`);
            } catch (err) {
                console.error("DB update error", err);
            }

            resolve(highestSeverity);
        };

        if (isPcapNg) {
            const pcapNgParser = new PcapNgParser();

            pcapNgParser.on('data', (block) => {
                if (block.type === 6) { // Enhanced Packet Block
                    processPacketData(block.data);
                }
            });

            pcapNgParser.on('close', onEnd);

            pcapNgParser.on('error', (err) => {
                console.error("PCAPNG parsing error", err);
                reject(err);
            });

            fs.createReadStream(filePath).pipe(pcapNgParser);
        } else {
            const parser = pcapp.parse(filePath);
            parser.on('packet', (packet) => processPacketData(packet.data));
            parser.on('end', onEnd);
            parser.on('error', (err) => {
                console.error("PCAP parsing error", err);
                reject(err);
            });
        }
    });
}

async function reportAlert(type, severity, source_ip, target_ip, description) {
    try {
        await db.query(
            `INSERT INTO alerts (type, severity, source_ip, target_ip, description) VALUES (?, ?, ?, ?, ?)`,
            [type, severity, source_ip, target_ip, description]
        );
    } catch (err) {
        console.error("Error inserting alert", err);
    }
}

module.exports = { analyzePcap };
