import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const outputDir = path.join(__dirname, 'sample_pcaps');
if (!fs.existsSync(outputDir)) {
    fs.mkdirSync(outputDir);
}

// Global PCAP Header (24 bytes)
const pcapHeader = Buffer.from([
    0xd4, 0xc3, 0xb2, 0xa1, // Magic Number
    0x02, 0x00,             // Major Version
    0x04, 0x00,             // Minor Version
    0x00, 0x00, 0x00, 0x00, // Timezone
    0x00, 0x00, 0x00, 0x00, // Sigfigs
    0xff, 0xff, 0x00, 0x00, // Snaplen
    0x01, 0x00, 0x00, 0x00  // Network (1 = Ethernet)
]);

function createPacketRecord(packetData) {
    const tsSec = Math.floor(Date.now() / 1000);
    const tsUsec = 0;
    const inclLen = packetData.length;
    const origLen = packetData.length;

    const recordHeader = Buffer.alloc(16);
    recordHeader.writeUInt32LE(tsSec, 0);
    recordHeader.writeUInt32LE(tsUsec, 4);
    recordHeader.writeUInt32LE(inclLen, 8);
    recordHeader.writeUInt32LE(origLen, 12);

    return Buffer.concat([recordHeader, packetData]);
}

function hexToBuffer(hexString) {
    return Buffer.from(hexString.replace(/\s+/g, ''), 'hex');
}

// Very basic simulated port scan packet (Ethernet + IPv4 + TCP SYN)
// IPs: 192.168.1.100 -> 10.0.0.50
const scanPacketHex = "001122334455aabbccddeeff0800450000280000400040060000c0a801640a0000323039005000000000000000005002200000000000";

function generatePortScan() {
    const packets = [];
    for (let i = 0; i < 20; i++) {
        packets.push(createPacketRecord(hexToBuffer(scanPacketHex)));
    }

    const fileData = Buffer.concat([pcapHeader, ...packets]);
    fs.writeFileSync(path.join(outputDir, 'port_scan.pcap'), fileData);
    console.log("Created sample_pcaps/port_scan.pcap");
}

function generateBruteForce() {
    const packets = [];
    const brutePktHex = "001122334455aabbccddeeff08004500003c00004000400600000a000032c0a801640050303900000000000000005018200000000000" + Buffer.from("HTTP/1.1 401 Unauthorized\r\n\r\n").toString('hex');

    for (let i = 0; i < 8; i++) {
        packets.push(createPacketRecord(hexToBuffer(brutePktHex)));
    }

    const fileData = Buffer.concat([pcapHeader, ...packets]);
    fs.writeFileSync(path.join(outputDir, 'brute_force.pcap'), fileData);
    console.log("Created sample_pcaps/brute_force.pcap");
}

generatePortScan();
generateBruteForce();
console.log("Sample PCAPs generated.");
