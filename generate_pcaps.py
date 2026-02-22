import os
try:
    from scapy.all import Ether, IP, TCP, Raw, wrpcap
except ImportError:
    print("Scapy not found. Please install it using: pip install scapy")
    exit(1)

output_dir = "sample_pcaps"
os.makedirs(output_dir, exist_ok=True)

def generate_normal_traffic():
    print("Generating normal HTTP traffic...")
    packets = []
    # 3 legitimate simulated HTTP requests
    for i in range(3):
        src_port = 50000 + i
        # Simulate SYN, SYN-ACK, ACK
        syn = Ether()/IP(src="192.168.1.100", dst="10.0.0.50")/TCP(sport=src_port, dport=80, flags="S")
        syn_ack = Ether()/IP(src="10.0.0.50", dst="192.168.1.100")/TCP(sport=80, dport=src_port, flags="SA")
        ack = Ether()/IP(src="192.168.1.100", dst="10.0.0.50")/TCP(sport=src_port, dport=80, flags="A")
        
        # Simulated HTTP GET
        http_req = Ether()/IP(src="192.168.1.100", dst="10.0.0.50")/TCP(sport=src_port, dport=80, flags="PA")/Raw(load=f"GET /index{i}.html HTTP/1.1\r\nHost: 10.0.0.50\r\n\r\n")
        
        packets.extend([syn, syn_ack, ack, http_req])
    
    wrpcap(os.path.join(output_dir, "normal_traffic.pcap"), packets)
    print(" Created normal_traffic.pcap")

def generate_port_scan():
    print("Generating SYN port scan...")
    packets = []
    src = "10.10.10.200"
    dst = "192.168.5.50"
    
    # Send SYN packets to 50 random ports to trigger port scan detection
    for port in range(1, 21):
        syn = Ether()/IP(src=src, dst=dst)/TCP(sport=12345, dport=port, flags="S")
        packets.append(syn)
        
    wrpcap(os.path.join(output_dir, "port_scan.pcap"), packets)
    print(" Created port_scan.pcap")

def generate_brute_force():
    print("Generating brute-force traffic...")
    packets = []
    src = "172.16.0.5"
    dst = "10.0.0.10"
    
    # Simulate failed logins (HTTP 401 Unauthorized responses) to trigger brute force alert
    for i in range(8): # > 5 will trigger high priority alert
        src_port = 40000 + i
        # The script looks for '401 Unauthorized' in the raw payload
        resp = Ether()/IP(src=dst, dst=src)/TCP(sport=80, dport=src_port, flags="PA")/Raw(load="HTTP/1.1 401 Unauthorized\r\n\r\n")
        packets.append(resp)
        
    wrpcap(os.path.join(output_dir, "brute_force.pcap"), packets)
    print(" Created brute_force.pcap")

def generate_credential_leak():
    print("Generating plain-text credential leak...")
    packets = []
    
    # FTP Login
    ftp_user = Ether()/IP(src="192.168.1.55", dst="192.168.1.1")/TCP(sport=5555, dport=21, flags="PA")/Raw(load="USER admin\r\n")
    ftp_pass = Ether()/IP(src="192.168.1.55", dst="192.168.1.1")/TCP(sport=5555, dport=21, flags="PA")/Raw(load="PASS secret123\r\n")
    
    packets.extend([ftp_user, ftp_pass])
    
    wrpcap(os.path.join(output_dir, "credential_leak.pcap"), packets)
    print(" Created credential_leak.pcap")

if __name__ == "__main__":
    generate_normal_traffic()
    generate_port_scan()
    generate_brute_force()
    generate_credential_leak()
    print("All sample PCAPs generated successfully in the 'sample_pcaps' directory.")
