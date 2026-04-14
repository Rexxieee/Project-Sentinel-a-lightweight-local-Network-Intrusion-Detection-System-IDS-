import time
import logging
from sentinel import AlertEngine, PacketDecoder

# Configure logging for testing
logging.basicConfig(level=logging.INFO)

def test_alert_engine():
    engine = AlertEngine()
    attacker_ip = "192.168.1.100"
    
    print("\n--- Testing SYN Flood Detection ---")
    # Simulate 21 SYN packets (Threshold is 20)
    for i in range(21):
        data = {
            "src_ip": attacker_ip,
            "dst_ip": "10.0.0.1",
            "proto": "TCP",
            "src_port": 12345 + i,
            "dst_port": 80,
            "flags": "SYN",
            "payload_size": 0
        }
        engine.analyze(data)
    
    print("\n--- Testing Port Scan Detection ---")
    # Simulate 16 distinct ports (Threshold is 15)
    scanner_ip = "192.168.1.200"
    for i in range(16):
        data = {
            "src_ip": scanner_ip,
            "dst_ip": "10.0.0.5",
            "proto": "TCP",
            "src_port": 54321,
            "dst_port": i + 1,
            "flags": "SYN",
            "payload_size": 0
        }
        engine.analyze(data)

    print("\n--- Testing Cooldown Logic ---")
    # Sending more packets should NOT trigger alerts immediately due to 60s cooldown
    for i in range(5):
        data = {
            "src_ip": attacker_ip,
            "dst_ip": "10.0.0.1",
            "proto": "TCP",
            "src_port": 20000 + i,
            "dst_port": 80,
            "flags": "SYN",
            "payload_size": 0
        }
        engine.analyze(data)
    print("Cooldown test: No duplicate alerts should have appeared above.")

if __name__ == "__main__":
    test_alert_engine()
