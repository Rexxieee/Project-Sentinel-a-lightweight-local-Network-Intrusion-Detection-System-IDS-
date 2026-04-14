import asyncio
import logging
import threading
from queue import Queue
from scapy.all import sniff, IP, TCP, UDP, Raw, conf
import time
from collections import defaultdict
import signal
import sys

# Project Sentinel - Phase 1: Asynchronous Packet Sniffer
# This module implements the core capture engine using a Producer-Consumer pattern.
# Requirements: 
# - Windows: Npcap or WinPcap MUST be installed for raw packet capture.
# - Administrative privileges are required to access raw sockets.

# Configure high-throughput logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    datefmt='%H:%M:%S'
)
logger = logging.getLogger("Sentinel")

class PacketDecoder:
    """
    Handles protocol decoding and metadata extraction for Project Sentinel.
    """
    # Mapping of TCP short-codes to expanded names for high visibility
    FLAG_MAP = {
        'S': 'SYN',
        'A': 'ACK',
        'P': 'PSH',
        'F': 'FIN',
        'R': 'RST',
        'U': 'URG',
        'E': 'ECE',
        'C': 'CWR'
    }

    @staticmethod
    def get_flags(packet):
        """Translates TCP flags into a readable string."""
        if not packet.haslayer(TCP):
            return ""
        raw_flags = str(packet[TCP].flags)
        expanded = [PacketDecoder.FLAG_MAP.get(f, f) for f in raw_flags]
        return "-".join(expanded)

    @classmethod
    def decode(cls, packet):
        """
        Parses a raw packet and returns a metadata dictionary.
        """
        metadata = {
            "src_ip": "Unknown",
            "dst_ip": "Unknown",
            "proto": "Unknown",
            "src_port": None,
            "dst_port": None,
            "flags": "",
            "payload_size": 0
        }

        if packet.haslayer(IP):
            metadata["src_ip"] = packet[IP].src
            metadata["dst_ip"] = packet[IP].dst
            
            if packet.haslayer(TCP):
                metadata["proto"] = "TCP"
                metadata["src_port"] = packet[TCP].sport
                metadata["dst_port"] = packet[TCP].dport
                metadata["flags"] = cls.get_flags(packet)
                # Payload size excluding headers
                if packet.haslayer(Raw):
                    metadata["payload_size"] = len(packet[Raw].load)
            
            elif packet.haslayer(UDP):
                metadata["proto"] = "UDP"
                metadata["src_port"] = packet[UDP].sport
                metadata["dst_port"] = packet[UDP].dport
                if packet.haslayer(Raw):
                    metadata["payload_size"] = len(packet[Raw].load)
            
            else:
                # Other IP protocols (ICMP, etc.)
                metadata["proto"] = f"IP:{packet[IP].proto}"

        return metadata

class AlertEngine:
    """
    Stateful engine to detect patterns like SYN floods and port scanning.
    """
    def __init__(self):
        # Tracking history: IP -> [timestamp1, timestamp2, ...]
        self.syn_history = defaultdict(list)
        # Tracking ports: IP -> {port: timestamp, ...}
        self.port_history = defaultdict(dict)
        # Cooldown: (IP, alert_type) -> last_alert_time
        self.cooldowns = {}
        
        # Thresholds
        self.WINDOW_SIZE = 10  # Seconds
        self.SYN_THRESHOLD = 20
        self.PORT_THRESHOLD = 15
        self.ALERT_COOLDOWN = 60 # Seconds

    def _is_cooling_down(self, ip, alert_type):
        """Checks if an alert for this IP/Type is in cooldown."""
        key = (ip, alert_type)
        now = time.time()
        if key in self.cooldowns:
            if now - self.cooldowns[key] < self.ALERT_COOLDOWN:
                return True
        return False

    def _trigger_alert(self, ip, alert_type, details):
        """Logs a high-visibility warning alert."""
        if self._is_cooling_down(ip, alert_type):
            return
        
        self.cooldowns[(ip, alert_type)] = time.time()
        logger.warning("=" * 60)
        logger.warning(f"!!! ALERT: {alert_type} DETECTED !!!")
        logger.warning(f"SOURCE IP: {ip}")
        logger.warning(f"DETAILS: {details}")
        logger.warning("=" * 60)

    def analyze(self, data):
        """Analyzes decoded packet data for rule violations."""
        ip = data['src_ip']
        if ip == "Unknown":
            return
        
        now = time.time()

        # Rule 1: SYN Flood Detection
        if data['proto'] == "TCP" and "SYN" in data['flags'] and "ACK" not in data['flags']:
            self.syn_history[ip].append(now)
            # Purge expired timestamps
            self.syn_history[ip] = [t for t in self.syn_history[ip] if now - t <= self.WINDOW_SIZE]
            
            if len(self.syn_history[ip]) > self.SYN_THRESHOLD:
                self._trigger_alert(ip, "SYN_FLOOD", f"{len(self.syn_history[ip])} SYN packets in {self.WINDOW_SIZE}s")

        # Rule 2: Port Scan Detection
        if data['proto'] in ["TCP", "UDP"] and data['dst_port']:
            port = data['dst_port']
            self.port_history[ip][port] = now
            # Purge expired ports
            self.port_history[ip] = {p: t for p, t in self.port_history[ip].items() if now - t <= self.WINDOW_SIZE}
            
            if len(self.port_history[ip]) > self.PORT_THRESHOLD:
                distinct_ports = sorted(list(self.port_history[ip].keys()))
                self._trigger_alert(ip, "PORT_SCAN", f"Hit {len(distinct_ports)} distinct ports in {self.WINDOW_SIZE}s")

class ProjectSentinel:
    """
    Main IDS class implementing asynchronous capture and processing.
    """
    def __init__(self, interface=None):
        self.interface = interface
        self.packet_queue = Queue()
        self.running = True
        self.stats = {"ip": 0, "non_ip": 0}
        self.alert_engine = AlertEngine()

    def packet_callback(self, packet):
        """Producer: Pushes packets with IP layer to the queue."""
        if packet.haslayer(IP):
            self.stats["ip"] += 1
            self.packet_queue.put(packet)
        else:
            self.stats["non_ip"] += 1

    def sniffer_worker(self):
        """
        The Producer: Runs in a separate background thread.
        Captures raw traffic and offloads it to the queue to avoid dropping packets.
        """
        logger.info(f"Starting Sniffer on interface: {self.interface or 'Default'}")
        try:
            # sniff() is a blocking call, so it runs in its own thread.
            # store=0 prevents scapy from keeping all packets in memory.
            sniff(
                iface=self.interface,
                prn=self.packet_callback,
                store=0,
                stop_filter=lambda x: not self.running
            )
        except Exception as e:
            logger.error(f"Sniffer error: {e}")
            logger.error("NOTE: On Windows, ensure Npcap is installed and you are running as Administrator.")
            self.running = False

    async def processor_worker(self):
        """Consumer: Decoding and refined metadata logging."""
        logger.info("Starting Packet Processor worker...")
        while self.running:
            if not self.packet_queue.empty():
                packet = self.packet_queue.get()
                try:
                    # Phase 2: Detailed Decoding
                    data = PacketDecoder.decode(packet)
                    
                    # Phase 3: Alert Analysis
                    self.alert_engine.analyze(data)
                    
                    # High-visibility logging format
                    log_msg = f"[{data['proto']}] {data['src_ip']}:{data['src_port'] or ''} -> {data['dst_ip']}:{data['dst_port'] or ''}"
                    if data['flags']:
                        log_msg += f" [{data['flags']}]"
                    log_msg += f" | Size: {data['payload_size']} bytes"
                    
                    print(f"[*] {log_msg}")
                    
                except Exception as e:
                    logger.error(f"Processing error: {e}")
                finally:
                    self.packet_queue.task_done()
            else:
                await asyncio.sleep(0.01)

    async def main_loop(self):
        """
        Coordinates the sniffer thread and the processor task.
        """
        # Start the Producer (Sniffer) in a background thread
        sniffer_thread = threading.Thread(target=self.sniffer_worker, daemon=True)
        sniffer_thread.start()

        try:
            # Run the Consumer (Processor)
            await self.processor_worker()
        except asyncio.CancelledError:
            logger.info("Processor task cancelled.")
        finally:
            self.running = False
            logger.info("Project Sentinel shutting down...")

def main():
    # Detect or specify interface if needed
    sentinel = ProjectSentinel()

    # Handle graceful exit
    def signal_handler(sig, frame):
        print("\n[!] Shutdown signal received. Cleaning up...")
        sentinel.running = False
        sys.exit(0)

    signal.signal(signal.SIGINT, signal_handler)

    try:
        # Start the asyncio event loop
        asyncio.run(sentinel.main_loop())
    except KeyboardInterrupt:
        pass

if __name__ == "__main__":
    main()
