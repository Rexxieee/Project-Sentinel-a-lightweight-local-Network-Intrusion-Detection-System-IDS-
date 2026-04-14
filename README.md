# 🛡️ Project Sentinel

**Project Sentinel** is a lightweight, local Network Intrusion Detection System (IDS) built in Python. It provides real-time packet capture, deep protocol decoding, and stateful behavior analysis to identify and alert on potential network threats like SYN Floods and Port Scans.

---

## 🚀 Key Features

*   **Asynchronous Packet Capture**: Implements a high-performance **Producer-Consumer pattern** using `scapy`'s `sniff()` in a dedicated thread and `asyncio` for processing.
*   **Deep Protocol Analysis**: 
    *   Extracts IP, TCP, and UDP layer metadata.
    *   Translates TCP flags into human-readable formats (e.g., `SYN`, `ACK`, `RST`).
    *   Calculates payload sizes while ignoring encrypted content bodies for privacy.
*   **Stateful Rule Engine**: 
    *   **SYN Flood Detection**: Alerts if a single IP sends > 20 SYNs in 10 seconds.
    *   **Port Scan Detection**: Alerts if a single IP targets > 15 distinct ports in 10 seconds.
    *   **Alert Cooldown**: Intelligent suppression logic to prevent console spam during sustained activity.
*   **High-Visibility Logging**: Real-time console alerts with detailed attacker metadata.

---

## 🛠️ Architecture

Project Sentinel is designed with a modular architecture to ensure maximum performance and maintainability:

1.  **Ingestion Layer**: A threaded sniffer captures raw packets and pushes them to a thread-safe bridge queue.
2.  **Decoding Layer**: The `PacketDecoder` parses raw bytes into structured dictionaries.
3.  **Intelligence Layer**: The `AlertEngine` analyzes traffic patterns across sliding time windows.
4.  **Reporting Layer**: Standardized Python logging provides immediate feedback on threat status.

---

## 📋 Prerequisites

*   **Python**: 3.10 or higher.
*   **Network Driver**: 
    *   **Windows**: [Npcap](https://nmap.org/npcap/) or WinPcap MUST be installed.
    *   **Linux**: `libpcap` is required.
*   **Privileges**: Must be run as **Administrator** (Windows) or **Root** (Linux) to access raw sockets.

---

## 🚦 Quick Start

### 1. Install Dependencies
```bash
pip install scapy
```

### 2. Run the IDS
```bash
# Windows (Administrator CMD/PowerShell)
python sentinel.py
```

---

## 🧪 Testing the Engine
You can verify the detection logic without needing live malicious traffic by running the included simulation script:
```bash
python test_alerts.py
```

---

## 📄 License
This project is for educational and local security monitoring purposes. Use responsibly.
