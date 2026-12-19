# AIR-WiSec: Automated Intrusion Response for Wi-Fi Security
## Project Report

### 1. Project Background
In the modern digital landscape, Wi-Fi networks are ubiquitous but inherently vulnerable to various attacks. One of the most disruptive and common attacks is the **Deauthentication Attack** (or "Deauth Attack"). In this attack, a malicious actor sends forged management frames to an Access Point (AP) or a client, forcing them to disconnect. This can be used for Denial of Service (DoS), capturing WPA handshakes for cracking passwords, or forcing users to connect to "Evil Twin" networks.

**AIR-WiSec** (Automated Intrusion Response for Wi-Fi Security) was developed to address this specific threat. It is a proactive security system designed to detect these attacks in real-time and automatically mitigate them by changing the network's credentials, thereby invalidating the attacker's target and restoring security.

### 2. Project Overview
AIR-WiSec is a Linux-based security monitoring system that combines network packet sniffing, heuristic analysis, and browser automation to protect Wi-Fi networks. It operates as a background service that continuously watches over the network, detects anomalies, and takes defensive actions without human intervention.

**Key Objectives:**
*   **Real-time Detection:** Instantly identify deauthentication packets targeting the monitored network.
*   **Automated Mitigation:** Automatically change the router's Wi-Fi password to stop the attack and secure the network.
*   **Forensic Analysis:** Identify the attacker's MAC address and estimate their physical proximity.
*   **User Notification:** Provide visual and audio alerts to the user via a web-based dashboard.

### 3. Technologies Used
The project leverages a robust stack of open-source technologies and hardware capabilities:

#### Hardware
*   **Wireless Network Interface Card (NIC):** A Wi-Fi adapter capable of **Monitor Mode** and **Packet Injection**. This is critical for "listening" to raw wireless traffic without being connected to a network.

#### Software & Libraries
*   **Python 3:** The core programming language used for the backend logic.
*   **Flask:** A lightweight web framework used to serve the user interface and handle API requests.
*   **Scapy:** A powerful interactive packet manipulation program. It is used here for:
    *   Sniffing 802.11 management frames.
    *   Filtering traffic to isolate deauthentication packets.
    *   Parsing packet headers to extract MAC addresses and signal strength (RSSI).
*   **Selenium:** A browser automation tool. It is used to:
    *   Log in to the router's administrative panel.
    *   Navigate complex, JavaScript-heavy menus.
    *   Programmatically change the Wi-Fi password.
*   **Aircrack-ng Suite (airmon-ng):** Used to toggle the network card between "Managed Mode" (normal Wi-Fi connection) and "Monitor Mode" (surveillance).
*   **NetworkManager (nmcli):** Used to manage system network connections, ensuring the host machine reconnects automatically after a password change.
*   **SQLite:** A lightweight database used to store router credentials, password history, and generation keywords.
*   **HTML/CSS/JavaScript:** Used for the frontend dashboard, featuring real-time graphs (Chart.js) and dynamic status updates.

### 4. Techniques and Methods

#### A. Monitor Mode Sniffing
Unlike standard Wi-Fi operation where the card ignores traffic not addressed to it, **Monitor Mode** allows the NIC to capture all wireless traffic in the air. AIR-WiSec uses this to intercept management frames (specifically Type 0, Subtype 12) which are used for deauthentication.

#### B. Heuristic Attack Detection
The system doesn't just look for single packets; it analyzes traffic patterns.
*   **Packet Filtering:** It strictly filters packets where the BSSID (Access Point MAC) matches the user's router.
*   **Thresholding:** It calculates Packets Per Second (PPS). A sudden spike in deauth packets triggers the alarm.
*   **Attacker Identification:** By analyzing the "Source MAC" field of the attack frames and correlating it with signal strength (RSSI), the system estimates the likelihood of a specific device being the attacker.

#### C. Browser Automation for IoT Control
Many consumer routers lack a standard API for configuration. AIR-WiSec bypasses this limitation using **Selenium WebDriver**. It mimics a human user:
1.  Opening a headless Chrome browser.
2.  Navigating to the router's IP.
3.  Injecting credentials to log in.
4.  Locating the "Wireless Security" settings via XPath/CSS selectors.
5.  Inputting the new password and saving changes.

#### D. Watchdog Architecture
The system employs a "Watchdog" thread that runs in parallel to the main application. It continuously monitors the connection state. If the Wi-Fi drops unexpectedly (a sign of an attack), it automatically switches the NIC to monitor mode to confirm if an attack is in progress.

### 5. Working and Functionality
The project workflow can be broken down into three phases:

#### Phase 1: Monitoring (The Watchdog)
*   The system starts in a "Managed" state, connected to the Wi-Fi.
*   A background thread checks the connection health every second.
*   If the connection is lost and cannot be re-established within a grace period (10 seconds), the system assumes a potential attack and initiates the **Active Defense Protocol**.

#### Phase 2: Detection (The Sniffer)
*   The NIC is switched to **Monitor Mode**.
*   The sniffer locks onto the specific channel of the target network.
*   It scans for deauthentication packets.
*   **If an attack is detected:**
    *   The dashboard turns red and sounds a siren.
    *   The attack details (Attacker MAC, Victim MAC, PPS) are logged.
    *   The system waits for the attack to subside (or a timeout) before proceeding to mitigation.

#### Phase 3: Mitigation (The Response)
*   Once the attack stops (or is deemed persistent), the system generates a new, secure password (using a mix of random characters and user-defined keywords).
*   The **Router Manager** module logs into the router and updates the password.
*   The system then updates the local machine's network profile and reconnects to the Wi-Fi with the new credentials.
*   A forensic report is generated, detailing the attack duration and the likely perpetrator.

### 6. Conclusion
AIR-WiSec successfully demonstrates that consumer-grade Wi-Fi security can be significantly enhanced through automation. By combining low-level network analysis with high-level browser automation, the system bridges the gap between detection and response.

**Key Achievements:**
*   Successfully detects deauth attacks with near-zero latency.
*   Mitigates attacks by rotating credentials, effectively "locking out" the attacker.
*   Provides a user-friendly interface for complex network security operations.

This project serves as a proof-of-concept for autonomous network self-defense systems, moving beyond passive logging to active protection.
