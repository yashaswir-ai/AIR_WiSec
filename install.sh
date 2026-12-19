#!/bin/bash

set -e

if [ "$EUID" -ne 0 ]; then
  echo "Please run this script as root or with sudo."
  exit 1
fi

echo "--- Starting AIR-WiSec Installation ---"

# 1. Update Package Lists
echo "--- Updating package lists... ---"
apt-get update

# 2. Install Dependencies
echo "--- Installing dependencies... ---"
if command -v apt-get &> /dev/null; then
    apt-get install -y python3 python3-pip aircrack-ng python3-selenium chromium
elif command -v dnf &> /dev/null; then
    dnf install -y python3 python3-pip aircrack-ng python3-selenium chromium
elif command -v pacman &> /dev/null; then
    pacman -Syu --noconfirm python python-pip aircrack-ng python-selenium chromium
else
    echo "Unsupported package manager. Please install the dependencies manually."
    exit 1
fi

# 3. Create Application Directory
echo "--- Creating application directory at /opt/AIR-WiSec... ---"
mkdir -p /opt/AIR-WiSec

# 4. Copy Application Files
echo "--- Copying application files... ---"
cp app.py database.py nic_sniffer.py router_manager.py /opt/AIR-WiSec/
cp -r static/ templates/ /opt/AIR-WiSec/
cp air-wisec.service /opt/AIR-WiSec/


# 5. Install systemd Service
echo "--- Installing systemd service... ---"
cp /opt/AIR-WiSec/air-wisec.service /etc/systemd/system/air-wisec.service

# 6. Setup Local DNS
echo "--- Setting up local DNS entry for air-wisec... ---"
if ! grep -q "127.0.0.1 air-wisec" /etc/hosts; then
  echo "127.0.0.1 air-wisec" >> /etc/hosts
fi

# 7. Reload systemd, Enable and Start the Service
echo "--- Enabling and starting the AIR-WiSec service... ---"
systemctl daemon-reload
systemctl enable air-wisec.service
systemctl start air-wisec.service

# --- Installation Complete ---
echo ""
echo "--- AIR-WiSec Installation Complete! ---"
echo "The application is now running in the background."
echo "You can check its status with: systemctl status air-wisec"
echo "You can view the logs in your browser at: http://air-wisec:8000"
