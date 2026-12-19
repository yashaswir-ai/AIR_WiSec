#!/bin/bash

echo "🔧 Emergency NIC Restoration Script"
echo "===================================="
echo ""

# Check if running as root
if [ "$EUID" -ne 0 ]; then 
    echo "❌ Please run as root: sudo ./restore_nic.sh"
    exit 1
fi

echo "Step 1: Detecting monitor mode interfaces..."
monitor_interfaces=$(iw dev | grep -B 1 "type monitor" | grep Interface | awk '{print $2}')

if [ -z "$monitor_interfaces" ]; then
    echo "✓ No monitor mode interfaces found"
else
    echo "Found monitor mode interfaces: $monitor_interfaces"
    for iface in $monitor_interfaces; do
        echo "  Stopping monitor mode on $iface..."
        airmon-ng stop "$iface" 2>/dev/null
        sleep 1
    done
    echo "✓ Monitor mode stopped"
fi

echo ""
echo "Step 2: Restarting NetworkManager..."
systemctl restart NetworkManager
sleep 3

echo ""
echo "Step 3: Enabling networking..."
nmcli networking on
sleep 2

echo ""
echo "Step 4: Checking wireless interface status..."
iw dev

echo ""
echo "Step 5: Listing available WiFi networks..."
nmcli device wifi list

echo ""
echo "✅ NIC restoration complete!"
echo ""
echo "Your WiFi should now work normally."
echo "If you still can't connect, try:"
echo "  1. Reconnect manually: nmcli device wifi connect <SSID> password <PASSWORD>"
echo "  2. Or use: nmcli connection up <SSID>"
echo "  3. Reboot your system if the issue persists"
echo ""
