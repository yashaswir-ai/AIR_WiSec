#!/bin/bash

echo "🔄 Restarting AIR-WiSec with fixes applied"
echo "=========================================="
echo ""

# Step 1: Kill any existing Flask processes
echo "1️⃣ Checking for existing Flask processes..."
FLASK_PIDS=$(ps aux | grep "app.py" | grep -v grep | awk '{print $2}')
if [ -n "$FLASK_PIDS" ]; then
    echo "   Found Flask process(es): $FLASK_PIDS"
    echo "   Killing existing processes..."
    sudo kill -9 $FLASK_PIDS 2>/dev/null
    sleep 2
else
    echo "   No existing Flask processes found"
fi

# Step 2: Clean up any stray monitor interfaces
echo ""
echo "2️⃣ Cleaning up network interfaces..."
MONITOR_IFACES=$(iw dev | grep -A 1 "Interface" | grep "type monitor" -B 1 | grep "Interface" | awk '{print $2}')
if [ -n "$MONITOR_IFACES" ]; then
    echo "   Found monitor interface(s):"
    for iface in $MONITOR_IFACES; do
        echo "   - Stopping $iface"
        sudo airmon-ng stop $iface 2>/dev/null
    done
    sleep 2
else
    echo "   No monitor interfaces to clean up"
fi

# Step 3: Restart NetworkManager
echo ""
echo "3️⃣ Restarting NetworkManager..."
sudo systemctl restart NetworkManager
sleep 3
sudo nmcli networking on

# Step 4: Show interface status
echo ""
echo "4️⃣ Current interface status:"
iw dev | grep -E "(Interface|type)" | sed 's/^/   /'

echo ""
echo "✅ Cleanup complete!"
echo ""
echo "🚀 Now you can start the application:"
echo "   sudo python3 app.py"
echo ""
echo "📝 Expected behavior after fixes:"
echo "   ✓ Monitoring starts quickly"
echo "   ✓ Stop Monitoring responds within 1-2 seconds"
echo "   ✓ Interface returns to managed mode"
echo "   ✓ WiFi reconnects automatically"
echo "   ✓ No 'wlan0monmon' errors"
echo "   ✓ No infinite reconnection loops"
