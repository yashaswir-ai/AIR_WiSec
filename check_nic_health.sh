#!/bin/bash

echo "🏥 NIC Health Check Script"
echo "=========================="
echo ""
echo "This script checks if your WiFi adapter is healthy after counter-attack usage"
echo ""

# Check if wireless interface exists
echo "1️⃣ Checking for wireless interfaces..."
WIFI_IFACES=$(iw dev | grep "Interface" | awk '{print $2}')
if [ -z "$WIFI_IFACES" ]; then
    echo "   ❌ ERROR: No wireless interfaces found!"
    echo "   Your NIC may be damaged or driver crashed."
    echo "   Try: sudo modprobe -r <your_driver> && sudo modprobe <your_driver>"
    exit 1
else
    echo "   ✅ Found interface(s): $WIFI_IFACES"
fi

# Check kernel logs for errors
echo ""
echo "2️⃣ Checking kernel logs for WiFi errors (last 50 lines)..."
ERRORS=$(dmesg | grep -i -E "(wifi|wlan|firmware|ieee80211)" | grep -i -E "(error|fail|crash|timeout|overflow)" | tail -20)
if [ -z "$ERRORS" ]; then
    echo "   ✅ No critical WiFi errors in kernel log"
else
    echo "   ⚠️ Found some errors:"
    echo "$ERRORS" | sed 's/^/   /'
fi

# Check driver status
echo ""
echo "3️⃣ Checking WiFi driver status..."
DRIVER_INFO=$(dmesg | grep -i "wifi\|wlan" | grep -i "driver\|loaded" | tail -3)
if [ -z "$DRIVER_INFO" ]; then
    echo "   ⚠️ Cannot determine driver status"
else
    echo "   Driver information:"
    echo "$DRIVER_INFO" | sed 's/^/   /'
fi

# Check interface operational state
echo ""
echo "4️⃣ Checking interface operational state..."
for iface in $WIFI_IFACES; do
    STATE=$(cat /sys/class/net/$iface/operstate 2>/dev/null)
    if [ -n "$STATE" ]; then
        echo "   Interface $iface: $STATE"
    fi
done

# Check for TX/RX stats
echo ""
echo "5️⃣ Checking TX/RX statistics..."
for iface in $WIFI_IFACES; do
    if [ -d "/sys/class/net/$iface" ]; then
        TX_PACKETS=$(cat /sys/class/net/$iface/statistics/tx_packets 2>/dev/null)
        RX_PACKETS=$(cat /sys/class/net/$iface/statistics/rx_packets 2>/dev/null)
        TX_ERRORS=$(cat /sys/class/net/$iface/statistics/tx_errors 2>/dev/null)
        RX_ERRORS=$(cat /sys/class/net/$iface/statistics/rx_errors 2>/dev/null)
        
        echo "   Interface $iface:"
        echo "      TX packets: $TX_PACKETS (errors: $TX_ERRORS)"
        echo "      RX packets: $RX_PACKETS (errors: $RX_ERRORS)"
        
        if [ "$TX_ERRORS" -gt 100 ] || [ "$RX_ERRORS" -gt 100 ]; then
            echo "      ⚠️ High error rate detected!"
        fi
    fi
done

# Check NetworkManager status
echo ""
echo "6️⃣ Checking NetworkManager status..."
NM_STATUS=$(systemctl is-active NetworkManager 2>/dev/null)
if [ "$NM_STATUS" = "active" ]; then
    echo "   ✅ NetworkManager is active"
else
    echo "   ❌ NetworkManager is NOT active: $NM_STATUS"
fi

# Test basic WiFi scan
echo ""
echo "7️⃣ Testing WiFi scan capability..."
for iface in $WIFI_IFACES; do
    if echo "$iface" | grep -q "mon"; then
        continue  # Skip monitor interfaces
    fi
    
    SCAN_RESULT=$(sudo iw dev $iface scan 2>&1 | head -5)
    if echo "$SCAN_RESULT" | grep -q "command failed"; then
        echo "   ❌ Interface $iface: Scan FAILED"
        echo "   This might indicate hardware or driver issues"
    else
        AP_COUNT=$(sudo iw dev $iface scan 2>/dev/null | grep "^BSS" | wc -l)
        echo "   ✅ Interface $iface: Scan OK (found $AP_COUNT APs)"
    fi
done

echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "🏁 Health Check Complete"
echo ""
echo "📋 Summary:"
echo "   - If all checks show ✅, your NIC is healthy"
echo "   - If you see ❌, your NIC may have been damaged"
echo ""
echo "🔧 Recovery steps if damaged:"
echo "   1. Restart NetworkManager: sudo systemctl restart NetworkManager"
echo "   2. Reload driver: sudo modprobe -r <driver> && sudo modprobe <driver>"
echo "   3. If USB WiFi: unplug and replug the adapter"
echo "   4. Last resort: sudo reboot"
echo ""
echo "✅ Counter-attack is now DISABLED to prevent future damage"
