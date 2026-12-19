#!/bin/bash

echo "🔍 AIR-WiSec Real-Time Monitor"
echo "=============================="
echo ""
echo "Monitoring interface status every 2 seconds..."
echo "Press Ctrl+C to stop"
echo ""

while true; do
    clear
    echo "🔍 AIR-WiSec Real-Time Monitor - $(date +%H:%M:%S)"
    echo "================================================"
    echo ""
    
    # WiFi Status
    SSID=$(iwgetid -r 2>/dev/null || echo "DISCONNECTED")
    echo "📡 WiFi Connection: $SSID"
    
    # Interface Status
    echo ""
    echo "🔌 Network Interfaces:"
    iw dev | grep -A 1 "Interface" | while read line; do
        if [[ $line == *"Interface"* ]]; then
            iface=$(echo $line | awk '{print $2}')
            printf "   %-15s" "$iface"
        elif [[ $line == *"type"* ]]; then
            type=$(echo $line | awk '{print $2}')
            if [[ $type == "managed" ]]; then
                echo "→ ✅ managed mode"
            elif [[ $type == "monitor" ]]; then
                echo "→ 🔍 monitor mode"
            else
                echo "→ $type"
            fi
        fi
    done
    
    # Check for wlan0monmon (the bug)
    if iw dev | grep -q "monmon"; then
        echo ""
        echo "   ⚠️  WARNING: Found 'monmon' interface - BUG DETECTED!"
    fi
    
    # App Status
    echo ""
    APP_PID=$(ps aux | grep 'python.*app.py' | grep -v grep | awk '{print $2}')
    if [ -n "$APP_PID" ]; then
        echo "⚙️  App Status: ✅ Running (PID: $APP_PID)"
    else
        echo "⚙️  App Status: ❌ Not Running"
    fi
    
    # Error Check
    echo ""
    TX_ERR=$(cat /sys/class/net/wlan0/statistics/tx_errors 2>/dev/null || echo "N/A")
    RX_ERR=$(cat /sys/class/net/wlan0/statistics/rx_errors 2>/dev/null || echo "N/A")
    echo "📊 Interface Errors: TX=$TX_ERR, RX=$RX_ERR"
    
    echo ""
    echo "================================================"
    echo "Refreshing in 2 seconds... (Ctrl+C to stop)"
    
    sleep 2
done
