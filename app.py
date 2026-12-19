from flask import Flask, render_template, jsonify, request
import threading
import time
import subprocess
import os
import signal
import atexit
from nic_sniffer import WifiSniffer
from router_manager import RouterManager
import database as db
import webbrowser

app = Flask(__name__)
app.config['TEMPLATES_AUTO_RELOAD'] = True

__version__ = "1.0.0"

# --- Global State ---
app_state = {
    "logs": ["Application initialized."],
    "monitoring": False,
    "stopping": False,
    "last_essid": None,
    "last_channel": None,
    "last_bssid": None,
    "last_iface": None,
    "version": __version__,
    "current_router": None,
    "owned_network": False,
    "security_system_enabled": True,
    "connection_lost_time": None,  # Track when connection was lost
    "current_pps": 0  # Real-time packets per second
}

sniffer_thread = None
sniffer = None
monitoring_lock = threading.Lock()

@app.route('/toggle_security', methods=['POST'])
def toggle_security():
    app_state['security_system_enabled'] = not app_state['security_system_enabled']
    return jsonify({"security_system_enabled": app_state['security_system_enabled']})


def check_router_control(essid):
    router_details = db.get_router_by_essid(essid)
    if not router_details:
        return
    


    router = None
    try:
        router = RouterManager(router_details['router_ip'], router_details['username'], router_details['password'], app_state)
        has_control = router.login()
        db.update_router_control_status(essid, has_control)
        app_state["logs"].append(f"Router control check for {essid}: {'successful' if has_control else 'failed'}")
    except Exception as e:
        db.update_router_control_status(essid, False)
        app_state["logs"].append(f"Error checking router control for {essid}: {e}")
    finally:
        if router:
            router.close()


def get_current_essid_and_iface():
    try:
        result = subprocess.run(['iwgetid'], capture_output=True, text=True, check=True)
        iface = result.stdout.split()[0]
        essid_result = subprocess.run(['iwgetid', iface, '--raw'], capture_output=True, text=True, check=True)
        essid = essid_result.stdout.strip()
        return essid, iface
    except (subprocess.CalledProcessError, FileNotFoundError, IndexError):
        return None, None

def get_current_channel(iface):
    try:
        result = subprocess.run(['iw', 'dev', iface, 'link'], capture_output=True, text=True, check=True)
        output = result.stdout
        for line in output.split('\n'):
            if 'freq' in line:
                freq_str = line.split(':')[1].strip()
                freq = int(float(freq_str))
                if 2412 <= freq <= 2484:
                    return (freq - 2407) // 5
                elif 5170 <= freq <= 5825:
                    return (freq - 5000) // 5
        return None
    except (subprocess.CalledProcessError, FileNotFoundError, ValueError):
        return None

def post_attack_password_change():
    try:
        # 1. Stop monitoring and wait for network interfaces to be restored
        app_state["logs"].append("🛑 Stopping monitor mode to restore network...")
        app_state['stopping'] = True
        
        # Wait for the sniffer thread to finish its cleanup
        wait_timeout = 30
        start_time = time.time()
        while app_state['monitoring']:
            if time.time() - start_time > wait_timeout:
                app_state["logs"].append("⚠️ Timeout waiting for monitoring to stop. The network may not be restored.")
                break
            time.sleep(1)
        
        # 2. Wait for the network to actually reconnect
        app_state["logs"].append("⏳ Waiting for network connection to be restored...")
        connection_wait_timeout = 45
        start_time = time.time()
        reconnected = False
        while time.time() - start_time < connection_wait_timeout:
            essid, _ = get_current_essid_and_iface()
            if essid == app_state.get("last_essid"):
                app_state["logs"].append(f"✅ Successfully reconnected to {essid}.")
                reconnected = True
                break
            time.sleep(2)

        if not reconnected:
            app_state["logs"].append(f"❌ Failed to reconnect to {app_state.get('last_essid')} within {connection_wait_timeout} seconds. Aborting password change.")
            return

        # 3. Start the password change protocol
        app_state["logs"].append("=" * 60)
        app_state["logs"].append("🔒 POST-ATTACK SECURITY PROTOCOL INITIATED")
        app_state["logs"].append("=" * 60)
        
        if not app_state["current_router"] or not app_state["current_router"].get("has_control"):
            app_state["logs"].append("❌ Cannot change password: No control over the current router.")
            return
        
        router_details = app_state["current_router"]
        app_state["logs"].append(f"✓ Router control confirmed for: {router_details['essid']}")
        
        app_state["logs"].append("🔐 Generating new secure password...")
        keywords = [k['keyword'] for k in db.get_all_keywords()]
        router_manager = RouterManager(None, None, None, app_state) # Dummy manager for password generation
        
        new_password = router_manager.generate_new_password_from_keywords(keywords) if keywords else router_manager.generate_random_password(length=16)
        app_state["logs"].append(f"✓ Password generated using {'keywords' if keywords else 'random method'}")
        app_state["logs"].append(f"📝 New password: {new_password}")
        
        app_state["logs"].append("🔄 Changing WiFi password on router...")
        
        # This now returns True or False
        success = _change_password(router_details, new_password, update_password=False)
        
        app_state["logs"].append("=" * 60)
        if success:
            app_state["logs"].append("✅ POST-ATTACK SECURITY PROTOCOL COMPLETED SUCCESSFULLY")
        else:
            app_state["logs"].append("❌ POST-ATTACK SECURITY PROTOCOL FAILED")
        app_state["logs"].append("=" * 60)
        
    except Exception as e:
        app_state["logs"].append(f"❌ A critical error occurred during the post-attack sequence: {e}")
        import traceback
        app_state["logs"].append(f"Traceback: {traceback.format_exc()}")


def get_wifi_password(ssid):
    try:
        res = subprocess.run(['nmcli', '-s', '-g', '802-11-wireless-security.psk', 'connection', 'show', ssid], capture_output=True, text=True)
        return res.stdout.strip()
    except Exception:
        return None

def watchdog_thread():
    while True:
        if app_state['security_system_enabled']:
            essid, iface = get_current_essid_and_iface()
            if essid and iface is not None:
                if app_state["last_essid"] != essid:
                    print(f"Switched to new network: {essid}")
                    app_state["logs"].append(f"Switched to new network: {essid}")
                    app_state["last_essid"] = essid
                    app_state["last_iface"] = iface
                    app_state["last_channel"] = get_current_channel(iface)
                    try:
                        result = subprocess.run(['iwgetid', '-a', '-r'], capture_output=True, text=True, check=True)
                        app_state["last_bssid"] = result.stdout.strip()
                    except (subprocess.CalledProcessError, FileNotFoundError):
                        pass

                    # Load router details for the new network
                    router_details = db.get_router_by_essid(essid)
                    if router_details:
                        app_state["current_router"] = router_details
                        app_state["owned_network"] = True
                        
                        # Inject current Wi-Fi password from system
                        wifi_pass = get_wifi_password(essid)
                        if wifi_pass:
                            app_state["current_router"]["wifi_password"] = wifi_pass
                            
                        app_state["logs"].append(f"Loaded router credentials for {essid}")
                        threading.Thread(target=check_router_control, args=(essid,)).start()
                    else:
                        app_state["current_router"] = None
                        app_state["owned_network"] = False
            
            if app_state["last_essid"] and not essid and not app_state["monitoring"]:
                # Record when connection was lost
                if app_state["connection_lost_time"] is None:
                    app_state["connection_lost_time"] = time.time()
                    print("Wi-Fi connection lost.")
                    app_state["logs"].append(f"Wi-Fi connection to {app_state['last_essid']} lost. Waiting to determine if this is a network switch or attack...")
                
                # Calculate how long we've been disconnected
                time_disconnected = time.time() - app_state["connection_lost_time"]
                
                # Wait 10 seconds before attempting reconnection
                # This gives users time to manually switch networks
                if time_disconnected < 10:
                    time.sleep(1)  # Check every second
                    continue
                
                # CRITICAL: Skip reconnection if monitoring is now active
                # This prevents watchdog from interfering with monitor mode
                if app_state["monitoring"]:
                    print("Monitoring is active, watchdog will not interfere")
                    time.sleep(1)
                    continue
                
                # After 10 seconds, if still disconnected, try to reconnect
                if monitoring_lock.acquire(blocking=False):
                    try:
                        essid, _ = get_current_essid_and_iface()
                        if essid:
                            # Successfully connected to a network (possibly different one)
                            print(f"Connected to network: {essid}")
                            app_state["logs"].append(f"Connected to network: {essid}")
                            app_state["connection_lost_time"] = None
                            continue


                        if app_state.get("changing_password"):
                            print("Password change in progress. Skipping background reconnection.")
                            time.sleep(1)
                            continue

                        print("Attempting to reconnect...")
                        app_state["logs"].append(f"Still disconnected after 10 seconds. Attempting to reconnect to {app_state['last_essid']}...")
                        
                        # After monitor mode, we need to ensure the interface is properly recognized
                        app_state["logs"].append("Ensuring interface is ready...")
                        try:
                            # Ensure networking is on
                            subprocess.run(['sudo', 'nmcli', 'networking', 'on'], 
                                         stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL, timeout=5)
                            
                            # Refresh device list and ensure managed mode
                            if app_state["last_iface"]:
                                subprocess.run(['sudo', 'nmcli', 'device', 'set', app_state["last_iface"], 'managed', 'yes'],
                                             stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL, timeout=5)
                                subprocess.run(['sudo', 'nmcli', 'device', 'reapply', app_state["last_iface"]], 
                                             stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL, timeout=5)
                            else:
                                subprocess.run(['sudo', 'nmcli', 'device', 'reapply'], 
                                             stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL, timeout=5)
                        except (subprocess.TimeoutExpired, subprocess.CalledProcessError) as e:
                            app_state["logs"].append(f"Warning during interface check: {e}")
                        
                        reconnection_attempts = 1  # Only 1 quick attempt
                        for attempt in range(reconnection_attempts):
                            if not app_state['security_system_enabled']:
                                app_state["logs"].append("Security system disabled. Aborting reconnection.")
                                break
                            print(f"Reconnection attempt #{attempt + 1}...")
                            app_state["logs"].append(f"Reconnection attempt #{attempt + 1}...")
                            
                            # Try to reconnect using connection name instead of device
                            # This is more reliable after monitor mode
                            # REDUCED TIMEOUT: 5 seconds instead of 10 to avoid UI hanging
                            try:
                                # First, try using the connection profile
                                result = subprocess.run(['sudo', 'nmcli', 'connection', 'up', app_state['last_essid']], 
                                                      capture_output=True, text=True, timeout=5)
                                if result.returncode != 0:
                                    # If connection profile fails, try device wifi connect as fallback
                                    app_state["logs"].append("Connection profile method failed, trying device method...")
                                    subprocess.run(['sudo', 'nmcli', 'device', 'wifi', 'connect', app_state['last_essid']], 
                                                 stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL, timeout=5)
                            except subprocess.TimeoutExpired:
                                app_state["logs"].append("Reconnection timed out (5s). Please reconnect manually.")
                                # Don't retry - let user reconnect manually
                                break
                            except Exception as e:
                                app_state["logs"].append(f"Reconnection error: {e}")
                                break
                            
                            time.sleep(3)  # Wait 3 seconds to check connection
                            
                            essid, _ = get_current_essid_and_iface()
                            if essid:
                                print("Reconnection successful.")
                                app_state["logs"].append("Reconnection successful.")
                                app_state["connection_lost_time"] = None
                                break
                            else:
                                print("Reconnection attempt failed.")
                                app_state["logs"].append("Reconnection attempt failed.")
                        
                        if not essid:
                            print("Reconnection failed. Immediately switching to monitor mode.")
                            app_state["logs"].append("Reconnection failed. Switching to monitor mode for attack detection...")
                            app_state["connection_lost_time"] = None
                            # Skip the network scan - go straight to monitor mode during potential attack
                            if not app_state["monitoring"] and app_state['security_system_enabled']:
                                app_state["logs"].append("⚠️ Opening UI for user intervention...")
                                try:
                                    webbrowser.open("http://localhost:8000")
                                except Exception as e:
                                    app_state["logs"].append(f"Failed to open UI: {e}")
                                start_monitoring_internal(channel=app_state["last_channel"], bssid=app_state["last_bssid"], essid=app_state["last_essid"])
                    finally:
                        monitoring_lock.release()
            else:
                # Reset connection lost time if we're connected
                if essid:
                    app_state["connection_lost_time"] = None
        else:
            time.sleep(5)

def start_monitoring_internal(channel=None, bssid=None, essid=None):
    global sniffer_thread, sniffer
    app_state["monitoring"] = True
    app_state["stopping"] = False
    sniffer = WifiSniffer(app_state, channel=channel, bssid=bssid, essid=essid, 
                         post_attack_callback=post_attack_password_change)
    sniffer_thread = threading.Thread(target=sniffer.start_monitoring)
    sniffer_thread.start()
    app_state["logs"].append("Monitoring started.")

@app.route('/')
def home():
    return render_template('index.html')

@app.route('/status')
def status():
    return jsonify(app_state)

@app.route('/start_monitoring')
def start_monitoring_route():
    if not app_state['security_system_enabled']:
        return jsonify({"message": "Security system is disabled."}), 403
    if monitoring_lock.acquire(blocking=False):
        try:
            if not app_state["monitoring"]:
                start_monitoring_internal()
                return jsonify({"message": "Manual monitoring started."})
            else:
                return jsonify({"message": "Monitoring is already running."})
        finally:
            monitoring_lock.release()
    else:
        return jsonify({"message": "Monitoring is already in progress."})

@app.route('/stop_monitoring')
def stop_monitoring():
    global sniffer_thread, sniffer
    if not app_state['security_system_enabled']:
        return jsonify({"message": "Security system is disabled."}), 403
    if app_state["monitoring"]:
        app_state["stopping"] = True
        app_state["logs"].append("📡 Stopping monitoring...")
        
        # Wait for the sniffer thread to complete (with timeout)
        if sniffer_thread and sniffer_thread.is_alive():
            app_state["logs"].append("⏳ Waiting for monitoring thread to stop (max 15 seconds)...")
            sniffer_thread.join(timeout=15)  # Wait up to 15 seconds (increased from 10)
            if sniffer_thread.is_alive():
                app_state["logs"].append("⚠️ Monitoring thread did not stop cleanly after 15 seconds.")
                app_state["logs"].append("🔧 Forcing cleanup to restore network interfaces...")
                
                # Force cleanup manually since the thread is stuck
                try:
                    if sniffer and sniffer.monitor_interface:
                        subprocess.run(['sudo', 'airmon-ng', 'stop', sniffer.monitor_interface], 
                                     stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL, timeout=5)
                        app_state["logs"].append(f"Stopped monitor mode on {sniffer.monitor_interface}")
                    
                    # Restart NetworkManager
                    subprocess.run(['sudo', 'systemctl', 'restart', 'NetworkManager'], 
                                 stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL, timeout=10)
                    time.sleep(3)
                    subprocess.run(['sudo', 'nmcli', 'networking', 'on'], 
                                 stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL, timeout=5)
                    app_state["logs"].append("✅ Network Manager restored (forced cleanup)")
                except Exception as e:
                    app_state["logs"].append(f"Error during forced cleanup: {e}")
            else:
                app_state["logs"].append("✅ Monitoring stopped successfully.")
        
        # Ensure flags are set correctly
        app_state["monitoring"] = False
        app_state["stopping"] = False
        
        return jsonify({"message": "Monitoring stopped."})
    else:
        return jsonify({"message": "Monitoring is not running."})

@app.route('/get_keywords', methods=['GET'])
def get_keywords():
    keywords = db.get_all_keywords()
    return jsonify(keywords)

@app.route('/add_keyword', methods=['POST'])
def add_keyword_route():
    data = request.get_json()
    keyword = data.get('keyword')
    if keyword:
        db.add_keyword(keyword)
        return jsonify({"message": "Keyword added."})
    return jsonify({"message": "Keyword cannot be empty."}), 400

@app.route('/delete_keyword/<int:keyword_id>', methods=['DELETE'])
def delete_keyword_route(keyword_id):
    try:
        db.delete_keyword(keyword_id)
        return jsonify({"message": "Keyword deleted."})
    except Exception as e:
        return jsonify({"message": str(e)}), 500

@app.route('/update_keyword/<int:keyword_id>', methods=['PUT'])
def update_keyword_route(keyword_id):
    data = request.get_json()
    new_keyword = data.get('keyword')
    if new_keyword:
        db.update_keyword(keyword_id, new_keyword)
        return jsonify({"message": "Keyword updated."})
    return jsonify({"message": "Keyword cannot be empty."}), 400

@app.route('/clear_logs')
def clear_logs():
    app_state["logs"] = ["Logs cleared."]
    return jsonify({"message": "Logs cleared."})

@app.route('/clear_keywords')
def clear_keywords():
    db.delete_all_keywords()
    return jsonify({"message": "All keywords cleared."})

@app.route('/routers', methods=['GET'])
def get_routers():
    if app_state["current_router"]:
        return jsonify([app_state["current_router"]])
    return jsonify([])

@app.route('/routers', methods=['POST'])
def add_router_route():
    data = request.get_json()
    essid = data.get('essid')
    router_ip = data.get('router_ip')
    username = data.get('username')
    password = data.get('password')

    if not all([essid, router_ip, username, password]):
        return jsonify({"message": "All fields are required."}), 400

    db.add_router(essid, router_ip, username, password)
    threading.Thread(target=check_router_control, args=(essid,)).start()
    return jsonify({"message": "Router credentials added."})

@app.route('/routers/<int:router_id>', methods=['PUT'])
def update_router_route(router_id):
    data = request.get_json()
    essid = data.get('essid')
    router_ip = data.get('router_ip')
    username = data.get('username')
    password = data.get('password')

    if not all([essid, router_ip, username, password]):
        return jsonify({"message": "All fields are required."}), 400

    db.update_router(router_id, essid, router_ip, username, password)
    threading.Thread(target=check_router_control, args=(essid,)).start()
    return jsonify({"message": "Router credentials updated."})

@app.route('/routers/<int:router_id>', methods=['DELETE'])
def delete_router_route(router_id):
    router_to_delete = db.get_router_by_id(router_id)
    db.delete_router(router_id)
    
    if router_to_delete and app_state["current_router"] and app_state["current_router"]["essid"] == router_to_delete["essid"]:
        app_state["current_router"] = None
        
    return jsonify({"message": "Router credentials deleted."})

def _change_password(router_details, new_password, update_password):
    router = None
    success = False
    try:
        router = RouterManager(router_details['router_ip'], router_details['username'], router_details['password'], app_state)
        if router.login():
            if router.change_wifi_password(new_password):
                app_state["logs"].append("Wi-Fi password changed successfully.")
                
                ssid = router_details['essid']
                app_state["changing_password"] = True
                app_state["logs"].append(f"Initiating auto-reconnect to {ssid} with new password...")
                
                app_state["logs"].append("⏳ Waiting 10 seconds for router to apply password change...")
                time.sleep(10)
                
                reconnected = False
                try:
                    app_state["logs"].append(f"Updating NetworkManager profile for {ssid}...")
                    
                    # Force delete old connection to avoid conflicts
                    subprocess.run(['sudo', 'nmcli', 'connection', 'delete', ssid], 
                                 stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
                    
                    # Create fresh connection
                    result = subprocess.run(
                        ["sudo", "nmcli", "device", "wifi", "connect", ssid, "password", new_password],
                        capture_output=True, text=True, timeout=30
                    )
                    
                    if result.returncode == 0:
                        app_state["logs"].append(f"✅ Successfully reconnected to {ssid} with new password.")
                        reconnected = True
                    else:
                        app_state["logs"].append(f"⚠️ Initial connection failed: {result.stderr.strip()}")
                        app_state["logs"].append("Retrying with explicit profile creation...")
                        
                        # Fallback: Create profile manually then connect
                        subprocess.run(
                            ["sudo", "nmcli", "con", "add", "type", "wifi", "con-name", ssid, "ifname", app_state.get("last_iface", "wlan0"), "ssid", ssid],
                            capture_output=True, text=True
                        )
                        subprocess.run(
                            ["sudo", "nmcli", "con", "modify", ssid, "wifi-sec.key-mgmt", "wpa-psk", "wifi-sec.psk", new_password],
                            capture_output=True, text=True
                        )
                        
                        time.sleep(2)
                        result = subprocess.run(
                            ['sudo', 'nmcli', 'connection', 'up', ssid],
                            capture_output=True, text=True, timeout=20
                        )
                        
                        if result.returncode == 0:
                            reconnected = True
                            app_state["logs"].append(f"✅ Successfully reconnected to {ssid} (Fallback method).")
                        else:
                            app_state["logs"].append(f"❌ Fallback failed: {result.stderr.strip()}")

                    # Step 2: Verify connection
                    time.sleep(5)
                    essid, _ = get_current_essid_and_iface()
                    if essid and essid == ssid:
                        app_state["logs"].append(f"✅ Connection verified! Currently connected to {essid}")
                        reconnected = True
                    elif not reconnected:
                        app_state["logs"].append(f"⚠️ Reconnection may have failed. Please check manually.")
                        app_state["logs"].append(f"💡 To reconnect manually: sudo nmcli device wifi connect {ssid} password {new_password}")
                    
                    if reconnected:
                        success = True

                except subprocess.TimeoutExpired:
                    app_state["logs"].append(f"❌ Reconnection timed out. Router may still be restarting.")
                    app_state["logs"].append(f"💡 Wait 30 seconds and try: sudo nmcli device wifi connect {ssid} password {new_password}")
                except subprocess.CalledProcessError as e:
                    app_state["logs"].append(f"❌ Failed to auto-reconnect: {e}")
                except Exception as e:
                    app_state["logs"].append(f"❌ Unexpected error during reconnection: {e}")

                if update_password and success:
                    db.update_router(router_details['id'], router_details['essid'], router_details['router_ip'], router_details['username'], new_password)
                    app_state["logs"].append("Router control panel password updated in the database.")
                
                # Update displayed WiFi password in UI
                if success and app_state.get("current_router"):
                    app_state["current_router"]["wifi_password"] = new_password
                    app_state["logs"].append(f"✓ WiFi password updated in display: {new_password}")
            else:
                app_state["logs"].append("Failed to change Wi-Fi password.")
        else:
            app_state["logs"].append("Failed to log in to the router.")
    except Exception as e:
        app_state["logs"].append(f"An error occurred during password change: {e}")
    finally:
        app_state["changing_password"] = False
        if router:
            router.close()
        return success

@app.route('/change_password', methods=['POST'])
def change_password_route():
    if not app_state['security_system_enabled']:
        return jsonify({"message": "Security system is disabled."}), 403
    data = request.get_json()
    new_password = data.get('new_password')
    update_password = data.get('update_password')
    if not new_password:
        return jsonify({"message": "New password cannot be empty."}), 400

    if not app_state["current_router"] or not app_state["current_router"]["has_control"]:
        return jsonify({"message": "No control over the current router."}), 400

    threading.Thread(target=_change_password, args=(app_state["current_router"], new_password, update_password)).start()
    return jsonify({"message": "Password change initiated."})



@app.route('/generate_password', methods=['GET'])
def generate_password_route():
    keywords = [k['keyword'] for k in db.get_all_keywords()]
    router = RouterManager(None, None, None, app_state)
    if keywords:
        new_password = router.generate_new_password_from_keywords(keywords)
    else:
        new_password = router.generate_random_password()
    return jsonify({"new_password": new_password})



def cleanup_on_exit():
    global sniffer
    
    # Prevent multiple simultaneous cleanup calls
    if hasattr(cleanup_on_exit, '_cleaning_up') and cleanup_on_exit._cleaning_up:
        print("⚠️ Cleanup already in progress, ignoring duplicate call")
        return
    
    cleanup_on_exit._cleaning_up = True
    
    print("\n🔧 Cleaning up network interfaces...")
    app_state["logs"].append("🔧 Cleaning up network interfaces...")
    
    try:
        # Stop monitoring if active
        if app_state.get("monitoring"):
            app_state["stopping"] = True
            time.sleep(2)  # Give monitoring thread time to stop gracefully
        
        # Get the wireless interface
        monitor_interfaces = []
        try:
            result = subprocess.run(['iw', 'dev'], capture_output=True, text=True, timeout=5)
            output = result.stdout
            
            # Find monitor mode interfaces
            managed_interfaces = []
            lines = output.split('\n')
            current_iface = None
            
            for line in lines:
                if line.strip().startswith('Interface'):
                    current_iface = line.strip().split()[1]
                elif 'type monitor' in line and current_iface:
                    monitor_interfaces.append(current_iface)
                    current_iface = None
                elif 'type managed' in line and current_iface:
                    managed_interfaces.append(current_iface)
                    current_iface = None
            
            # Stop all monitor mode interfaces
            for mon_iface in monitor_interfaces:
                print(f"Stopping monitor mode on {mon_iface}...")
                app_state["logs"].append(f"Stopping monitor mode on {mon_iface}...")
                subprocess.run(['sudo', 'airmon-ng', 'stop', mon_iface], 
                             stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL, timeout=10)
                time.sleep(1)
                
        except Exception as e:
            print(f"Error detecting interfaces: {e}")
            app_state["logs"].append(f"Error detecting interfaces: {e}")
        
        # Only restart NetworkManager if we actually found and stopped monitor interfaces
        if monitor_interfaces:
            print("Restarting NetworkManager to restore normal operation...")
            app_state["logs"].append("Restarting NetworkManager to restore normal operation...")
            try:
                subprocess.run(['sudo', 'systemctl', 'restart', 'NetworkManager'], 
                             stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL, timeout=15)
                time.sleep(3)
                
                # Ensure networking is enabled
                subprocess.run(['sudo', 'nmcli', 'networking', 'on'], 
                             stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL, timeout=5)
                
                print("✅ NetworkManager restarted successfully")
                app_state["logs"].append("✅ NetworkManager restarted successfully")
            except Exception as e:
                print(f"Error restarting NetworkManager: {e}")
                app_state["logs"].append(f"Error restarting NetworkManager: {e}")
        else:
            print("✅ No monitor interfaces found - system already in normal state")
            app_state["logs"].append("✅ No monitor interfaces found - system already in normal state")
        
        print("✅ Cleanup complete. Your WiFi should work normally now.")
        app_state["logs"].append("✅ Cleanup complete. Your WiFi should work normally now.")
        
    except Exception as e:
        print(f"Error during cleanup: {e}")
        app_state["logs"].append(f"Error during cleanup: {e}")
    finally:
        cleanup_on_exit._cleaning_up = False



def signal_handler(signum, frame):
    signal_name = "SIGINT" if signum == signal.SIGINT else "SIGTERM"
    print(f"\n\n⚠️  Received {signal_name} - Shutting down gracefully...")
    app_state["logs"].append(f"⚠️  Received {signal_name} - Shutting down gracefully...")
    
    # Run cleanup
    cleanup_on_exit()
    
    # Exit the program
    os._exit(0)



if __name__ == '__main__':
    if os.geteuid() != 0:
        exit("You need to have root privileges to run this script.")
    
    # Register cleanup handlers
    atexit.register(cleanup_on_exit)
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)
    
    print("✅ Cleanup handlers registered. NIC will be restored on exit.")
    
    db.init_db()
    watchdog = threading.Thread(target=watchdog_thread)
    watchdog.daemon = True  # Make daemon so it doesn't prevent cleanup
    watchdog.start()
    
    try:
        app.run(debug=True, host='0.0.0.0', use_reloader=False, port=8000)
    finally:
        # Ensure cleanup runs even if Flask crashes
        cleanup_on_exit()

