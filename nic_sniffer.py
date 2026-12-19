import subprocess
import time
import threading
from scapy.all import sniff, Dot11, RadioTap, sendp, Dot11Auth
from attack_analyzer import AttackAnalyzer
import counter_attack_config as ca_config

class WifiSniffer:
    def __init__(self, app_state, channel=None, bssid=None, essid=None, duration=None, post_attack_callback=None):
        self.app_state = app_state
        self.nic = None
        self.bssid = bssid
        self.essid = essid
        self.channel = channel
        self.monitor_interface = None
        self.attack_counters = {"deauth": 0, "auth_replay": 0}
        self.pps = 0  # Track packets per second
        self.duration = duration  # Only used for logging, not for stopping
        self.last_deauth_time = None
        self.last_packet_time = time.time()  # Initialize to prevent AttributeError
        self.attack_timeout = 10  # Stop if no deauth for 10 seconds
        self.last_counter_attack_time = 0  # Rate limiting
        self.counter_attack_cooldown = 1.0  # Minimum 1s between counter-attacks
        self.victim_macs = set()  # Track real victims
        self.attack_confirmed = False  # Track if at least one deauth was detected
        self.post_attack_callback = post_attack_callback  # Callback to execute after attack ends
        self.analyzer = AttackAnalyzer(app_state)  # Initialize attack analyzer
        
        # Safe counter-attack thread management
        self.counter_attack_thread = None  # Single thread instance
        self.counter_attack_active = False  # Flag to track if counter-attack is running
        self.counter_attack_stop_flag = False  # Flag to stop counter-attack

    def _check_attack_timeout(self):
        while self.app_state["monitoring"] and not self.app_state["stopping"]:
            if self.last_deauth_time and (time.time() - self.last_deauth_time > self.attack_timeout):
                self.app_state["logs"].append(f"No deauth packets for {self.attack_timeout} seconds. Attack appears to have stopped.")
                
                # Trigger counter-attack AFTER attack stops (if enabled)
                if self.attack_confirmed and ca_config.COUNTER_ATTACK_ENABLED:
                    # Check cooldown
                    if time.time() - self.last_counter_attack_time >= ca_config.COUNTER_ATTACK_COOLDOWN:
                        self.last_counter_attack_time = time.time()
                        
                        # Single thread mode check
                        if not self.counter_attack_thread or not self.counter_attack_thread.is_alive():
                            self.app_state["logs"].append("🛡️ Activating post-attack counter-measures...")
                            self.counter_attack_thread = threading.Thread(target=self.counter_attack)
                            self.counter_attack_thread.daemon = True
                            self.counter_attack_thread.start()
                        else:
                            self.app_state["logs"].append("Counter-attack already running, skipping...")
                
                # If attack was confirmed (at least one deauth detected) and we have a callback
                if self.attack_confirmed and self.post_attack_callback:
                    self.app_state["logs"].append("Attack confirmed and ended. Triggering post-attack actions...")
                    try:
                        # Execute the callback in a separate thread to avoid blocking
                        callback_thread = threading.Thread(target=self.post_attack_callback)
                        callback_thread.daemon = True
                        callback_thread.start()
                    except Exception as e:
                        self.app_state["logs"].append(f"Error executing post-attack callback: {e}")
                
                self.app_state["stopping"] = True
                break
            time.sleep(1)


    def get_wifi_interface(self):
        try:
            # First, clean up any stray monitor interfaces to ensure clean state
            result = subprocess.run(['iw', 'dev'], capture_output=True, text=True, check=True)
            output = result.stdout
            lines = output.split('\n')
            
            # Find and remove any monitor interfaces
            current_iface = None
            for line in lines:
                if line.strip().startswith('Interface'):
                    current_iface = line.strip().split()[1]
                elif 'type monitor' in line and current_iface:
                    # Found a stray monitor interface - clean it up
                    self.app_state["logs"].append(f"Cleaning up stray monitor interface: {current_iface}")
                    subprocess.run(['sudo', 'airmon-ng', 'stop', current_iface], 
                                 stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL, timeout=5)
                    current_iface = None
            
            # Give time for cleanup
            if 'type monitor' in output:
                time.sleep(2)
            
            # Now get the clean managed interface
            result = subprocess.run(['iw', 'dev'], capture_output=True, text=True, check=True)
            output = result.stdout
            lines = output.split('\n')
            
            # Parse through output to find managed mode interface
            current_iface = None
            for line in lines:
                if line.strip().startswith('Interface'):
                    current_iface = line.strip().split()[1]
                elif 'type managed' in line and current_iface:
                    # Found a managed mode interface - use this one
                    self.nic = current_iface
                    self.app_state["last_iface"] = self.nic
                    return self.nic
                elif 'type monitor' in line and current_iface:
                    # Skip monitor interfaces - we want the base managed interface
                    current_iface = None
                    
        except (subprocess.CalledProcessError, FileNotFoundError, IndexError) as e:
            self.app_state["logs"].append(f"Error detecting Wi-Fi interface: {e}")
        return None

    def get_connected_bssid(self):
        try:
            result = subprocess.run(['iw', 'dev', self.nic, 'link'], capture_output=True, text=True, check=True)
            output = result.stdout
            for line in output.split('\n'):
                if line.strip().startswith('Connected to'):
                    bssid = line.strip().split()[2]
                    if bssid != 'Not-Associated':
                        self.bssid = bssid
                        return self.bssid
        except (subprocess.CalledProcessError, FileNotFoundError, IndexError) as e:
            self.app_state["logs"].append(f"Error getting BSSID: {e}")
        return None

    def get_connected_essid(self):
        try:
            result = subprocess.run(['iw', 'dev', self.nic, 'link'], capture_output=True, text=True, check=True)
            output = result.stdout
            for line in output.split('\n'):
                if line.strip().startswith('SSID:'):
                    essid = line.strip().split()[1]
                    if essid:
                        self.essid = essid
                        return self.essid
        except (subprocess.CalledProcessError, FileNotFoundError, IndexError) as e:
            self.app_state["logs"].append(f"Error getting ESSID: {e}")
        return None

    def get_current_channel(self):
        try:
            result = subprocess.run(['iw', 'dev', self.nic, 'link'], capture_output=True, text=True, check=True)
            output = result.stdout
            for line in output.split('\n'):
                if 'freq' in line:
                    freq_str = line.split(':')[1].strip()
                    freq = int(float(freq_str))
                    if 2412 <= freq <= 2484:
                        self.channel = (freq - 2407) // 5
                        return self.channel
                    elif 5170 <= freq <= 5825:
                        self.channel = (freq - 5000) // 5
                        return self.channel
            return None
        except (subprocess.CalledProcessError, FileNotFoundError, ValueError) as e:
            self.app_state["logs"].append(f"Error getting channel: {e}")
            return None

    def set_monitor_channel(self):
        try:
            subprocess.run(['sudo', 'iwconfig', self.monitor_interface, 'channel', str(self.channel)], check=True)
            self.app_state["logs"].append(f"Set {self.monitor_interface} to channel {self.channel}")
        except Exception as e:
            self.app_state["logs"].append(f"Error setting monitor channel: {e}")

    def airmon_ng_check_kill(self):
        # DISABLED: airmon-ng check kill causes NetworkManager to be killed
        # The system then automatically restarts NetworkManager (via systemd)
        # which immediately destroys our monitor interface!
        # 
        # Instead, we handle NetworkManager explicitly in restore_network_manager()
        # This gives us full control over when it starts/stops
        self.app_state["logs"].append("Skipping 'airmon-ng check kill' to prevent NetworkManager interference...")
        # subprocess.run(['sudo', 'airmon-ng', 'check', 'kill'], stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
        # time.sleep(3)

    def restore_network_manager(self):
        self.app_state["logs"].append("Restoring Network Manager control...")
        try:
            # Set the interface back to managed mode so NetworkManager can control it again
            if self.nic:
                self.app_state["logs"].append(f"Setting {self.nic} back to managed mode...")
                subprocess.run(['sudo', 'nmcli', 'device', 'set', self.nic, 'managed', 'yes'],
                             stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL, timeout=5)
                time.sleep(2)
            
            # Ensure NetworkManager networking is enabled
            subprocess.run(['sudo', 'nmcli', 'networking', 'on'], 
                         stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL, timeout=5)
            
            self.app_state["logs"].append("Network Manager control restored successfully.")
        except Exception as e:
            self.app_state["logs"].append(f"Error restoring Network Manager: {e}")


    def switch_nic_mode_airmon(self, mode):
        if mode == 'monitor':
            # Safety check: ensure we're not using a monitor interface as base
            if self.nic and self.nic.endswith('mon'):
                base_nic = self.nic[:-3]
                self.app_state["logs"].append(f"⚠️ Detected monitor interface '{self.nic}' as base. Using '{base_nic}' instead.")
                self.nic = base_nic

            # Tell NetworkManager to stop managing this interface
            self.app_state["logs"].append(f"Setting {self.nic} to unmanaged mode...")
            try:
                subprocess.run(['sudo', 'nmcli', 'device', 'set', self.nic, 'managed', 'no'], 
                             check=True, stderr=subprocess.PIPE, stdout=subprocess.PIPE, timeout=10)
                time.sleep(2)
                self.app_state["logs"].append(f"✓ {self.nic} is now unmanaged")
            except Exception as e:
                self.app_state["logs"].append(f"⚠️ Warning: Could not set to unmanaged: {e}")

            # CRITICAL: Use the SAME interface, just change its mode
            # Don't create a virtual interface - this is the key fix!
            self.monitor_interface = self.nic
            
            self.app_state["logs"].append(f"Setting {self.nic} to monitor mode...")
            try:
                # Bring interface DOWN first
                subprocess.run(['sudo', 'ip', 'link', 'set', self.nic, 'down'], 
                             check=True, timeout=5)
                time.sleep(1)
                
                # Set to monitor mode (change type of existing interface)
                subprocess.run(['sudo', 'iw', 'dev', self.nic, 'set', 'type', 'monitor'], 
                             check=True, stderr=subprocess.PIPE, stdout=subprocess.PIPE, timeout=5)
                
                # CRITICAL: Bring interface UP - this is what was missing!
                subprocess.run(['sudo', 'ip', 'link', 'set', self.nic, 'up'], 
                             check=True, timeout=5)
                time.sleep(1)
                
                self.app_state["logs"].append(f"✓ {self.nic} is now in monitor mode and UP")
            except subprocess.CalledProcessError as e:
                error_msg = e.stderr.decode() if hasattr(e, 'stderr') and e.stderr else str(e)
                self.app_state["logs"].append(f"❌ Failed to set monitor mode: {error_msg}")
                raise

        elif mode == 'managed':
            if self.monitor_interface:
                self.app_state["logs"].append(f"Setting {self.monitor_interface} back to managed mode...")
                try:
                    # Bring DOWN
                    subprocess.run(['sudo', 'ip', 'link', 'set', self.monitor_interface, 'down'], 
                                 stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
                    time.sleep(1)
                    
                    # Set to managed mode
                    subprocess.run(['sudo', 'iw', 'dev', self.monitor_interface, 'set', 'type', 'managed'], 
                                 stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
                    
                    # Bring UP
                    subprocess.run(['sudo', 'ip', 'link', 'set', self.monitor_interface, 'up'], 
                                 stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
                    time.sleep(2)
                    
                    self.app_state["logs"].append(f"✓ {self.monitor_interface} restored to managed mode")
                except Exception as e:
                    self.app_state["logs"].append(f"Warning during restore: {e}")
                
                self.monitor_interface = None
        else:
            raise ValueError("Mode should be 'managed' or 'monitor'")

    def packet_handler(self, pkt):
        # Only process and count packets relevant to our monitored BSSID
        if pkt.haslayer(Dot11):
            if pkt.type == 0 and pkt.subtype == 12:  # Deauth packet
                if self.bssid and pkt.addr2 and pkt.addr3 and self.bssid.lower() in [pkt.addr2.lower(), pkt.addr3.lower()]:
                    # CRITICAL: Only update last_packet_time for deauth packets we care about
                    # Otherwise all WiFi traffic will keep resetting the timer and PPS won't drop to 0
                    self.last_packet_time = time.time()
                    
                    # This is a deauth packet for OUR monitored network - count it for PPS
                    current_time = int(time.time())
                    if not hasattr(self, '_pps_timer'):
                        self._pps_timer = current_time
                        self._pps_counter = 0
                    
                    if current_time > self._pps_timer:
                        self.pps = self._pps_counter
                        self._pps_counter = 0
                        self._pps_timer = current_time
                    self._pps_counter += 1
                    
                    self.attack_counters["deauth"] += 1
                    self.last_deauth_time = time.time()
                    
                    # Record packet in analyzer for post-attack analysis
                    self.analyzer.record_deauth_packet(pkt)
                    
                    # Mark attack as confirmed on first deauth packet
                    if not self.attack_confirmed:
                        self.attack_confirmed = True
                        self.app_state["logs"].append("⚠️ DEAUTH ATTACK CONFIRMED! At least one deauth packet detected.")
                    
                    # Track the victim (real client being attacked)
                    victim_mac = pkt.addr1
                    if victim_mac and victim_mac.lower() != 'ff:ff:ff:ff:ff:ff':  # Not broadcast
                        self.victim_macs.add(victim_mac.lower())
                    
                    # Display cleaner victim info in logs
                    victim_display = "Broadcast (all clients)" if victim_mac and victim_mac.lower() == 'ff:ff:ff:ff:ff:ff' else victim_mac
                    alert = f"ALERT: Deauthentication attack #{self.attack_counters['deauth']} detected! Victim: {victim_display}"
                    self.app_state["logs"].append(alert)

    def counter_attack(self):
        # Check if counter-attack is enabled in config
        if not ca_config.COUNTER_ATTACK_ENABLED:
            return
            
        # Single thread mode: Don't start if already running
        if ca_config.SINGLE_THREAD_MODE and self.counter_attack_active:
            return
        
        # Mark as active
        self.counter_attack_active = True
        self.counter_attack_stop_flag = False
        
        try:
            # Only activate in post-attack mode AFTER attack stops
            if ca_config.COUNTER_ATTACK_MODE == "post_attack":
                self.app_state["logs"].append("⏳ Waiting for attack to stop before helping clients reconnect...")
                
                # Wait for attack to stop (no deauth for attack_timeout seconds)
                while not self.app_state["stopping"]:
                    if self.last_deauth_time and (time.time() - self.last_deauth_time > self.attack_timeout):
                        break  # Attack stopped
                    time.sleep(1)
                
                if self.app_state["stopping"]:
                    return  # Monitoring stopped, abort
                
                self.app_state["logs"].append(f"✓ Attack stopped. Helping {len(self.victim_macs)} client(s) reconnect (safe mode)...")
            else:
                # During attack mode (not recommended)
                self.app_state["logs"].append(f"⚠️ Counter-attack during active attack (hardware risk mode)...")
            
            # Import here to avoid circular dependencies
            from scapy.all import Dot11Auth, Dot11AssoResp, Dot11Beacon, Dot11Elt
            
            # Calculate delay for rate limiting
            # Target: ca_config.MAX_PACKETS_PER_SECOND
            packet_delay = 1.0 / ca_config.MAX_PACKETS_PER_SECOND
            
            start_time = time.time()
            packets_sent = 0
            
            # Phase 1: Broadcast beacons to announce AP is alive (limited)
            if self.essid and not self.counter_attack_stop_flag:
                beacon = RadioTap() / Dot11(
                    type=0, subtype=8,
                    addr1='ff:ff:ff:ff:ff:ff',
                    addr2=self.bssid,
                    addr3=self.bssid
                ) / Dot11Beacon(
                    cap=0x1111
                ) / Dot11Elt(ID='SSID', info=self.essid) / Dot11Elt(ID='DSset', info=chr(self.channel))
                
                # Send only 3 beacons (not spamming)
                for i in range(3):
                    if self.app_state["stopping"] or self.counter_attack_stop_flag:
                        break
                    if time.time() - start_time > ca_config.MAX_COUNTER_ATTACK_DURATION:
                        break
                        
                    sendp(beacon, iface=self.monitor_interface, verbose=0)
                    packets_sent += 1
                    time.sleep(packet_delay)
            
            # Phase 2: Help victims reconnect (rate-limited)
            for victim_mac in list(self.victim_macs):
                if self.app_state["stopping"] or self.counter_attack_stop_flag:
                    break
                if time.time() - start_time > ca_config.MAX_COUNTER_ATTACK_DURATION:
                    self.app_state["logs"].append(f"Counter-attack duration limit reached ({ca_config.MAX_COUNTER_ATTACK_DURATION}s)")
                    break
                
                # Send auth response
                auth_frame = RadioTap() / Dot11(
                    type=0, subtype=11,
                    addr1=victim_mac,
                    addr2=self.bssid,
                    addr3=self.bssid
                ) / Dot11Auth(algo=0, seqnum=2, status=0)
                
                sendp(auth_frame, iface=self.monitor_interface, verbose=0)
                packets_sent += 1
                time.sleep(packet_delay)
                
                if self.app_state["stopping"] or self.counter_attack_stop_flag:
                    break
                
                # Send association response
                assoc_resp = RadioTap() / Dot11(
                    type=0, subtype=1,
                    addr1=victim_mac,
                    addr2=self.bssid,
                    addr3=self.bssid
                ) / Dot11AssoResp(
                    cap=0x1111,
                    status=0,
                    AID=1
                )
                
                sendp(assoc_resp, iface=self.monitor_interface, verbose=0)
                packets_sent += 1
                time.sleep(packet_delay)
            
            duration = time.time() - start_time
            actual_pps = packets_sent / duration if duration > 0 else 0
            
            self.app_state["logs"].append(
                f"✓ Counter-attack complete: Sent {packets_sent} packets in {duration:.1f}s "
                f"(avg {actual_pps:.1f} pps, helped {len(self.victim_macs)} clients)"
            )
            
        except Exception as e:
            self.app_state["logs"].append(f"Error during counter-attack: {e}")
        finally:
            self.counter_attack_active = False
            self.counter_attack_stop_flag = False

    def start_sniffing(self):
        log_message = f"Starting packet sniffing on {self.monitor_interface} for BSSID {self.bssid}"
        log_message += " until attack stops..."
        self.app_state["logs"].append(log_message)

        max_retries = 3
        retry_delay = 2

        for attempt in range(max_retries):
            try:
                import os
                if not os.path.isdir(f"/sys/class/net/{self.monitor_interface}"):
                    raise OSError(19, f"Interface {self.monitor_interface} not found in /sys/class/net")

                subprocess.run(['sudo', 'ip', 'link', 'set', self.monitor_interface, 'up'],
                             stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL, check=True)

                while not self.app_state["stopping"]:
                    sniff(iface=self.monitor_interface, prn=self.packet_handler, store=0,
                          timeout=1)  # No filter - we filter in packet_handler instead

                    if time.time() - self.last_packet_time > 1.0:
                        self.pps = 0
                    self.app_state["current_pps"] = self.pps
                
                # Immediately reset PPS when stopping
                self.pps = 0
                self.app_state["current_pps"] = 0
                
                return  # Success

            except OSError as e:
                if e.errno == 19:  # ENODEV
                    self.app_state["logs"].append(f"⚠️ Sniffing error (attempt {attempt + 1}/{max_retries}): Interface not found.")
                    if attempt < max_retries - 1:
                        time.sleep(retry_delay)
                        continue
                    else:
                        self.app_state["logs"].append("❌ Aborting: Failed to start sniffing after multiple attempts.")
                        raise RuntimeError("Failed to initialize sniffer interface.") from e
                else:
                    self.app_state["logs"].append(f"❌ Sniffing OS error: {e}")
                    raise
            except Exception as e:
                self.app_state["logs"].append(f"❌ An unexpected sniffing error occurred: {e}")
                raise

    def start_monitoring(self):
        self.app_state["monitoring"] = True
        
        # CRITICAL: Always re-detect the interface to avoid using stale monitor interface names
        # This ensures we start with a clean managed interface, not a leftover 'wlan0mon'
        self.nic = None
        self.get_wifi_interface()
        
        if self.nic is None:
            self.app_state["logs"].append("No wireless interface found!")
            self.app_state["monitoring"] = False
            return
        
        # CRITICAL SAFETY CHECK: Ensure we have a managed interface, not a monitor interface
        # This prevents using stale monitor interfaces from previous runs
        try:
            result = subprocess.run(['iw', 'dev', self.nic, 'info'], 
                                  capture_output=True, text=True, timeout=2)
            if 'type monitor' in result.stdout:
                self.app_state["logs"].append(f"❌ ERROR: Interface {self.nic} is still in monitor mode!")
                self.app_state["logs"].append("This indicates incomplete cleanup from previous run.")
                self.app_state["logs"].append("Attempting to fix...")
                # Try to clean it up
                subprocess.run(['sudo', 'airmon-ng', 'stop', self.nic], 
                             stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL, timeout=10)
                time.sleep(2)
                # Re-detect the interface
                self.nic = None
                self.get_wifi_interface()
                if self.nic is None:
                    self.app_state["logs"].append("Failed to restore interface. Please restart the system.")
                    self.app_state["monitoring"] = False
                    return
        except Exception as e:
            self.app_state["logs"].append(f"Warning: Could not verify interface mode: {e}")

        if not self.bssid:
            self.get_connected_bssid()
        
        if not self.essid:
            self.get_connected_essid()
        
        if self.channel is None:
            self.get_current_channel()

        if self.bssid is None:
            self.app_state["logs"].append("Wi-Fi BSSID not found or not connected!")
            self.app_state["monitoring"] = False
            return
        
        if self.channel is None:
            self.app_state["logs"].append("Could not determine Wi-Fi channel!")
            self.app_state["monitoring"] = False
            return

        self.app_state["logs"].append(f"Starting investigation on {self.essid} ({self.bssid}) on channel {self.channel}")
        
        if ca_config.COUNTER_ATTACK_ENABLED:
            self.app_state["logs"].append(f"🛡️ Counter-attack: ENABLED ({ca_config.COUNTER_ATTACK_MODE} mode, max {ca_config.MAX_PACKETS_PER_SECOND} pps)")
        else:
            self.app_state["logs"].append("ℹ️ Counter-attack: DISABLED (enable in counter_attack_config.py)")


        try:
            self.airmon_ng_check_kill()
            self.switch_nic_mode_airmon('monitor')
            
            import os
            # Wait for monitor interface to be fully initialized
            max_wait = 10  # seconds
            wait_interval = 0.5  # seconds
            interface_ready = False
            
            for i in range(int(max_wait / wait_interval)):
                if self.monitor_interface and os.path.isdir(f"/sys/class/net/{self.monitor_interface}"):
                    # Interface exists, now verify it's actually usable
                    try:
                        result = subprocess.run(['iw', 'dev', self.monitor_interface, 'info'], 
                                              capture_output=True, text=True, timeout=2)
                        if result.returncode == 0 and 'type monitor' in result.stdout:
                            interface_ready = True
                            self.app_state["logs"].append(f"✓ Monitor interface {self.monitor_interface} is ready")
                            break
                    except Exception as e:
                        pass  # Continue waiting
                time.sleep(wait_interval)
            
            if not interface_ready:
                self.app_state["logs"].append(f"Monitor interface '{self.monitor_interface}' not ready after {max_wait}s. Aborting.")
                self.switch_nic_mode_airmon('managed')
                self.restore_network_manager()
                self.app_state["monitoring"] = False
                return

            self.set_monitor_channel()

            timeout_thread = threading.Thread(target=self._check_attack_timeout)
            timeout_thread.start()

            self.start_sniffing()

            if self.attack_counters["deauth"] == 0:
                self.app_state["logs"].append("No deauthentication attacks detected. This was likely a false alarm.")

        except RuntimeError as e:
            self.app_state["logs"].append(f"A critical monitoring error occurred: {e}")
        except Exception as e:
            self.app_state["logs"].append(f"An unexpected error occurred: {e}")
        finally:
            # Generate attack analysis report before cleanup
            if self.attack_counters["deauth"] > 0 and self.bssid and self.essid:
                self.app_state["logs"].append("")
                self.app_state["logs"].append("🔍 Generating attack analysis report...")
                try:
                    report_lines = self.analyzer.generate_report(self.bssid, self.essid)
                    for line in report_lines:
                        self.app_state["logs"].append(line)
                except Exception as e:
                    self.app_state["logs"].append(f"Error generating attack report: {e}")
            
            self.switch_nic_mode_airmon('managed')
            self.restore_network_manager()
            self.app_state["logs"].append("Monitoring stopped.")
            self.app_state["monitoring"] = False
            self.app_state["stopping"] = False
            self.app_state["current_pps"] = 0  # Reset graph to zero

