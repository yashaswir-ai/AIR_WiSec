"""
Attack Analyzer Module
Provides post-attack analysis including attacker identification and victim statistics
"""

import time
from collections import defaultdict
from datetime import datetime

class AttackAnalyzer:
    def __init__(self, app_state):
        self.app_state = app_state
        self.attacker_candidates = defaultdict(int)  # MAC -> packet count
        self.victim_stats = defaultdict(lambda: {"count": 0, "first_seen": None, "last_seen": None})
        self.deauth_packets = []  # Store all deauth packet details
        self.attack_start_time = None
        self.attack_end_time = None
        self.rssi_values = []  # Store RSSI values for proximity detection
        self.rssi_by_mac = defaultdict(list)  # Track RSSI per source MAC
        
    def record_deauth_packet(self, pkt):
        try:
            from scapy.all import Dot11, RadioTap
            
            if not pkt.haslayer(Dot11):
                return
            
            current_time = time.time()
            
            # Record attack timing
            if self.attack_start_time is None:
                self.attack_start_time = current_time
            self.attack_end_time = current_time
            
            # Extract RSSI (signal strength) from RadioTap header
            rssi = None
            if pkt.haslayer(RadioTap):
                # Try different field names (depends on driver/card)
                if hasattr(pkt[RadioTap], 'dBm_AntSignal'):
                    rssi = pkt[RadioTap].dBm_AntSignal
                elif hasattr(pkt[RadioTap], 'dbm_antsignal'):
                    rssi = pkt[RadioTap].dbm_antsignal
                elif hasattr(pkt, 'dBm_AntSignal'):
                    rssi = pkt.dBm_AntSignal
            
            # Store RSSI values
            if rssi is not None:
                self.rssi_values.append(rssi)
                source_mac = pkt.addr2.lower() if pkt.addr2 else None
                if source_mac:
                    self.rssi_by_mac[source_mac].append(rssi)
            
            # Extract packet details
            packet_info = {
                "timestamp": current_time,
                "addr1": pkt.addr1.lower() if pkt.addr1 else None,  # Destination (victim)
                "addr2": pkt.addr2.lower() if pkt.addr2 else None,  # Source (could be attacker or spoofed AP)
                "addr3": pkt.addr3.lower() if pkt.addr3 else None,  # BSSID
                "type": pkt.type,
                "subtype": pkt.subtype,
                "rssi": rssi  # Include RSSI in packet info
            }
            
            self.deauth_packets.append(packet_info)
            
            # Track victim statistics
            victim_mac = packet_info["addr1"]
            if victim_mac and victim_mac != "ff:ff:ff:ff:ff:ff":
                if self.victim_stats[victim_mac]["first_seen"] is None:
                    self.victim_stats[victim_mac]["first_seen"] = current_time
                self.victim_stats[victim_mac]["last_seen"] = current_time
                self.victim_stats[victim_mac]["count"] += 1
            
            # Identify potential attacker
            # The attacker is typically the device sending deauth frames
            # In a deauth attack, addr2 is usually the attacker (or spoofed to look like AP)
            source_mac = packet_info["addr2"]
            if source_mac:
                self.attacker_candidates[source_mac] += 1
                
        except Exception as e:
            self.app_state["logs"].append(f"Error recording deauth packet: {e}")
    
    def identify_attacker(self, legitimate_bssid):
        if not self.attacker_candidates:
            return {
                "mac": "Unknown",
                "confidence": "Low",
                "reasoning": "No deauth packets captured with identifiable source MAC"
            }
        
        # Sort candidates by packet count
        sorted_candidates = sorted(self.attacker_candidates.items(), key=lambda x: x[1], reverse=True)
        
        # Analysis logic:
        # 1. If the top sender is NOT the legitimate BSSID, it's likely the attacker
        # 2. If the top sender IS the legitimate BSSID, the attacker is spoofing
        
        top_sender = sorted_candidates[0][0]
        top_count = sorted_candidates[0][1]
        
        if top_sender == legitimate_bssid.lower():
            # Attacker is spoofing the AP's MAC address
            # Look for the second most common sender (if exists)
            if len(sorted_candidates) > 1:
                second_sender = sorted_candidates[1][0]
                second_count = sorted_candidates[1][1]
                
                return {
                    "mac": second_sender,
                    "confidence": "Medium",
                    "reasoning": f"Attacker is spoofing AP MAC ({legitimate_bssid}). "
                                f"Secondary source MAC detected: {second_sender} "
                                f"({second_count} packets). This could be the attacker's real MAC.",
                    "spoofed_mac": legitimate_bssid,
                    "packet_count": second_count
                }
            else:
                return {
                    "mac": legitimate_bssid,
                    "confidence": "Low",
                    "reasoning": f"All deauth packets appear to come from AP MAC ({legitimate_bssid}). "
                                f"Attacker is likely spoofing the AP's MAC address. "
                                f"Real attacker MAC could not be determined.",
                    "spoofed_mac": legitimate_bssid,
                    "packet_count": top_count
                }
        else:
            # Top sender is NOT the legitimate AP - likely the attacker
            return {
                "mac": top_sender,
                "confidence": "High",
                "reasoning": f"Deauth packets originated from {top_sender}, which is NOT the legitimate AP ({legitimate_bssid}). "
                            f"This is very likely the attacker's MAC address.",
                "packet_count": top_count
            }
    
    def get_victim_summary(self):
        victims = []
        for mac, stats in self.victim_stats.items():
            duration = stats["last_seen"] - stats["first_seen"] if stats["last_seen"] and stats["first_seen"] else 0
            victims.append({
                "mac": mac,
                "deauth_count": stats["count"],
                "attack_duration": round(duration, 2),
                "first_seen": datetime.fromtimestamp(stats["first_seen"]).strftime("%H:%M:%S") if stats["first_seen"] else "Unknown",
                "last_seen": datetime.fromtimestamp(stats["last_seen"]).strftime("%H:%M:%S") if stats["last_seen"] else "Unknown"
            })
        
        # Sort by deauth count (most attacked first)
        victims.sort(key=lambda x: x["deauth_count"], reverse=True)
        return victims
    
    def get_attack_statistics(self):
        total_packets = len(self.deauth_packets)
        broadcast_packets = sum(1 for p in self.deauth_packets if p["addr1"] == "ff:ff:ff:ff:ff:ff")
        targeted_packets = total_packets - broadcast_packets
        
        duration = 0
        if self.attack_start_time and self.attack_end_time:
            duration = self.attack_end_time - self.attack_start_time
        
        return {
            "total_deauth_packets": total_packets,
            "broadcast_packets": broadcast_packets,
            "targeted_packets": targeted_packets,
            "unique_victims": len(self.victim_stats),
            "attack_duration_seconds": round(duration, 2),
            "attack_start": datetime.fromtimestamp(self.attack_start_time).strftime("%Y-%m-%d %H:%M:%S") if self.attack_start_time else "Unknown",
            "attack_end": datetime.fromtimestamp(self.attack_end_time).strftime("%Y-%m-%d %H:%M:%S") if self.attack_end_time else "Unknown",
            "packets_per_second": round(total_packets / duration, 2) if duration > 0 else 0
        }
    
    def get_proximity_analysis(self):
        """
        Analyze RSSI values to estimate attacker's physical proximity
        """
        if not self.rssi_values:
            return {
                "available": False,
                "message": "No RSSI data available (RadioTap header not captured)"
            }
        
        avg_rssi = sum(self.rssi_values) / len(self.rssi_values)
        min_rssi = min(self.rssi_values)
        max_rssi = max(self.rssi_values)
        
        # Estimate distance based on RSSI
        if avg_rssi > -40:
            proximity = "VERY CLOSE"
            distance = "< 3 meters (same room)"
            threat_level = "CRITICAL"
        elif avg_rssi > -55:
            proximity = "CLOSE"
            distance = "3-10 meters (adjacent room)"
            threat_level = "HIGH"
        elif avg_rssi > -70:
            proximity = "MODERATE"
            distance = "10-30 meters (nearby)"
            threat_level = "MEDIUM"
        else:
            proximity = "FAR"
            distance = "> 30 meters (distant)"
            threat_level = "LOW"
        
        return {
            "available": True,
            "avg_rssi": round(avg_rssi, 1),
            "min_rssi": min_rssi,
            "max_rssi": max_rssi,
            "proximity": proximity,
            "estimated_distance": distance,
            "threat_level": threat_level,
            "sample_count": len(self.rssi_values)
        }

    
    def generate_report(self, legitimate_bssid, essid):
        report = []
        report.append("=" * 80)
        report.append("📊 ATTACK ANALYSIS REPORT")
        report.append("=" * 80)
        report.append("")
        
        # Network Information
        report.append("🌐 Network Information:")
        report.append(f"   ESSID: {essid}")
        report.append(f"   BSSID: {legitimate_bssid}")
        report.append("")
        
        # Attack Statistics
        stats = self.get_attack_statistics()
        report.append("📈 Attack Statistics:")
        report.append(f"   Total Deauth Packets: {stats['total_deauth_packets']}")
        report.append(f"   Broadcast Packets: {stats['broadcast_packets']}")
        report.append(f"   Targeted Packets: {stats['targeted_packets']}")
        report.append(f"   Unique Victims: {stats['unique_victims']}")
        report.append(f"   Attack Duration: {stats['attack_duration_seconds']} seconds")
        report.append(f"   Attack Rate: {stats['packets_per_second']} packets/second")
        report.append(f"   Start Time: {stats['attack_start']}")
        report.append(f"   End Time: {stats['attack_end']}")
        report.append("")
        
        # Attacker Identification
        attacker_info = self.identify_attacker(legitimate_bssid)
        report.append("🎯 Attacker Identification:")
        report.append(f"   Suspected Attacker MAC: {attacker_info['mac']}")
        report.append(f"   Confidence Level: {attacker_info['confidence']}")
        report.append(f"   Reasoning: {attacker_info['reasoning']}")
        if "packet_count" in attacker_info:
            report.append(f"   Packets Sent: {attacker_info['packet_count']}")
        if "spoofed_mac" in attacker_info:
            report.append(f"   ⚠️  Attacker is spoofing MAC: {attacker_info['spoofed_mac']}")
        report.append("")
        
        # Proximity Detection (NEW!)
        proximity_info = self.get_proximity_analysis()
        if proximity_info["available"]:
            report.append("📍 Physical Proximity Detection:")
            report.append(f"   Signal Strength (RSSI): {proximity_info['avg_rssi']} dBm (avg)")
            report.append(f"   Range: {proximity_info['min_rssi']} to {proximity_info['max_rssi']} dBm")
            report.append(f"   Proximity Level: {proximity_info['proximity']}")
            report.append(f"   Estimated Distance: {proximity_info['estimated_distance']}")
            report.append(f"   Threat Level: {proximity_info['threat_level']}")
            report.append(f"   RSSI Samples: {proximity_info['sample_count']}")
            
            # Add actionable advice based on proximity
            if proximity_info['threat_level'] == "CRITICAL":
                report.append(f"   ⚠️  CRITICAL: Attacker is IN THE SAME ROOM!")
                report.append(f"   → Check immediate physical area (within 3 meters)")
            elif proximity_info['threat_level'] == "HIGH":
                report.append(f"   ⚠️  HIGH ALERT: Attacker is very close")
                report.append(f"   → Check adjacent rooms and nearby areas")
            report.append("")
        else:
            report.append("📍 Physical Proximity Detection:")
            report.append(f"   {proximity_info['message']}")
            report.append("")
        
        # Victim Details
        victims = self.get_victim_summary()
        if victims:
            report.append(f"👥 Victim Details ({len(victims)} unique victims):")
            for i, victim in enumerate(victims, 1):
                report.append(f"   {i}. MAC: {victim['mac']}")
                report.append(f"      Deauth Packets: {victim['deauth_count']}")
                report.append(f"      Attack Duration: {victim['attack_duration']} seconds")
                report.append(f"      First Seen: {victim['first_seen']}")
                report.append(f"      Last Seen: {victim['last_seen']}")
                report.append("")
        else:
            report.append("👥 Victim Details:")
            report.append("   No specific victims identified (broadcast attack only)")
            report.append("")
        
        # Recommendations
        report.append("💡 Recommendations:")
        if attacker_info['confidence'] == "High":
            report.append(f"   • Block MAC address: {attacker_info['mac']}")
            report.append("   • Enable MAC filtering on your router")
        elif attacker_info['confidence'] == "Medium":
            report.append(f"   • Investigate MAC address: {attacker_info['mac']}")
            report.append("   • Attacker is using MAC spoofing")
        
        if stats['broadcast_packets'] > stats['targeted_packets']:
            report.append("   • Attack was primarily broadcast - all clients affected")
        else:
            report.append("   • Attack was targeted at specific clients")
        
        report.append("   • Change WiFi password immediately (already done automatically)")
        report.append("   • Monitor network for suspicious activity")
        report.append("")
        
        report.append("=" * 80)
        report.append("📊 END OF ATTACK ANALYSIS REPORT")
        report.append("=" * 80)
        
        return report
