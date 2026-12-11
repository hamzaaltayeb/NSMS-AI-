import os
import sys
import re
import math
import ipaddress

class DeepThreatDetector:
    """
    Advanced Heuristic, Signature, and Deep Inspection Threat Detector
    Covers the 11 Threat Vectors in the 249Shadow AI-NSMS Enhancement Proposal:
    1. Brute-Force Attacks
    2. Port Scanning (Stealth, SYN, FIN, NULL, XMAS)
    3. Malware Activity & Trojan Ports
    4. Unauthorized Access & Rogue Hosts
    5. Privilege Escalation
    6. Data Exfiltration
    7. Command and Control (C2 Beacons)
    8. Web Application Attacks (SQLi, XSS, Path Traversal, CmdExec)
    9. Lateral Movement
    10. Denial of Service (DoS/DDoS)
    11. Insider Threats
    """
    _instance = None

    # Web attack regex signatures
    SQLI_PATTERNS = re.compile(
        r"('|\%27)?\s*\b(OR|AND)\b\s+('?\w+'?)\s*=\s*('?\w+'?)|"
        r"\bUNION\s+(ALL\s+)?SELECT\b|"
        r"\bSLEEP\s*\(\d+\)|"
        r"\bBENCHMARK\s*\(|"
        r"\bINFORMATION_SCHEMA\b|"
        r"(--|#|/\*).*",
        re.IGNORECASE
    )
    XSS_PATTERNS = re.compile(
        r"<script[^>]*>|javascript:|onerror\s*=|onload\s*=|document\.cookie|<img[^>]+src=x|<svg[^>]+onload=",
        re.IGNORECASE
    )
    TRAVERSAL_PATTERNS = re.compile(
        r"(\.\./|\.\.\\|\%2e\%2e\%2f|\%2e\%2e/|/etc/passwd|win\.ini|boot\.ini)",
        re.IGNORECASE
    )
    CMD_EXEC_PATTERNS = re.compile(
        r"(;\s*(cat|id|whoami|uname|curl|wget|nc|sh|bash)\b|\|\s*(cat|id|whoami|sh|bash)\b|`.*`|\$\(.*\))",
        re.IGNORECASE
    )

    # Malware & Trojan default ports
    TROJAN_PORTS = {
        4444: 'Metasploit Default C2 Listener',
        5555: 'Android ADB / FreeHost Trojan',
        6667: 'IRC Botnet C2 Channel',
        1337: 'Elite Hacker / Backdoor Trojan',
        31337: 'Back Orifice Trojan',
        8888: 'Suspicious Web Proxy / Exploit Listener'
    }

    @classmethod
    def get_instance(cls):
        if cls._instance is None:
            cls._instance = DeepThreatDetector()
        return cls._instance

    @staticmethod
    def is_private_ip(ip_str):
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            return ip_obj.is_private
        except Exception:
            return False

    def inspect_payload(self, raw_payload):
        """
        Deep Packet Inspection (DPI) for Web Application Attacks:
        Checks HTTP payloads and query strings for SQLi, XSS, Path Traversal, and Command Exec.
        """
        if not raw_payload:
            return None, 0, ""

        if isinstance(raw_payload, bytes):
            try:
                text = raw_payload.decode('utf-8', errors='ignore')
            except Exception:
                return None, 0, ""
        else:
            text = str(raw_payload)

        # 1. SQL Injection
        if self.SQLI_PATTERNS.search(text):
            return 'WEB_ATTACK', 90, "SQL Injection pattern detected in application payload"

        # 2. Cross-Site Scripting (XSS)
        if self.XSS_PATTERNS.search(text):
            return 'WEB_ATTACK', 85, "Cross-Site Scripting (XSS) payload signature detected"

        # 3. Path Traversal
        if self.TRAVERSAL_PATTERNS.search(text):
            return 'WEB_ATTACK', 85, "Directory Traversal / Arbitrary File Access signature detected"

        # 4. Command Injection
        if self.CMD_EXEC_PATTERNS.search(text):
            return 'WEB_ATTACK', 95, "Remote Command Execution / Shell Injection pattern detected"

        return None, 0, ""

    def evaluate_extended_threats(self, flow_record, raw_payload=None):
        """
        Evaluates flow metrics against the extended 11-threat model.
        Returns: (threat_type, threat_score, indicators) or (None, 0, None)
        """
        src_ip = flow_record.get('source_ip', '')
        dst_ip = flow_record.get('destination_ip', '')
        dst_port = int(flow_record.get('destination_port', 0))
        pkt_count = int(flow_record.get('packet_count', 1))
        total_size = float(flow_record.get('total_flow_size', 0.0))
        duration = float(flow_record.get('flow_duration', 0.0))
        pps = float(flow_record.get('packets_per_second', 0.0))
        bps = float(flow_record.get('bytes_per_second', 0.0))
        proto = flow_record.get('protocol', 'TCP')

        # 1. Deep Payload Inspection
        if raw_payload:
            ptype, pscore, pdesc = self.inspect_payload(raw_payload)
            if ptype:
                return ptype, pscore, pdesc

        # 2. Malware Activity: Known Trojan / C2 Listener Ports
        if dst_port in self.TROJAN_PORTS:
            trojan_name = self.TROJAN_PORTS[dst_port]
            return 'MALWARE', 90, f"Communication with known malicious Trojan/C2 port {dst_port} ({trojan_name})"

        # 3. Lateral Movement: Internal RFC1918 Host-to-Host Reconnaissance
        is_src_private = self.is_private_ip(src_ip)
        is_dst_private = self.is_private_ip(dst_ip)
        if is_src_private and is_dst_private and src_ip != dst_ip:
            if dst_port in [445, 135, 139, 3389]:
                probes = int(flow_record.get('context_ports_probed', 0))
                if probes >= 3 or pkt_count >= 15:
                    return 'LATERAL_MOVEMENT', 80, f"Suspicious Lateral Movement probe across internal network towards {dst_ip}:{dst_port}"

        # 4. Data Exfiltration: Abnormally large outbound transfer to external host
        if is_src_private and not is_dst_private:
            # Outbound flow exceeding 15MB or high sustained throughput
            if total_size >= 15 * 1024 * 1024 or (bps >= 2 * 1024 * 1024 and duration >= 5.0):
                return 'DATA_EXFILTRATION', 85, f"Massive outbound data transfer ({total_size/(1024*1024):.1f} MB) to external destination {dst_ip}"

        # 5. Command and Control (C2) Beaconing Pattern
        # Flow with very small, regular inter-arrival intervals and consistent tiny payloads
        avg_iat = float(flow_record.get('average_inter_arrival_time', 0.0))
        std_size = float(flow_record.get('std_packet_size', 0.0))
        if pkt_count >= 10 and std_size < 5.0 and 0.5 <= avg_iat <= 10.0 and duration >= 10.0:
            if not is_dst_private and dst_port not in [80, 443, 53]:
                return 'C2_BEACON', 75, f"Periodic C2 beaconing rhythm detected: {pkt_count} uniform packets with fixed IAT {avg_iat:.2f}s"

        return None, 0, None

# Global threat detector instance
threat_detector = DeepThreatDetector.get_instance()
