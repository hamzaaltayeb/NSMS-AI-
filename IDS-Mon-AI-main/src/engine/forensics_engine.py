import os
import sys
import time
import json
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SRC_DIR = os.path.join(BASE_DIR, "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

from database.models import ForensicIncident, NetworkFlow, Detection, Alert, BlockedIP, EndpointEvent, SystemLog
from database.connection import get_db

class IntelligentForensicsEngine:
    """
    Intelligent Digital Forensics & Incident Correlation Engine (AI-NSMS 3.4):
    Correlates multi-tiered telemetry, reconstructs attack chronology,
    maps to the MITRE ATT&CK framework, and generates actionable forensic dossiers.
    """
    _instance = None

    MITRE_MAPPING = {
        'DDOS': ('T1498', 'Network Denial of Service', 'Impact'),
        'PORT_SCAN': ('T1046', 'Network Service Scanning', 'Reconnaissance'),
        'BRUTE_FORCE': ('T1110', 'Brute Force', 'Credential Access'),
        'WEB_ATTACK': ('T1190', 'Exploit Public-Facing Application', 'Initial Access'),
        'C2_BEACON': ('T1071', 'Application Layer Protocol: C2', 'Command and Control'),
        'DATA_EXFILTRATION': ('T1048', 'Exfiltration Over Alternative Protocol', 'Exfiltration'),
        'MALWARE': ('T1204', 'User Execution / Malicious Payload', 'Execution'),
        'LATERAL_MOVEMENT': ('T1021', 'Remote Services / Lateral Movement', 'Lateral Movement'),
        'UNKNOWN': ('T1059', 'Statistical Anomaly / Suspicious Execution', 'Defense Evasion')
    }

    DEFENSIVE_RECOMMENDATIONS = {
        'DDOS': [
            'Maintain active firewall DROP rule at network boundary.',
            'Enable SYN Cookies (sysctl -w net.ipv4.tcp_syncookies=1).',
            'Verify upstream rate-limiting policies and CDN shield absorption.'
        ],
        'PORT_SCAN': [
            'Enforce temporary quarantine on the scanning IP.',
            'Inspect target service ports for unpatched services.',
            'Enable port-knocking or strict ingress security groups.'
        ],
        'BRUTE_FORCE': [
            'Ban attacker source IP across all perimeter ingress points.',
            'Enforce key-based authentication and disable password logins for SSH.',
            'Audit authentication logs for any successful logins from this IP.'
        ],
        'WEB_ATTACK': [
            'Block attacker IP immediately in IPS.',
            'Inspect web application logs for injection payloads (SQLi, XSS, Path Traversal).',
            'Patch vulnerable web endpoints and enforce Web Application Firewall (WAF) rules.'
        ],
        'UNKNOWN': [
            'Review feature vector distribution in detection detail.',
            'Correlate with endpoint process and auth logs during the same timeframe.',
            'Capture full PCAP session for deep packet inspection.'
        ]
    }

    @classmethod
    def get_instance(cls):
        if cls._instance is None:
            cls._instance = IntelligentForensicsEngine()
        return cls._instance

    def correlate_incident(self, src_ip, dst_ip, attack_type, threat_score, severity, indicators, flow_data, detection_id=None):
        """
        Builds or correlates an incident dossier from multi-source evidence:
        1. Identifies MITRE ATT&CK technique
        2. Gathers timeline events (probes, peak flow, classification, mitigation)
        3. Formulates defensive recommendations
        4. Persists into forensic_incidents table
        """
        now = datetime.now().isoformat()
        mitre_id, mitre_name, mitre_tactic = self.MITRE_MAPPING.get(attack_type, ('T1059', 'General Suspicious Activity', 'Defense Evasion'))
        mitre_code = f"{mitre_id}: {mitre_name} ({mitre_tactic})"

        # 1. Build Reconstructed Attack Timeline
        flow_time = flow_data.get('captured_at', now)
        proto = flow_data.get('protocol', 'TCP')
        dst_port = flow_data.get('destination_port', 80)
        pkt_count = flow_data.get('packet_count', 1)
        duration = flow_data.get('flow_duration', 0.0)

        timeline = [
            {
                'timestamp': flow_time,
                'stage': 'Initial Contact',
                'event': f"Inbound connection initiated from {src_ip} targeting {dst_ip}:{dst_port} ({proto})",
                'source': 'Network Sniffer (Scapy)'
            },
            {
                'timestamp': flow_time,
                'stage': 'Traffic Execution',
                'event': f"Session generated {pkt_count} packets ({flow_data.get('total_flow_size', 0)/1024:.1f} KB) over {duration:.3f}s. Rate: {flow_data.get('packets_per_second', 0):.1f} pkt/s",
                'source': 'Canonical Flow Aggregator'
            },
            {
                'timestamp': now,
                'stage': 'AI Threat Arbitration',
                'event': f"Multi-Tiered AI Engine classified session as {attack_type} (Threat Score: {threat_score}/100, Severity: {severity})",
                'source': 'AIDetectionPipeline'
            }
        ]

        # Check if IP was mitigated / blocked
        is_blocked = BlockedIP.find_by_ip(src_ip)
        if is_blocked and is_blocked.is_active:
            timeline.append({
                'timestamp': is_blocked.created_at,
                'stage': 'Active Containment (IPS)',
                'event': f"Active Defense Engine dropped and quarantined attacker IP {src_ip}. Firewall status: {is_blocked.firewall_status}",
                'source': 'ActiveDefenseEngine'
            })

        # 2. Compile Evidence Dictionary
        evidence = {
            'source_ip': src_ip,
            'destination_ip': dst_ip,
            'destination_port': dst_port,
            'protocol': proto,
            'packet_count': pkt_count,
            'flow_duration': duration,
            'packets_per_second': flow_data.get('packets_per_second', 0),
            'bytes_per_second': flow_data.get('bytes_per_second', 0),
            'threat_indicators': indicators,
            'detection_id': detection_id
        }

        # 3. Defensive Countermeasures
        recommendations = self.DEFENSIVE_RECOMMENDATIONS.get(attack_type, self.DEFENSIVE_RECOMMENDATIONS['UNKNOWN'])
        rec_text = " • " + "\n • ".join(recommendations)

        incident_name = f"Incident: {attack_type} against port {dst_port} by {src_ip}"

        # Create or update incident
        inc_id = ForensicIncident.create(
            incident_name=incident_name,
            threat_category=attack_type,
            severity=severity,
            source_ip=src_ip,
            destination_ip=dst_ip,
            mitre_technique=mitre_code,
            timeline=timeline,
            evidence=evidence,
            recommended_action=rec_text
        )

        return inc_id

# Global forensics engine instance
forensics_engine = IntelligentForensicsEngine.get_instance()
