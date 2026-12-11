import os
import sys
import time
import threading

BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SRC_DIR = os.path.join(BASE_DIR, "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

from database.models import KnownHost, Alert, Detection, NetworkFlow, SystemLog, DefenseConfig
from .event_stream import event_bus

class ZeroTrustAssetTracker:
    """
    Zero-Trust Host Discovery & Asset Tracking Engine:
    Directly fulfills the requirement:
    "ماف مخلوق يخش بدون ما يكون عندي عليم"
    (No entity enters the network or server without operator visibility & alert)

    Features:
    - Instant discovery and tracking of every new IP/entity connecting to or from the host
    - Immediate real-time alert dispatch to SOC dashboard with sound siren
    - Dynamic tracking of ports contacted, protocols used, and traffic volumes
    - Host risk scoring and quarantine status
    """
    _instance = None

    def __init__(self):
        self.lock = threading.Lock()
        self.known_ips_cache = set()
        self.host_stats_buffer = {}  # ip -> {'pkts': count, 'bytes': total, 'ports': set(), 'last_seen': time}
        self.last_flush = time.time()
        self.load_cache()

    @classmethod
    def get_instance(cls):
        if cls._instance is None:
            cls._instance = ZeroTrustAssetTracker()
        return cls._instance

    def load_cache(self):
        """Loads all previously known hosts into fast memory cache."""
        with self.lock:
            all_hosts = KnownHost.get_all(limit=5000)
            self.known_ips_cache = {h.ip_address for h in all_hosts}
        print(f"[ZERO-TRUST] Initialized asset tracker with {len(self.known_ips_cache)} known hosts.")

    def inspect_packet(self, src_ip, dst_ip, proto, dst_port, pkt_len):
        """
        Processes every incoming/outgoing packet:
        - If src_ip is completely unknown: raises INSTANT alert, records host, and notifies operator.
        - Buffers traffic metrics for batch database synchronization.
        """
        if not src_ip or src_ip in ('0.0.0.0', '255.255.255.255'):
            return

        is_new = False
        with self.lock:
            if src_ip not in self.known_ips_cache:
                self.known_ips_cache.add(src_ip)
                is_new = True

        if is_new:
            self._handle_brand_new_host(src_ip, dst_ip, proto, dst_port, pkt_len)
        else:
            self._buffer_traffic(src_ip, proto, dst_port, pkt_len)

    def _handle_brand_new_host(self, src_ip, dst_ip, proto, dst_port, pkt_len):
        """Dispatches immediate Zero-Trust alerts when an unseen host enters the network."""
        # 1. Register in database
        host_record, _ = KnownHost.register_or_update(
            ip_address=src_ip,
            port=dst_port,
            proto=proto,
            pkt_bytes=pkt_len
        )

        # 2. Check sensitivity of target port
        sensitive_ports = {22: 'SSH', 21: 'FTP', 23: 'Telnet', 3389: 'RDP', 445: 'SMB', 135: 'RPC', 3306: 'MySQL', 5432: 'PostgreSQL'}
        is_sensitive = dst_port in sensitive_ports
        service_name = sensitive_ports.get(dst_port, str(dst_port))
        severity = 'HIGH' if is_sensitive else 'MEDIUM'

        title = f"🚨 New Entity Discovered: {src_ip}"
        message = (f"Zero-Trust Asset Discovery: An uncatalogued host ({src_ip}) entered the network "
                   f"communicating with target {dst_ip}:{dst_port} ({service_name}/{proto}). Initial payload: {pkt_len} bytes.")

        # 3. Create Alert in database
        try:
            # Create synthetic flow and detection for tracking if needed
            flow_id = NetworkFlow.create({
                'source_ip': src_ip,
                'destination_ip': dst_ip,
                'protocol': proto,
                'destination_port': dst_port,
                'flow_duration': 0.001,
                'total_flow_size': pkt_len,
                'average_packet_size': pkt_len,
                'packet_count': 1,
                'packets_per_second': 1.0,
                'bytes_per_second': float(pkt_len),
                'traffic_source': 'zero_trust_discovery'
            })
            det_id = Detection.create(
                flow_id=flow_id,
                prediction='ATTACK' if is_sensitive else 'NORMAL',
                attack_type='UNKNOWN',
                confidence=0.85,
                threat_score=60 if is_sensitive else 35,
                severity=severity,
                indicators=f"Zero-Trust Discovery: First observed packet from host {src_ip} targeting {service_name}",
                traffic_source='zero_trust_discovery'
            )
            Alert.create(
                detection_id=det_id,
                title=title,
                message=message,
                severity=severity,
                status='NEW'
            )
        except Exception as e:
            print(f"[ZERO-TRUST ERROR] Error persisting discovery alert: {e}")

        # 4. Push real-time event to SSE Event Bus (Triggers browser sound & toast)
        event_bus.publish_new_host({
            'ip_address': src_ip,
            'target_ip': dst_ip,
            'destination_port': dst_port,
            'protocol': proto,
            'service_name': service_name,
            'severity': severity,
            'title': title,
            'message': message,
            'first_seen': host_record.first_seen if host_record else time.strftime('%Y-%m-%d %H:%M:%S')
        })

        print(f"\n⚡ [ZERO-TRUST DISCOVERY] New host appeared: {src_ip} -> {dst_ip}:{dst_port} ({proto}) | Severity: {severity}\n")

    def _buffer_traffic(self, ip, proto, port, pkt_len):
        """Buffers metric increments and periodically flushes to SQLite database."""
        now = time.time()
        with self.lock:
            if ip not in self.host_stats_buffer:
                self.host_stats_buffer[ip] = {'pkts': 1, 'bytes': pkt_len, 'ports': {port} if port else set(), 'proto': {proto}}
            else:
                entry = self.host_stats_buffer[ip]
                entry['pkts'] += 1
                entry['bytes'] += pkt_len
                if port: entry['ports'].add(port)
                if proto: entry['proto'].add(proto)

            # Flush every 5 seconds or when buffer gets large
            if (now - self.last_flush) >= 5.0 or len(self.host_stats_buffer) >= 50:
                self._flush_buffer_to_db()
                self.last_flush = now

    def _flush_buffer_to_db(self):
        """Writes buffered telemetry to known_hosts table."""
        if not self.host_stats_buffer:
            return
        buffer_copy = self.host_stats_buffer
        self.host_stats_buffer = {}
        threading.Thread(target=self._async_db_flush, args=(buffer_copy,), daemon=True).start()

    def _async_db_flush(self, buffer_data):
        for ip, stats in buffer_data.items():
            try:
                for p in stats['ports']:
                    KnownHost.register_or_update(ip, port=p, pkt_bytes=0)
            except Exception:
                pass

# Global singleton asset tracker
asset_tracker = ZeroTrustAssetTracker.get_instance()
