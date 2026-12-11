import os
import sys
import time
import subprocess
import threading
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SRC_DIR = os.path.join(BASE_DIR, "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

from database.models import BlockedIP, DefenseConfig, SystemLog
from .event_stream import event_bus

class ActiveDefenseEngine:
    """
    Intrusion Prevention System (IPS) & Active Defense Engine for AI-NSMS:
    Features:
    - Real-time kernel packet blocking via Linux iptables / nftables / ufw
    - Ultra-fast zero-latency in-memory software packet filtering & dropping
    - Automated threat mitigation based on AI threat score & attack signature
    - Dynamic auto-quarantine with configurable ban duration and auto-unban
    - Granular whitelist protection to prevent accidental self-blocking
    - Multi-tenant event broadcasting to SOC operations center
    """
    _instance = None

    def __init__(self):
        self.lock = threading.Lock()
        self.blocked_ips_set = set()
        self.whitelist_set = set()
        self.firewall_available = self._detect_firewall()
        self.is_running = True
        self.load_state()

        # Start background quarantine expiration watcher
        self.cleanup_thread = threading.Thread(target=self._expiration_worker, daemon=True, name="IPSExpirationWorker")
        self.cleanup_thread.start()

    @classmethod
    def get_instance(cls):
        if cls._instance is None:
            cls._instance = ActiveDefenseEngine()
        return cls._instance

    def _detect_firewall(self):
        """Checks if iptables or ufw can be executed on this host."""
        if os.geteuid() == 0:
            return True
        # Check sudo without password or presence
        try:
            res = subprocess.run(['which', 'iptables'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            return res.returncode == 0
        except Exception:
            return False

    def load_state(self):
        """Loads active blocked IPs and whitelist from database into fast memory sets."""
        with self.lock:
            # 1. Load active blocked IPs
            self.blocked_ips_set = BlockedIP.get_active_set()

            # 2. Load whitelist
            wl_str = DefenseConfig.get('whitelist', '127.0.0.1,::1,localhost,10.0.0.1')
            self.whitelist_set = {ip.strip() for ip in wl_str.split(',') if ip.strip()}

        print(f"[ACTIVE DEFENSE] Loaded {len(self.blocked_ips_set)} active blocked IPs and {len(self.whitelist_set)} whitelisted IPs.")

    def is_whitelisted(self, ip_address):
        """Checks if the target IP is protected by the whitelist."""
        if not ip_address:
            return True
        ip = ip_address.strip()
        # Always whitelist loopback and basic local interfaces
        if ip in ('127.0.0.1', '::1', 'localhost', '0.0.0.0'):
            return True
        return ip in self.whitelist_set

    def is_ip_blocked(self, ip_address):
        """O(1) memory lookup to check if an incoming packet/flow is from a banned IP."""
        if not ip_address:
            return False
        return ip_address.strip() in self.blocked_ips_set

    def _apply_os_firewall_block(self, ip_address):
        """Applies iptables rule to drop all traffic from the malicious IP at the kernel layer."""
        if not self.firewall_available:
            return False, "Operating in in-memory software drop mode (Elevated privileges required for kernel iptables drop)."
        try:
            # Test if rule already exists to avoid duplicate rules
            check_cmd = ['iptables', '-C', 'INPUT', '-s', ip_address, '-j', 'DROP']
            if subprocess.run(check_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode != 0:
                # Insert at top of INPUT chain
                insert_cmd = ['iptables', '-I', 'INPUT', '-s', ip_address, '-j', 'DROP']
                res = subprocess.run(insert_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                if res.returncode == 0:
                    return True, "Applied iptables DROP rule."
                else:
                    return False, f"iptables error: {res.stderr.strip()}"
            return True, "iptables rule already exists."
        except Exception as e:
            return False, f"Firewall exception: {e}"

    def _remove_os_firewall_block(self, ip_address):
        """Removes the iptables DROP rule when unblocking an IP."""
        if not self.firewall_available:
            return True, "In-memory mode only."
        try:
            del_cmd = ['iptables', '-D', 'INPUT', '-s', ip_address, '-j', 'DROP']
            subprocess.run(del_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return True, "Removed iptables rule."
        except Exception as e:
            return False, str(e)

    def block_ip(self, ip_address, reason, attack_type='MANUAL', threat_score=100,
                 blocked_by='SYSTEM_AUTO', duration_seconds=3600, notes=''):
        """
        Actively blocks an IP address:
        1. Checks whitelist (aborts if whitelisted).
        2. Adds to active memory set for instantaneous packet dropping.
        3. Attempts kernel iptables DROP rule.
        4. Persists to database.
        5. Emits real-time notification to event bus.
        """
        ip = str(ip_address).strip()
        if not ip:
            return False, "Invalid IP address."

        if self.is_whitelisted(ip):
            print(f"[ACTIVE DEFENSE] Block rejected: IP {ip} is in whitelist!")
            return False, f"Cannot block {ip}: IP address is whitelisted."

        with self.lock:
            self.blocked_ips_set.add(ip)

        # Apply kernel firewall
        fw_ok, fw_msg = self._apply_os_firewall_block(ip)

        # Record in database
        block_id = BlockedIP.block(
            ip_address=ip,
            reason=reason,
            attack_type=attack_type,
            threat_score=threat_score,
            blocked_by=blocked_by,
            duration_seconds=duration_seconds,
            notes=f"{notes} [Firewall: {fw_msg}]".strip()
        )

        # Audit log
        SystemLog.create(
            user_id=1,
            action='IPS_IP_BLOCKED',
            description=f"Blocked {ip} ({attack_type}). Reason: {reason}. Duration: {duration_seconds}s. Threat Score: {threat_score}",
            ip_address=ip
        )

        # Broadcast live event to SOC operators
        event_bus.publish_block({
            'id': block_id,
            'ip_address': ip,
            'reason': reason,
            'attack_type': attack_type,
            'threat_score': threat_score,
            'blocked_by': blocked_by,
            'duration_seconds': duration_seconds,
            'firewall_status': 'ACTIVE' if fw_ok else 'SOFTWARE_DROP'
        })

        print(f"\n🛡️ [ACTIVE DEFENSE: IPS BLOCKED] IP: {ip} | Attack: {attack_type} | Threat: {threat_score}/100 | Action: BANNED ({duration_seconds}s) | Status: {fw_msg}\n")
        return True, f"Successfully blocked {ip}. {fw_msg}"

    def unblock_ip(self, ip_address, unblocked_by='ADMIN'):
        """Unblocks a banned IP address, restores traffic flow, and cleans up firewall rules."""
        ip = str(ip_address).strip()
        with self.lock:
            if ip in self.blocked_ips_set:
                self.blocked_ips_set.remove(ip)

        self._remove_os_firewall_block(ip)
        success = BlockedIP.unblock(ip, unblocked_by=unblocked_by)

        SystemLog.create(
            user_id=1,
            action='IPS_IP_UNBLOCKED',
            description=f"Unblocked IP {ip} by {unblocked_by}",
            ip_address=ip
        )

        event_bus.publish_unblock({
            'ip_address': ip,
            'unblocked_by': unblocked_by
        })

        print(f"🔓 [ACTIVE DEFENSE: UNBLOCKED] IP: {ip} unblocked by {unblocked_by}")
        return success, f"IP {ip} unblocked successfully."

    def evaluate_and_mitigate(self, flow_result):
        """
        Autonomous Threat Mitigation Engine:
        Analyzes AI detection result. If IPS mode is ENFORCING and threat exceeds policy threshold,
        actively neutralizes the threat by banning the attacker IP.
        """
        ips_mode = DefenseConfig.get('ips_mode', 'ENFORCING').upper()
        if ips_mode != 'ENFORCING':
            return False, "IPS is in MONITOR_ONLY mode."

        prediction = flow_result.get('prediction', 'NORMAL')
        if prediction != 'ATTACK':
            return False, "Not an attack."

        flow = flow_result.get('flow', {})
        src_ip = flow.get('source_ip')
        if not src_ip or self.is_whitelisted(src_ip):
            return False, "Source IP is whitelisted or invalid."

        # Already blocked?
        if self.is_ip_blocked(src_ip):
            # Increment dropped statistics
            pkts = flow.get('packet_count', 1)
            bytes_cnt = flow.get('total_flow_size', 0.0)
            BlockedIP.increment_dropped(src_ip, pkts, bytes_cnt)
            return True, f"IP {src_ip} is already blocked. Traffic dropped."

        threat_score = flow_result.get('threat_score', 0)
        attack_type = flow_result.get('attack_type', 'UNKNOWN')
        severity = flow_result.get('severity', 'LOW')

        auto_threshold = int(DefenseConfig.get('auto_block_threshold', '70'))
        default_duration = int(DefenseConfig.get('default_ban_duration', '3600'))

        # Decide whether to auto-block
        critical_types = {'DDOS', 'BRUTE_FORCE', 'PORT_SCAN', 'WEB_ATTACK', 'EXPLOIT', 'MALWARE', 'C2_BEACON'}
        should_block = (threat_score >= auto_threshold) or (attack_type in critical_types and threat_score >= 60) or (severity == 'CRITICAL')

        if should_block:
            reason = f"Automated IPS Defense: {attack_type} detected with Threat Score {threat_score}/100 ({severity})."
            ok, msg = self.block_ip(
                ip_address=src_ip,
                reason=reason,
                attack_type=attack_type,
                threat_score=threat_score,
                blocked_by='IPS_AUTONOMOUS',
                duration_seconds=default_duration,
                notes=f"Indicators: {flow_result.get('indicators', '')}"
            )
            return ok, msg

        return False, "Threat did not exceed automatic mitigation threshold."

    def _expiration_worker(self):
        """Background daemon: checks for expired quarantines and releases them."""
        while self.is_running:
            try:
                time.sleep(10)
                # Re-sync set to flush expired bans
                active_set = BlockedIP.get_active_set()
                with self.lock:
                    expired_ips = self.blocked_ips_set - active_set
                    for exp_ip in expired_ips:
                        self._remove_os_firewall_block(exp_ip)
                        print(f"[ACTIVE DEFENSE] Auto-quarantine expired for IP: {exp_ip}. Restoring access.")
                    self.blocked_ips_set = active_set
            except Exception as e:
                print(f"[ACTIVE DEFENSE ERROR] Expiration worker error: {e}")

# Global singleton instance
active_defense = ActiveDefenseEngine.get_instance()
