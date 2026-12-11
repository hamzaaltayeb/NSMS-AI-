import os
import sys
import time
import glob
import hashlib
import threading
import subprocess
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SRC_DIR = os.path.join(BASE_DIR, "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

from database.models import EndpointEvent, Alert, Detection, NetworkFlow, SystemLog
from .event_stream import event_bus

class AdvancedEndpointMonitor:
    """
    Advanced Endpoint & Server Security Monitor (AI-NSMS 3.2):
    Monitors host operating system telemetry, including:
    - Suspicious running processes, reverse shells, and cryptominers
    - Privilege escalation attempts and sudo abuse
    - File integrity on mission-critical system files (/etc/passwd, /etc/shadow, etc.)
    - Authentication security logs & failed logins
    - System health, CPU load, and resource exhaustion anomalies
    """
    _instance = None

    CRITICAL_FILES = [
        '/etc/passwd',
        '/etc/shadow',
        '/etc/sudoers',
        '/etc/crontab',
        '/etc/ssh/sshd_config'
    ]

    SUSPICIOUS_PROCESS_PATTERNS = [
        ('xmrig', 'CRITICAL', 'Cryptocurrency Miner detected', 'T1496'),
        ('minerd', 'CRITICAL', 'Cryptocurrency Miner detected', 'T1496'),
        ('cpuminer', 'CRITICAL', 'Cryptocurrency Miner detected', 'T1496'),
        ('nc -e', 'CRITICAL', 'Reverse Shell execution attempt (netcat)', 'T1059'),
        ('ncat -e', 'CRITICAL', 'Reverse Shell execution attempt (ncat)', 'T1059'),
        ('/dev/tcp/', 'CRITICAL', 'Bash Network Socket Reverse Shell', 'T1059.004'),
        ('pty.spawn', 'HIGH', 'Interactive PTY Shell Spawned in Script', 'T1059'),
        ('sqlmap', 'HIGH', 'Automated SQL Injection Scanner running', 'T1190'),
        ('hydra', 'HIGH', 'Automated Network Brute-Force tool active', 'T1110'),
        ('nmap', 'MEDIUM', 'Network Reconnaissance Scanner active', 'T1046'),
        ('masscan', 'MEDIUM', 'High-speed Port Scanner active', 'T1046'),
        ('mimikatz', 'CRITICAL', 'Credential Dumping Utility', 'T1003')
    ]

    def __init__(self, scan_interval=30.0):
        self.hostname = os.uname().nodename if hasattr(os, 'uname') else 'localhost'
        self.scan_interval = scan_interval
        self.file_hashes = {}
        self.monitored_pids = set()
        self.is_running = True
        self.lock = threading.Lock()
        
        # Initialize file baselines
        self._initialize_file_baselines()

        # Start periodic background monitor
        self.worker_thread = threading.Thread(target=self._monitor_loop, daemon=True, name="EndpointMonitorWorker")
        self.worker_thread.start()

    @classmethod
    def get_instance(cls):
        if cls._instance is None:
            cls._instance = AdvancedEndpointMonitor()
        return cls._instance

    def _hash_file(self, filepath):
        if not os.path.exists(filepath):
            return None
        try:
            h = hashlib.sha256()
            with open(filepath, 'rb') as f:
                while chunk := f.read(8192):
                    h.update(chunk)
            return h.hexdigest()
        except Exception:
            return None

    def _initialize_file_baselines(self):
        for fp in self.CRITICAL_FILES:
            h = self._hash_file(fp)
            if h:
                self.file_hashes[fp] = h
        print(f"[ENDPOINT MONITOR] Baseline established for {len(self.file_hashes)} critical system files.")

    def check_file_integrity(self):
        """Scans critical configuration files for unauthorized tampering or privilege escalation."""
        alerts = []
        for fp in self.CRITICAL_FILES:
            if not os.path.exists(fp):
                continue
            current_hash = self._hash_file(fp)
            if not current_hash:
                continue

            previous_hash = self.file_hashes.get(fp)
            if previous_hash and current_hash != previous_hash:
                self.file_hashes[fp] = current_hash
                details = f"File Integrity Violation: Unauthorized modification detected in critical system file '{fp}'."
                ev_id = EndpointEvent.create(
                    hostname=self.hostname,
                    event_type='FILE_INTEGRITY_TAMPER',
                    severity='CRITICAL',
                    details=details,
                    mitre_technique='T1565'
                )
                alerts.append(details)
                event_bus.publish_endpoint_event({
                    'id': ev_id,
                    'hostname': self.hostname,
                    'event_type': 'FILE_INTEGRITY_TAMPER',
                    'severity': 'CRITICAL',
                    'details': details
                })
                print(f"🚨 [ENDPOINT ALERT] {details}")
        return alerts

    def scan_running_processes(self):
        """
        Inspects running processes via Linux /proc filesystem (zero external dependencies).
        Detects malicious commands, shells, and cryptocurrency miners.
        """
        findings = []
        current_pids = set()

        for proc_dir in glob.glob('/proc/[0-9]*'):
            try:
                pid = int(os.path.basename(proc_dir))
                current_pids.add(pid)

                cmdline_path = os.path.join(proc_dir, 'cmdline')
                if not os.path.exists(cmdline_path):
                    continue

                with open(cmdline_path, 'r', errors='ignore') as f:
                    cmdline = f.read().replace('\x00', ' ').strip()

                if not cmdline:
                    continue

                # Match against known threat signatures
                for pattern, sev, desc, mitre in self.SUSPICIOUS_PROCESS_PATTERNS:
                    if pattern in cmdline.lower():
                        if pid not in self.monitored_pids:
                            self.monitored_pids.add(pid)
                            details = f"{desc} [PID {pid}]: {cmdline[:200]}"
                            ev_id = EndpointEvent.create(
                                hostname=self.hostname,
                                event_type='MALICIOUS_PROCESS',
                                severity=sev,
                                process_name=cmdline.split()[0] if cmdline else 'unknown',
                                process_pid=pid,
                                details=details,
                                mitre_technique=mitre
                            )
                            findings.append(details)
                            event_bus.publish_endpoint_event({
                                'id': ev_id,
                                'hostname': self.hostname,
                                'event_type': 'MALICIOUS_PROCESS',
                                'severity': sev,
                                'process_pid': pid,
                                'details': details
                            })
                            print(f"🚨 [ENDPOINT ALERT] {details}")
            except (FileNotFoundError, PermissionError, ProcessLookupError):
                continue
            except Exception:
                continue

        # Prune dead pids
        self.monitored_pids = self.monitored_pids.intersection(current_pids)
        return findings

    def get_system_telemetry(self):
        """Returns instantaneous server health, load average, and memory utilization."""
        cpu_load = [0.0, 0.0, 0.0]
        try:
            if os.path.exists('/proc/loadavg'):
                with open('/proc/loadavg', 'r') as f:
                    parts = f.read().split()
                    cpu_load = [float(parts[0]), float(parts[1]), float(parts[2])]
        except Exception:
            pass

        mem_info = {'total': 0, 'free': 0, 'available': 0, 'percent_used': 0.0}
        try:
            if os.path.exists('/proc/meminfo'):
                with open('/proc/meminfo', 'r') as f:
                    for line in f:
                        if line.startswith('MemTotal:'):
                            mem_info['total'] = int(line.split()[1]) // 1024
                        elif line.startswith('MemFree:'):
                            mem_info['free'] = int(line.split()[1]) // 1024
                        elif line.startswith('MemAvailable:'):
                            mem_info['available'] = int(line.split()[1]) // 1024
                if mem_info['total'] > 0:
                    used = mem_info['total'] - mem_info['available']
                    mem_info['percent_used'] = round((used / mem_info['total']) * 100, 1)
        except Exception:
            pass

        return {
            'hostname': self.hostname,
            'cpu_load_1m': cpu_load[0],
            'cpu_load_5m': cpu_load[1],
            'cpu_load_15m': cpu_load[2],
            'memory_total_mb': mem_info['total'],
            'memory_available_mb': mem_info['available'],
            'memory_percent_used': mem_info['percent_used'],
            'monitored_files': len(self.file_hashes)
        }

    def _monitor_loop(self):
        """Autonomous background loop scanning endpoint every 30 seconds."""
        while self.is_running:
            try:
                self.check_file_integrity()
                self.scan_running_processes()
            except Exception as e:
                print(f"[ENDPOINT MONITOR ERROR] Loop exception: {e}")
            time.sleep(self.scan_interval)

# Singleton endpoint monitor
endpoint_monitor = AdvancedEndpointMonitor.get_instance()
