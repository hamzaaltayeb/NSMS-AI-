import os
import json
from datetime import datetime
from werkzeug.security import generate_password_hash, check_password_hash
from .connection import get_db

class User:
    def __init__(self, id=None, username='', email='', password_hash='', role='SECURITY_ANALYST', is_active=1, must_change_password=0, created_at=None, last_login=None):
        self.id = id
        self.username = username
        self.email = email
        self.password_hash = password_hash
        self.role = role
        self.is_active = bool(is_active)
        self.must_change_password = bool(must_change_password)
        self.created_at = created_at or datetime.now().isoformat()
        self.last_login = last_login

    def verify_password(self, password):
        return check_password_hash(self.password_hash, password)

    def to_dict(self):
        return {
            'id': self.id,
            'username': self.username,
            'email': self.email,
            'role': self.role,
            'is_active': self.is_active,
            'must_change_password': self.must_change_password,
            'created_at': self.created_at,
            'last_login': self.last_login
        }

    @staticmethod
    def from_row(row):
        if not row:
            return None
        return User(
            id=row['id'],
            username=row['username'],
            email=row['email'],
            password_hash=row['password_hash'],
            role=row['role'],
            is_active=row['is_active'],
            must_change_password=row['must_change_password'],
            created_at=row['created_at'],
            last_login=row['last_login']
        )

    @classmethod
    def find_by_username_or_email(cls, identifier):
        with get_db() as conn:
            cur = conn.cursor()
            cur.execute('SELECT * FROM users WHERE (username = ? OR email = ?) LIMIT 1', (identifier, identifier))
            return cls.from_row(cur.fetchone())

    @classmethod
    def find_by_id(cls, user_id):
        with get_db() as conn:
            cur = conn.cursor()
            cur.execute('SELECT * FROM users WHERE id = ? LIMIT 1', (user_id,))
            return cls.from_row(cur.fetchone())

    @classmethod
    def get_all(cls):
        with get_db() as conn:
            cur = conn.cursor()
            cur.execute('SELECT * FROM users ORDER BY id ASC')
            return [cls.from_row(r) for r in cur.fetchall()]

    @classmethod
    def create(cls, username, email, password, role='SECURITY_ANALYST', must_change=False):
        hashed = generate_password_hash(password)
        now = datetime.now().isoformat()
        with get_db() as conn:
            cur = conn.cursor()
            cur.execute(
                'INSERT INTO users (username, email, password_hash, role, is_active, must_change_password, created_at) VALUES (?, ?, ?, ?, 1, ?, ?)',
                (username, email, hashed, role, 1 if must_change else 0, now)
            )
            return cur.lastrowid

    @classmethod
    def update_last_login(cls, user_id):
        now = datetime.now().isoformat()
        with get_db() as conn:
            cur = conn.cursor()
            cur.execute('UPDATE users SET last_login = ? WHERE id = ?', (now, user_id))

    @classmethod
    def update_password(cls, user_id, new_password):
        hashed = generate_password_hash(new_password)
        with get_db() as conn:
            cur = conn.cursor()
            cur.execute('UPDATE users SET password_hash = ?, must_change_password = 0 WHERE id = ?', (hashed, user_id))

    @classmethod
    def toggle_active(cls, user_id, is_active):
        with get_db() as conn:
            cur = conn.cursor()
            cur.execute('UPDATE users SET is_active = ? WHERE id = ?', (1 if is_active else 0, user_id))

    @classmethod
    def update_role(cls, user_id, new_role):
        with get_db() as conn:
            cur = conn.cursor()
            cur.execute('UPDATE users SET role = ? WHERE id = ?', (new_role, user_id))

    @classmethod
    def delete(cls, user_id):
        with get_db() as conn:
            cur = conn.cursor()
            cur.execute('DELETE FROM users WHERE id = ?', (user_id,))


class NetworkFlow:
    def __init__(self, id=None, source_ip='', destination_ip='', protocol='TCP', destination_port=80, flow_duration=0.0,
                 total_flow_size=0.0, average_packet_size=0.0, std_packet_size=0.0, packet_count=0,
                 average_inter_arrival_time=0.0, maximum_inter_arrival_time=0.0, packets_per_second=0.0,
                 bytes_per_second=0.0, captured_at=None, traffic_source='live', session_id=''):
        self.id = id
        self.source_ip = source_ip
        self.destination_ip = destination_ip
        self.protocol = protocol
        self.destination_port = destination_port
        self.flow_duration = float(flow_duration)
        self.total_flow_size = float(total_flow_size)
        self.average_packet_size = float(average_packet_size)
        self.std_packet_size = float(std_packet_size)
        self.packet_count = int(packet_count)
        self.average_inter_arrival_time = float(average_inter_arrival_time)
        self.maximum_inter_arrival_time = float(maximum_inter_arrival_time)
        self.packets_per_second = float(packets_per_second)
        self.bytes_per_second = float(bytes_per_second)
        self.captured_at = captured_at or datetime.now().isoformat()
        self.traffic_source = traffic_source or 'live'
        self.session_id = session_id or ''

    def to_dict(self):
        return {
            'id': self.id,
            'source_ip': self.source_ip,
            'destination_ip': self.destination_ip,
            'protocol': self.protocol,
            'destination_port': self.destination_port,
            'flow_duration': round(self.flow_duration, 4),
            'total_flow_size': self.total_flow_size,
            'average_packet_size': round(self.average_packet_size, 2),
            'std_packet_size': round(self.std_packet_size, 2),
            'packet_count': self.packet_count,
            'average_inter_arrival_time': round(self.average_inter_arrival_time, 5),
            'maximum_inter_arrival_time': round(self.maximum_inter_arrival_time, 5),
            'packets_per_second': round(self.packets_per_second, 2),
            'bytes_per_second': round(self.bytes_per_second, 2),
            'captured_at': self.captured_at,
            'traffic_source': self.traffic_source,
            'session_id': self.session_id
        }

    @staticmethod
    def from_row(row):
        if not row: return None
        keys = row.keys() if hasattr(row, 'keys') else []
        return NetworkFlow(
            id=row['id'],
            source_ip=row['source_ip'],
            destination_ip=row['destination_ip'],
            protocol=row['protocol'],
            destination_port=row['destination_port'],
            flow_duration=row['flow_duration'],
            total_flow_size=row['total_flow_size'],
            average_packet_size=row['average_packet_size'],
            std_packet_size=row['std_packet_size'],
            packet_count=row['packet_count'],
            average_inter_arrival_time=row['average_inter_arrival_time'],
            maximum_inter_arrival_time=row['maximum_inter_arrival_time'],
            packets_per_second=row['packets_per_second'],
            bytes_per_second=row['bytes_per_second'],
            captured_at=row['captured_at'],
            traffic_source=row['traffic_source'] if 'traffic_source' in keys else 'live',
            session_id=row['session_id'] if 'session_id' in keys else ''
        )

    @classmethod
    def create(cls, flow_data):
        now = flow_data.get('captured_at') or datetime.now().isoformat()
        traffic_source = flow_data.get('traffic_source', 'live')
        session_id = flow_data.get('session_id', '')
        with get_db() as conn:
            cur = conn.cursor()
            cur.execute("""
                INSERT INTO network_flows (
                    source_ip, destination_ip, protocol, destination_port,
                    flow_duration, total_flow_size, average_packet_size, std_packet_size,
                    packet_count, average_inter_arrival_time, maximum_inter_arrival_time,
                    packets_per_second, bytes_per_second, captured_at, traffic_source, session_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                flow_data.get('source_ip', '127.0.0.1'),
                flow_data.get('destination_ip', '192.168.1.1'),
                str(flow_data.get('protocol', 'TCP')),
                int(flow_data.get('destination_port', 80)),
                float(flow_data.get('flow_duration', 0.0)),
                float(flow_data.get('total_flow_size', 0.0)),
                float(flow_data.get('average_packet_size', 0.0)),
                float(flow_data.get('std_packet_size', 0.0)),
                int(flow_data.get('packet_count', 0)),
                float(flow_data.get('average_inter_arrival_time', 0.0)),
                float(flow_data.get('maximum_inter_arrival_time', 0.0)),
                float(flow_data.get('packets_per_second', 0.0)),
                float(flow_data.get('bytes_per_second', 0.0)),
                now,
                traffic_source,
                session_id
            ))
            return cur.lastrowid

    @classmethod
    def get_all(cls, limit=100, offset=0, traffic_source=None, session_id=None):
        with get_db() as conn:
            cur = conn.cursor()
            query = 'SELECT * FROM network_flows WHERE 1=1'
            params = []
            if traffic_source and traffic_source != 'ALL':
                query += ' AND traffic_source = ?'
                params.append(traffic_source)
            if session_id:
                query += ' AND session_id = ?'
                params.append(session_id)
            query += ' ORDER BY id DESC LIMIT ? OFFSET ?'
            params.extend([limit, offset])
            cur.execute(query, tuple(params))
            return [cls.from_row(r) for r in cur.fetchall()]

    @classmethod
    def count(cls, traffic_source=None, session_id=None):
        with get_db() as conn:
            cur = conn.cursor()
            query = 'SELECT COUNT(*) FROM network_flows WHERE 1=1'
            params = []
            if traffic_source and traffic_source != 'ALL':
                query += ' AND traffic_source = ?'
                params.append(traffic_source)
            if session_id:
                query += ' AND session_id = ?'
                params.append(session_id)
            cur.execute(query, tuple(params))
            return cur.fetchone()[0]


class Detection:
    def __init__(self, id=None, flow_id=None, prediction='NORMAL', attack_type='NORMAL', confidence=1.0,
                 threat_score=0, severity='LOW', indicators='', detected_at=None, traffic_source='live', session_id=''):
        self.id = id
        self.flow_id = flow_id
        self.prediction = prediction
        self.attack_type = attack_type
        self.confidence = float(confidence)
        self.threat_score = int(threat_score)
        self.severity = severity
        self.indicators = indicators or ''
        self.detected_at = detected_at or datetime.now().isoformat()
        self.traffic_source = traffic_source or 'live'
        self.session_id = session_id or ''

    def to_dict(self):
        return {
            'id': self.id,
            'flow_id': self.flow_id,
            'prediction': self.prediction,
            'attack_type': self.attack_type,
            'confidence': round(self.confidence, 4),
            'threat_score': self.threat_score,
            'severity': self.severity,
            'indicators': self.indicators,
            'detected_at': self.detected_at,
            'traffic_source': self.traffic_source,
            'session_id': self.session_id
        }

    @staticmethod
    def from_row(row):
        if not row: return None
        keys = row.keys() if hasattr(row, 'keys') else []
        return Detection(
            id=row['id'],
            flow_id=row['flow_id'],
            prediction=row['prediction'],
            attack_type=row['attack_type'],
            confidence=row['confidence'],
            threat_score=row['threat_score'],
            severity=row['severity'],
            indicators=row['indicators'],
            detected_at=row['detected_at'],
            traffic_source=row['traffic_source'] if 'traffic_source' in keys else 'live',
            session_id=row['session_id'] if 'session_id' in keys else ''
        )

    @classmethod
    def create(cls, flow_id, prediction, attack_type, confidence, threat_score, severity, indicators='', traffic_source='live', session_id=''):
        now = datetime.now().isoformat()
        with get_db() as conn:
            cur = conn.cursor()
            cur.execute("""
                INSERT INTO detections (flow_id, prediction, attack_type, confidence, threat_score, severity, indicators, detected_at, traffic_source, session_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (flow_id, prediction, attack_type, float(confidence), int(threat_score), severity, indicators, now, traffic_source, session_id))
            return cur.lastrowid

    @classmethod
    def get_all(cls, limit=50, offset=0, attack_type=None, severity=None, traffic_source=None, session_id=None):
        with get_db() as conn:
            cur = conn.cursor()
            query = """
                SELECT d.*, f.source_ip, f.destination_ip, f.protocol, f.destination_port, f.packets_per_second, f.bytes_per_second, f.traffic_source as flow_source
                FROM detections d
                JOIN network_flows f ON d.flow_id = f.id
                WHERE 1=1
            """
            params = []
            if attack_type and attack_type != 'ALL':
                query += ' AND d.attack_type = ?'
                params.append(attack_type)
            if severity and severity != 'ALL':
                query += ' AND d.severity = ?'
                params.append(severity)
            if traffic_source and traffic_source != 'ALL':
                query += ' AND (d.traffic_source = ? OR f.traffic_source = ?)'
                params.extend([traffic_source, traffic_source])
            if session_id:
                query += ' AND d.session_id = ?'
                params.append(session_id)
            query += ' ORDER BY d.id DESC LIMIT ? OFFSET ?'
            params.extend([limit, offset])
            cur.execute(query, tuple(params))
            results = []
            for r in cur.fetchall():
                d = cls.from_row(r).to_dict()
                d['source_ip'] = r['source_ip']
                d['destination_ip'] = r['destination_ip']
                d['protocol'] = r['protocol']
                d['destination_port'] = r['destination_port']
                d['packets_per_second'] = r['packets_per_second']
                d['bytes_per_second'] = r['bytes_per_second']
                d['traffic_source'] = r['traffic_source'] if 'traffic_source' in r.keys() else 'live'
                results.append(d)
            return results

    @classmethod
    def find_by_id_with_flow(cls, detection_id):
        with get_db() as conn:
            cur = conn.cursor()
            cur.execute("""
                SELECT d.*, f.source_ip, f.destination_ip, f.protocol, f.destination_port,
                       f.flow_duration, f.total_flow_size, f.average_packet_size, f.std_packet_size,
                       f.packet_count, f.average_inter_arrival_time, f.maximum_inter_arrival_time,
                       f.packets_per_second, f.bytes_per_second, f.captured_at, f.traffic_source as flow_source
                FROM detections d
                JOIN network_flows f ON d.flow_id = f.id
                WHERE d.id = ? LIMIT 1
            """, (detection_id,))
            r = cur.fetchone()
            if not r: return None
            data = cls.from_row(r).to_dict()
            data['flow'] = {
                'id': r['flow_id'],
                'source_ip': r['source_ip'],
                'destination_ip': r['destination_ip'],
                'protocol': r['protocol'],
                'destination_port': r['destination_port'],
                'flow_duration': r['flow_duration'],
                'total_flow_size': r['total_flow_size'],
                'average_packet_size': r['average_packet_size'],
                'std_packet_size': r['std_packet_size'],
                'packet_count': r['packet_count'],
                'average_inter_arrival_time': r['average_inter_arrival_time'],
                'maximum_inter_arrival_time': r['maximum_inter_arrival_time'],
                'packets_per_second': r['packets_per_second'],
                'bytes_per_second': r['bytes_per_second'],
                'captured_at': r['captured_at'],
                'traffic_source': r['flow_source']
            }
            return data

    @classmethod
    def count(cls, traffic_source=None, session_id=None):
        with get_db() as conn:
            cur = conn.cursor()
            query = 'SELECT COUNT(*) FROM detections WHERE 1=1'
            params = []
            if traffic_source and traffic_source != 'ALL':
                query += ' AND traffic_source = ?'
                params.append(traffic_source)
            if session_id:
                query += ' AND session_id = ?'
                params.append(session_id)
            cur.execute(query, tuple(params))
            return cur.fetchone()[0]


class Alert:
    def __init__(self, id=None, detection_id=None, title='', message='', severity='LOW', status='NEW',
                 created_at=None, acknowledged_at=None, resolved_at=None):
        self.id = id
        self.detection_id = detection_id
        self.title = title
        self.message = message
        self.severity = severity
        self.status = status
        self.created_at = created_at or datetime.now().isoformat()
        self.acknowledged_at = acknowledged_at
        self.resolved_at = resolved_at

    def to_dict(self):
        return {
            'id': self.id,
            'detection_id': self.detection_id,
            'title': self.title,
            'message': self.message,
            'severity': self.severity,
            'status': self.status,
            'created_at': self.created_at,
            'acknowledged_at': self.acknowledged_at,
            'resolved_at': self.resolved_at
        }

    @staticmethod
    def from_row(row):
        if not row: return None
        return Alert(
            id=row['id'],
            detection_id=row['detection_id'],
            title=row['title'],
            message=row['message'],
            severity=row['severity'],
            status=row['status'],
            created_at=row['created_at'],
            acknowledged_at=row['acknowledged_at'],
            resolved_at=row['resolved_at']
        )

    @classmethod
    def create(cls, detection_id, title, message, severity, status='NEW'):
        now = datetime.now().isoformat()
        with get_db() as conn:
            cur = conn.cursor()
            cur.execute("""
                INSERT INTO alerts (detection_id, title, message, severity, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (detection_id, title, message, severity, status, now))
            return cur.lastrowid

    @classmethod
    def get_all(cls, limit=50, offset=0, status=None, severity=None, traffic_source=None, session_id=None):
        with get_db() as conn:
            cur = conn.cursor()
            query = """
                SELECT a.*, d.attack_type, d.threat_score, d.confidence, f.source_ip, f.destination_ip, f.traffic_source
                FROM alerts a
                JOIN detections d ON a.detection_id = d.id
                JOIN network_flows f ON d.flow_id = f.id
                WHERE 1=1
            """
            params = []
            if status and status != 'ALL':
                query += ' AND a.status = ?'
                params.append(status)
            if severity and severity != 'ALL':
                query += ' AND a.severity = ?'
                params.append(severity)
            if traffic_source and traffic_source != 'ALL':
                query += ' AND f.traffic_source = ?'
                params.append(traffic_source)
            if session_id:
                query += ' AND d.session_id = ?'
                params.append(session_id)
            query += ' ORDER BY a.id DESC LIMIT ? OFFSET ?'
            params.extend([limit, offset])
            cur.execute(query, tuple(params))
            results = []
            for r in cur.fetchall():
                d = cls.from_row(r).to_dict()
                d['attack_type'] = r['attack_type']
                d['threat_score'] = r['threat_score']
                d['confidence'] = r['confidence']
                d['source_ip'] = r['source_ip']
                d['destination_ip'] = r['destination_ip']
                d['traffic_source'] = r['traffic_source']
                results.append(d)
            return results

    @classmethod
    def find_by_id(cls, alert_id):
        with get_db() as conn:
            cur = conn.cursor()
            cur.execute('SELECT * FROM alerts WHERE id = ? LIMIT 1', (alert_id,))
            return cls.from_row(cur.fetchone())

    @classmethod
    def update_status(cls, alert_id, new_status):
        now = datetime.now().isoformat()
        ack_time = now if new_status == 'ACKNOWLEDGED' else None
        res_time = now if new_status == 'RESOLVED' else None
        with get_db() as conn:
            cur = conn.cursor()
            if new_status == 'ACKNOWLEDGED':
                cur.execute('UPDATE alerts SET status = ?, acknowledged_at = ? WHERE id = ?', (new_status, ack_time, alert_id))
            elif new_status == 'RESOLVED':
                cur.execute('UPDATE alerts SET status = ?, resolved_at = ? WHERE id = ?', (new_status, res_time, alert_id))
            else:
                cur.execute('UPDATE alerts SET status = ? WHERE id = ?', (new_status, alert_id))

    @classmethod
    def count(cls, status=None, severity=None, traffic_source=None, session_id=None):
        with get_db() as conn:
            cur = conn.cursor()
            query = """
                SELECT COUNT(*) FROM alerts a
                JOIN detections d ON a.detection_id = d.id
                JOIN network_flows f ON d.flow_id = f.id
                WHERE 1=1
            """
            params = []
            if status:
                query += ' AND a.status = ?'
                params.append(status)
            if severity:
                query += ' AND a.severity = ?'
                params.append(severity)
            if traffic_source and traffic_source != 'ALL':
                query += ' AND f.traffic_source = ?'
                params.append(traffic_source)
            if session_id:
                query += ' AND d.session_id = ?'
                params.append(session_id)
            cur.execute(query, tuple(params))
            return cur.fetchone()[0]


class SystemLog:
    def __init__(self, id=None, user_id=None, action='', description='', ip_address='', created_at=None):
        self.id = id
        self.user_id = user_id
        self.action = action
        self.description = description
        self.ip_address = ip_address
        self.created_at = created_at or datetime.now().isoformat()

    def to_dict(self):
        return {
            'id': self.id,
            'user_id': self.user_id,
            'action': self.action,
            'description': self.description,
            'ip_address': self.ip_address,
            'created_at': self.created_at
        }

    @staticmethod
    def from_row(row):
        if not row: return None
        return SystemLog(
            id=row['id'],
            user_id=row['user_id'],
            action=row['action'],
            description=row['description'],
            ip_address=row['ip_address'],
            created_at=row['created_at']
        )

    @classmethod
    def create(cls, user_id, action, description='', ip_address='127.0.0.1'):
        now = datetime.now().isoformat()
        with get_db() as conn:
            cur = conn.cursor()
            cur.execute("""
                INSERT INTO system_logs (user_id, action, description, ip_address, created_at)
                VALUES (?, ?, ?, ?, ?)
            """, (user_id, action, description, ip_address, now))
            return cur.lastrowid

    @classmethod
    def get_all(cls, limit=100, offset=0, user_id=None, action_search=None):
        with get_db() as conn:
            cur = conn.cursor()
            query = """
                SELECT l.*, u.username, u.role
                FROM system_logs l
                LEFT JOIN users u ON l.user_id = u.id
                WHERE 1=1
            """
            params = []
            if user_id:
                query += ' AND l.user_id = ?'
                params.append(user_id)
            if action_search:
                query += ' AND (l.action LIKE ? OR l.description LIKE ?)'
                params.extend([f'%{action_search}%', f'%{action_search}%'])
            query += ' ORDER BY l.id DESC LIMIT ? OFFSET ?'
            params.extend([limit, offset])
            cur.execute(query, tuple(params))
            results = []
            for r in cur.fetchall():
                d = cls.from_row(r).to_dict()
                d['username'] = r['username'] or 'SYSTEM'
                d['role'] = r['role'] or 'SYSTEM'
                results.append(d)
            return results


class BlockedIP:
    """
    Active Defense & IPS Blocking Model:
    Tracks blocked IP addresses, ban duration, firewall drop status, and dropped packet statistics.
    """
    def __init__(self, id=None, ip_address='', reason='', attack_type='', threat_score=100,
                 blocked_by='SYSTEM_AUTO', duration_seconds=3600, is_active=1, firewall_status='ACTIVE',
                 packets_dropped=0, bytes_dropped=0.0, created_at=None, expires_at=None, unblocked_at=None, notes=''):
        self.id = id
        self.ip_address = ip_address
        self.reason = reason
        self.attack_type = attack_type
        self.threat_score = int(threat_score)
        self.blocked_by = blocked_by
        self.duration_seconds = int(duration_seconds)
        self.is_active = bool(is_active)
        self.firewall_status = firewall_status
        self.packets_dropped = int(packets_dropped)
        self.bytes_dropped = float(bytes_dropped)
        self.created_at = created_at or datetime.now().isoformat()
        self.expires_at = expires_at
        self.unblocked_at = unblocked_at
        self.notes = notes or ''

    def to_dict(self):
        return {
            'id': self.id,
            'ip_address': self.ip_address,
            'reason': self.reason,
            'attack_type': self.attack_type,
            'threat_score': self.threat_score,
            'blocked_by': self.blocked_by,
            'duration_seconds': self.duration_seconds,
            'is_active': self.is_active,
            'firewall_status': self.firewall_status,
            'packets_dropped': self.packets_dropped,
            'bytes_dropped': round(self.bytes_dropped, 2),
            'created_at': self.created_at,
            'expires_at': self.expires_at,
            'unblocked_at': self.unblocked_at,
            'notes': self.notes
        }

    @staticmethod
    def from_row(row):
        if not row: return None
        return BlockedIP(
            id=row['id'],
            ip_address=row['ip_address'],
            reason=row['reason'],
            attack_type=row['attack_type'],
            threat_score=row['threat_score'],
            blocked_by=row['blocked_by'],
            duration_seconds=row['duration_seconds'],
            is_active=row['is_active'],
            firewall_status=row['firewall_status'],
            packets_dropped=row['packets_dropped'],
            bytes_dropped=row['bytes_dropped'],
            created_at=row['created_at'],
            expires_at=row['expires_at'],
            unblocked_at=row['unblocked_at'],
            notes=row['notes']
        )

    @classmethod
    def block(cls, ip_address, reason, attack_type='MANUAL', threat_score=100, blocked_by='SYSTEM_AUTO', duration_seconds=3600, notes=''):
        now = datetime.now()
        now_str = now.isoformat()
        expires_str = None
        if duration_seconds > 0:
            import datetime as dt_module
            expires = now + dt_module.timedelta(seconds=duration_seconds)
            expires_str = expires.isoformat()

        with get_db() as conn:
            cur = conn.cursor()
            # If already exists, update to active
            cur.execute("SELECT id FROM blocked_ips WHERE ip_address = ?", (ip_address,))
            existing = cur.fetchone()
            if existing:
                cur.execute("""
                    UPDATE blocked_ips
                    SET reason = ?, attack_type = ?, threat_score = ?, blocked_by = ?,
                        duration_seconds = ?, is_active = 1, firewall_status = 'ACTIVE',
                        created_at = ?, expires_at = ?, unblocked_at = NULL, notes = ?
                    WHERE id = ?
                """, (reason, attack_type, threat_score, blocked_by, duration_seconds, now_str, expires_str, notes, existing['id']))
                return existing['id']
            else:
                cur.execute("""
                    INSERT INTO blocked_ips (
                        ip_address, reason, attack_type, threat_score, blocked_by,
                        duration_seconds, is_active, firewall_status, packets_dropped, bytes_dropped,
                        created_at, expires_at, notes
                    ) VALUES (?, ?, ?, ?, ?, ?, 1, 'ACTIVE', 0, 0.0, ?, ?, ?)
                """, (ip_address, reason, attack_type, threat_score, blocked_by, duration_seconds, now_str, expires_str, notes))
                return cur.lastrowid

    @classmethod
    def unblock(cls, ip_address, unblocked_by='ADMIN'):
        now_str = datetime.now().isoformat()
        with get_db() as conn:
            cur = conn.cursor()
            cur.execute("""
                UPDATE blocked_ips
                SET is_active = 0, firewall_status = 'REMOVED', unblocked_at = ?, notes = notes || ' [Unblocked by ' || ? || ']'
                WHERE ip_address = ? AND is_active = 1
            """, (now_str, unblocked_by, ip_address))
            return cur.rowcount > 0

    @classmethod
    def get_active_set(cls):
        """Returns a Python set of active IP strings for O(1) packet-filter lookups."""
        now_str = datetime.now().isoformat()
        with get_db() as conn:
            cur = conn.cursor()
            # Deactivate expired bans
            cur.execute("""
                UPDATE blocked_ips
                SET is_active = 0, firewall_status = 'EXPIRED', unblocked_at = ?
                WHERE is_active = 1 AND expires_at IS NOT NULL AND expires_at <= ?
            """, (now_str, now_str))
            
            cur.execute("SELECT ip_address FROM blocked_ips WHERE is_active = 1")
            return {r['ip_address'] for r in cur.fetchall()}

    @classmethod
    def find_by_ip(cls, ip_address):
        with get_db() as conn:
            cur = conn.cursor()
            cur.execute("SELECT * FROM blocked_ips WHERE ip_address = ? ORDER BY id DESC LIMIT 1", (ip_address,))
            return cls.from_row(cur.fetchone())

    @classmethod
    def increment_dropped(cls, ip_address, pkts=1, byte_len=0.0):
        with get_db() as conn:
            cur = conn.cursor()
            cur.execute("""
                UPDATE blocked_ips
                SET packets_dropped = packets_dropped + ?, bytes_dropped = bytes_dropped + ?
                WHERE ip_address = ? AND is_active = 1
            """, (pkts, float(byte_len), ip_address))

    @classmethod
    def get_all(cls, limit=50, offset=0, active_only=False):
        with get_db() as conn:
            cur = conn.cursor()
            query = "SELECT * FROM blocked_ips WHERE 1=1"
            params = []
            if active_only:
                query += " AND is_active = 1"
            query += " ORDER BY id DESC LIMIT ? OFFSET ?"
            params.extend([limit, offset])
            cur.execute(query, tuple(params))
            return [cls.from_row(r) for r in cur.fetchall()]

    @classmethod
    def count(cls, active_only=False):
        with get_db() as conn:
            cur = conn.cursor()
            query = "SELECT COUNT(*) FROM blocked_ips"
            if active_only:
                query += " WHERE is_active = 1"
            cur.execute(query)
            return cur.fetchone()[0]


class KnownHost:
    """
    Zero-Trust Asset Discovery & Inventory:
    Tracks every host/IP communicating on the network to enforce:
    "ماف مخلوق يخش بدون ما يكون عندي علم"
    """
    def __init__(self, id=None, ip_address='', mac_address='', hostname='', first_seen=None,
                 last_seen=None, packet_count=0, total_bytes=0.0, ports_contacted='[]',
                 protocols_used='[]', threat_score=0, status='NEW', is_alerted=0, notes=''):
        self.id = id
        self.ip_address = ip_address
        self.mac_address = mac_address or ''
        self.hostname = hostname or ''
        self.first_seen = first_seen or datetime.now().isoformat()
        self.last_seen = last_seen or self.first_seen
        self.packet_count = int(packet_count)
        self.total_bytes = float(total_bytes)
        self.ports_contacted = ports_contacted if isinstance(ports_contacted, str) else json.dumps(ports_contacted)
        self.protocols_used = protocols_used if isinstance(protocols_used, str) else json.dumps(protocols_used)
        self.threat_score = int(threat_score)
        self.status = status or 'NEW'
        self.is_alerted = bool(is_alerted)
        self.notes = notes or ''

    def to_dict(self):
        try:
            ports = json.loads(self.ports_contacted)
        except Exception:
            ports = []
        try:
            protos = json.loads(self.protocols_used)
        except Exception:
            protos = []

        return {
            'id': self.id,
            'ip_address': self.ip_address,
            'mac_address': self.mac_address,
            'hostname': self.hostname,
            'first_seen': self.first_seen,
            'last_seen': self.last_seen,
            'packet_count': self.packet_count,
            'total_bytes': round(self.total_bytes, 2),
            'ports_contacted': ports,
            'protocols_used': protos,
            'threat_score': self.threat_score,
            'status': self.status,
            'is_alerted': self.is_alerted,
            'notes': self.notes
        }

    @staticmethod
    def from_row(row):
        if not row: return None
        return KnownHost(
            id=row['id'],
            ip_address=row['ip_address'],
            mac_address=row['mac_address'],
            hostname=row['hostname'],
            first_seen=row['first_seen'],
            last_seen=row['last_seen'],
            packet_count=row['packet_count'],
            total_bytes=row['total_bytes'],
            ports_contacted=row['ports_contacted'],
            protocols_used=row['protocols_used'],
            threat_score=row['threat_score'],
            status=row['status'],
            is_alerted=row['is_alerted'],
            notes=row['notes']
        )

    @classmethod
    def register_or_update(cls, ip_address, port=None, proto=None, pkt_bytes=0, mac=None, hostname=None):
        """
        Registers a new host or updates telemetry for an existing host.
        Returns: (KnownHost, is_brand_new: bool)
        """
        now = datetime.now().isoformat()
        with get_db() as conn:
            cur = conn.cursor()
            cur.execute("SELECT * FROM known_hosts WHERE ip_address = ? LIMIT 1", (ip_address,))
            row = cur.fetchone()

            if not row:
                # Brand new host discovered!
                ports = [port] if port else []
                protos = [proto] if proto else []
                cur.execute("""
                    INSERT INTO known_hosts (
                        ip_address, mac_address, hostname, first_seen, last_seen,
                        packet_count, total_bytes, ports_contacted, protocols_used,
                        threat_score, status, is_alerted, notes
                    ) VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, 0, 'NEW', 0, 'Auto-discovered by Zero-Trust Engine')
                """, (ip_address, mac or '', hostname or '', now, now, float(pkt_bytes), json.dumps(ports), json.dumps(protos)))
                new_id = cur.lastrowid
                cur.execute("SELECT * FROM known_hosts WHERE id = ?", (new_id,))
                return cls.from_row(cur.fetchone()), True
            else:
                host = cls.from_row(row)
                try:
                    ports = json.loads(host.ports_contacted)
                except Exception:
                    ports = []
                try:
                    protos = json.loads(host.protocols_used)
                except Exception:
                    protos = []

                if port and port not in ports and len(ports) < 50:
                    ports.append(port)
                if proto and proto not in protos:
                    protos.append(proto)

                cur.execute("""
                    UPDATE known_hosts
                    SET last_seen = ?, packet_count = packet_count + 1, total_bytes = total_bytes + ?,
                        ports_contacted = ?, protocols_used = ?,
                        mac_address = CASE WHEN ? != '' THEN ? ELSE mac_address END,
                        hostname = CASE WHEN ? != '' THEN ? ELSE hostname END
                    WHERE id = ?
                """, (now, float(pkt_bytes), json.dumps(ports), json.dumps(protos),
                      mac or '', mac or '', hostname or '', hostname or '', host.id))
                return host, False

    @classmethod
    def mark_alerted(cls, ip_address):
        with get_db() as conn:
            cur = conn.cursor()
            cur.execute("UPDATE known_hosts SET is_alerted = 1 WHERE ip_address = ?", (ip_address,))

    @classmethod
    def set_status(cls, ip_address, status, notes=None):
        with get_db() as conn:
            cur = conn.cursor()
            if notes is not None:
                cur.execute("UPDATE known_hosts SET status = ?, notes = ? WHERE ip_address = ?", (status, notes, ip_address))
            else:
                cur.execute("UPDATE known_hosts SET status = ? WHERE ip_address = ?", (status, ip_address))

    @classmethod
    def get_all(cls, limit=50, offset=0, status=None, search=None):
        with get_db() as conn:
            cur = conn.cursor()
            query = "SELECT * FROM known_hosts WHERE 1=1"
            params = []
            if status and status != 'ALL':
                query += " AND status = ?"
                params.append(status)
            if search:
                query += " AND (ip_address LIKE ? OR hostname LIKE ?)"
                params.extend([f"%{search}%", f"%{search}%"])
            query += " ORDER BY last_seen DESC LIMIT ? OFFSET ?"
            params.extend([limit, offset])
            cur.execute(query, tuple(params))
            return [cls.from_row(r) for r in cur.fetchall()]

    @classmethod
    def count(cls, status=None):
        with get_db() as conn:
            cur = conn.cursor()
            query = "SELECT COUNT(*) FROM known_hosts WHERE 1=1"
            params = []
            if status and status != 'ALL':
                query += " AND status = ?"
                params.append(status)
            cur.execute(query, tuple(params))
            return cur.fetchone()[0]


class EndpointEvent:
    """
    Advanced Endpoint & Server Monitoring:
    Tracks suspicious processes, privilege escalation, failed authentications, and file integrity.
    """
    def __init__(self, id=None, hostname='', event_type='', severity='LOW', process_name='',
                 process_pid=None, user_account='', details='', mitre_technique='', status='NEW', created_at=None):
        self.id = id
        self.hostname = hostname or 'localhost'
        self.event_type = event_type
        self.severity = severity
        self.process_name = process_name or ''
        self.process_pid = process_pid
        self.user_account = user_account or 'system'
        self.details = details
        self.mitre_technique = mitre_technique or ''
        self.status = status or 'NEW'
        self.created_at = created_at or datetime.now().isoformat()

    def to_dict(self):
        return {
            'id': self.id,
            'hostname': self.hostname,
            'event_type': self.event_type,
            'severity': self.severity,
            'process_name': self.process_name,
            'process_pid': self.process_pid,
            'user_account': self.user_account,
            'details': self.details,
            'mitre_technique': self.mitre_technique,
            'status': self.status,
            'created_at': self.created_at
        }

    @staticmethod
    def from_row(row):
        if not row: return None
        return EndpointEvent(
            id=row['id'],
            hostname=row['hostname'],
            event_type=row['event_type'],
            severity=row['severity'],
            process_name=row['process_name'],
            process_pid=row['process_pid'],
            user_account=row['user_account'],
            details=row['details'],
            mitre_technique=row['mitre_technique'],
            status=row['status'],
            created_at=row['created_at']
        )

    @classmethod
    def create(cls, hostname, event_type, severity, details, process_name='', process_pid=None, user_account='', mitre_technique=''):
        now = datetime.now().isoformat()
        with get_db() as conn:
            cur = conn.cursor()
            cur.execute("""
                INSERT INTO endpoint_events (
                    hostname, event_type, severity, process_name, process_pid,
                    user_account, details, mitre_technique, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'NEW', ?)
            """, (hostname or 'localhost', event_type, severity, process_name or '',
                  process_pid, user_account or '', details, mitre_technique or '', now))
            return cur.lastrowid

    @classmethod
    def get_all(cls, limit=50, offset=0, severity=None, event_type=None):
        with get_db() as conn:
            cur = conn.cursor()
            query = "SELECT * FROM endpoint_events WHERE 1=1"
            params = []
            if severity and severity != 'ALL':
                query += " AND severity = ?"
                params.append(severity)
            if event_type and event_type != 'ALL':
                query += " AND event_type = ?"
                params.append(event_type)
            query += " ORDER BY id DESC LIMIT ? OFFSET ?"
            params.extend([limit, offset])
            cur.execute(query, tuple(params))
            return [cls.from_row(r) for r in cur.fetchall()]

    @classmethod
    def count(cls, severity=None):
        with get_db() as conn:
            cur = conn.cursor()
            query = "SELECT COUNT(*) FROM endpoint_events WHERE 1=1"
            params = []
            if severity and severity != 'ALL':
                query += " AND severity = ?"
                params.append(severity)
            cur.execute(query, tuple(params))
            return cur.fetchone()[0]


class ForensicIncident:
    """
    Intelligent Digital Forensics & Incident Dossier:
    Correlates multi-source events, reconstructs attack timelines, and maps to MITRE ATT&CK.
    """
    def __init__(self, id=None, incident_name='', threat_category='', severity='MEDIUM',
                 source_ip='', destination_ip='', mitre_technique='', timeline_json='[]',
                 evidence_json='{}', recommended_action='', status='OPEN', created_at=None, resolved_at=None):
        self.id = id
        self.incident_name = incident_name
        self.threat_category = threat_category
        self.severity = severity
        self.source_ip = source_ip
        self.destination_ip = destination_ip or ''
        self.mitre_technique = mitre_technique or ''
        self.timeline_json = timeline_json if isinstance(timeline_json, str) else json.dumps(timeline_json)
        self.evidence_json = evidence_json if isinstance(evidence_json, str) else json.dumps(evidence_json)
        self.recommended_action = recommended_action or ''
        self.status = status or 'OPEN'
        self.created_at = created_at or datetime.now().isoformat()
        self.resolved_at = resolved_at

    def to_dict(self):
        try:
            timeline = json.loads(self.timeline_json)
        except Exception:
            timeline = []
        try:
            evidence = json.loads(self.evidence_json)
        except Exception:
            evidence = {}

        return {
            'id': self.id,
            'incident_name': self.incident_name,
            'threat_category': self.threat_category,
            'severity': self.severity,
            'source_ip': self.source_ip,
            'destination_ip': self.destination_ip,
            'mitre_technique': self.mitre_technique,
            'timeline': timeline,
            'evidence': evidence,
            'recommended_action': self.recommended_action,
            'status': self.status,
            'created_at': self.created_at,
            'resolved_at': self.resolved_at
        }

    @staticmethod
    def from_row(row):
        if not row: return None
        return ForensicIncident(
            id=row['id'],
            incident_name=row['incident_name'],
            threat_category=row['threat_category'],
            severity=row['severity'],
            source_ip=row['source_ip'],
            destination_ip=row['destination_ip'],
            mitre_technique=row['mitre_technique'],
            timeline_json=row['timeline_json'],
            evidence_json=row['evidence_json'],
            recommended_action=row['recommended_action'],
            status=row['status'],
            created_at=row['created_at'],
            resolved_at=row['resolved_at']
        )

    @classmethod
    def create(cls, incident_name, threat_category, severity, source_ip, destination_ip='',
               mitre_technique='', timeline=None, evidence=None, recommended_action=''):
        now = datetime.now().isoformat()
        tl_str = json.dumps(timeline or [])
        ev_str = json.dumps(evidence or {})
        with get_db() as conn:
            cur = conn.cursor()
            cur.execute("""
                INSERT INTO forensic_incidents (
                    incident_name, threat_category, severity, source_ip, destination_ip,
                    mitre_technique, timeline_json, evidence_json, recommended_action,
                    status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'OPEN', ?)
            """, (incident_name, threat_category, severity, source_ip, destination_ip,
                  mitre_technique, tl_str, ev_str, recommended_action, now))
            return cur.lastrowid

    @classmethod
    def get_all(cls, limit=50, offset=0, status=None, severity=None):
        with get_db() as conn:
            cur = conn.cursor()
            query = "SELECT * FROM forensic_incidents WHERE 1=1"
            params = []
            if status and status != 'ALL':
                query += " AND status = ?"
                params.append(status)
            if severity and severity != 'ALL':
                query += " AND severity = ?"
                params.append(severity)
            query += " ORDER BY id DESC LIMIT ? OFFSET ?"
            params.extend([limit, offset])
            cur.execute(query, tuple(params))
            return [cls.from_row(r) for r in cur.fetchall()]

    @classmethod
    def find_by_id(cls, incident_id):
        with get_db() as conn:
            cur = conn.cursor()
            cur.execute("SELECT * FROM forensic_incidents WHERE id = ? LIMIT 1", (incident_id,))
            return cls.from_row(cur.fetchone())

    @classmethod
    def update_status(cls, incident_id, status):
        now = datetime.now().isoformat()
        with get_db() as conn:
            cur = conn.cursor()
            if status == 'RESOLVED':
                cur.execute("UPDATE forensic_incidents SET status = ?, resolved_at = ? WHERE id = ?", (status, now, incident_id))
            else:
                cur.execute("UPDATE forensic_incidents SET status = ? WHERE id = ?", (status, incident_id))
            return cur.rowcount > 0

    @classmethod
    def count(cls, status=None):
        with get_db() as conn:
            cur = conn.cursor()
            query = "SELECT COUNT(*) FROM forensic_incidents WHERE 1=1"
            params = []
            if status and status != 'ALL':
                query += " AND status = ?"
                params.append(status)
            cur.execute(query, tuple(params))
            return cur.fetchone()[0]


class DefenseConfig:
    """
    Central Configuration Key-Value Store for Active Defense / IPS:
    Controls IPS operating mode (ENFORCING / MONITOR), thresholds, and whitelists.
    """
    DEFAULTS = {
        'ips_mode': 'ENFORCING',
        'auto_block_threshold': '70',
        'default_ban_duration': '3600',
        'whitelist': '127.0.0.1,::1,localhost,10.0.0.1',
        'sound_alerts_enabled': '1',
        'deep_packet_inspection': '1',
        'zero_trust_discovery': '1'
    }

    @classmethod
    def get(cls, key, default=None):
        with get_db() as conn:
            cur = conn.cursor()
            cur.execute("SELECT value FROM defense_config WHERE key = ? LIMIT 1", (key,))
            row = cur.fetchone()
            if row:
                return row['value']
            return default if default is not None else cls.DEFAULTS.get(key)

    @classmethod
    def set(cls, key, value):
        with get_db() as conn:
            cur = conn.cursor()
            cur.execute("""
                INSERT INTO defense_config (key, value) VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
            """, (key, str(value)))

    @classmethod
    def get_all(cls):
        result = dict(cls.DEFAULTS)
        with get_db() as conn:
            cur = conn.cursor()
            cur.execute("SELECT key, value FROM defense_config")
            for r in cur.fetchall():
                result[r['key']] = r['value']
        return result

