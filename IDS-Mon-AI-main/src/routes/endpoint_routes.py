from flask import Blueprint, render_template, request, jsonify
from database.models import EndpointEvent, SystemLog
from auth.security import login_required, get_current_user, is_admin
from engine.endpoint_monitor import endpoint_monitor

endpoint_bp = Blueprint('endpoint', __name__)

@endpoint_bp.route('/endpoint')
@login_required
def index():
    user = get_current_user()
    events = EndpointEvent.get_all(limit=50)
    total_events = EndpointEvent.count()
    critical_events = EndpointEvent.count(severity='CRITICAL')
    telemetry = endpoint_monitor.get_system_telemetry()
    return render_template(
        'endpoint.html',
        user=user,
        events=events,
        total_events=total_events,
        critical_events=critical_events,
        telemetry=telemetry,
        is_admin=is_admin()
    )

@endpoint_bp.route('/api/endpoint/events', methods=['GET'])
@login_required
def get_endpoint_events():
    limit = min(int(request.args.get('limit', 50)), 200)
    offset = int(request.args.get('offset', 0))
    severity = request.args.get('severity')
    event_type = request.args.get('event_type')

    events = EndpointEvent.get_all(limit=limit, offset=offset, severity=severity, event_type=event_type)
    total = EndpointEvent.count(severity=severity)
    return jsonify({
        'total': total,
        'events': [e.to_dict() for e in events]
    })

@endpoint_bp.route('/api/endpoint/telemetry', methods=['GET'])
@login_required
def get_telemetry():
    telemetry = endpoint_monitor.get_system_telemetry()
    return jsonify(telemetry)

@endpoint_bp.route('/api/endpoint/scan-now', methods=['POST'])
@login_required
def trigger_manual_scan():
    """Triggers an instantaneous scan for malicious processes and file tampering."""
    proc_findings = endpoint_monitor.scan_running_processes()
    file_findings = endpoint_monitor.check_file_integrity()
    total_threats = len(proc_findings) + len(file_findings)

    return jsonify({
        'success': True,
        'threats_found': total_threats,
        'process_findings': proc_findings,
        'file_findings': file_findings,
        'message': f"Scan completed. {total_threats} threats identified."
    })
