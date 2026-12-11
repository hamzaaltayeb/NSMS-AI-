from flask import Blueprint, render_template, request, jsonify, make_response
from database.models import ForensicIncident, SystemLog
from auth.security import login_required, get_current_user, is_admin
import json

forensic_bp = Blueprint('forensic', __name__)

@forensic_bp.route('/forensics')
@login_required
def index():
    user = get_current_user()
    incidents = ForensicIncident.get_all(limit=50)
    total_incidents = ForensicIncident.count()
    open_incidents = ForensicIncident.count(status='OPEN')
    return render_template(
        'forensics.html',
        user=user,
        incidents=incidents,
        total_incidents=total_incidents,
        open_incidents=open_incidents,
        is_admin=is_admin()
    )

@forensic_bp.route('/api/forensics/incidents', methods=['GET'])
@login_required
def get_incidents():
    limit = min(int(request.args.get('limit', 50)), 200)
    offset = int(request.args.get('offset', 0))
    status = request.args.get('status')
    severity = request.args.get('severity')

    incidents = ForensicIncident.get_all(limit=limit, offset=offset, status=status, severity=severity)
    total = ForensicIncident.count(status=status)
    return jsonify({
        'total': total,
        'incidents': [inc.to_dict() for inc in incidents]
    })

@forensic_bp.route('/api/forensics/incidents/<int:incident_id>', methods=['GET'])
@login_required
def get_incident_detail(incident_id):
    inc = ForensicIncident.find_by_id(incident_id)
    if not inc:
        return jsonify({'error': 'Incident not found'}), 404
    return jsonify(inc.to_dict())

@forensic_bp.route('/api/forensics/incidents/<int:incident_id>/status', methods=['PATCH'])
@login_required
def update_status(incident_id):
    data = request.get_json() or {}
    new_status = data.get('status', 'INVESTIGATING').upper()
    if new_status not in ('OPEN', 'INVESTIGATING', 'CONTAINED', 'RESOLVED'):
        return jsonify({'error': 'Invalid status'}), 400

    success = ForensicIncident.update_status(incident_id, new_status)
    user = get_current_user()
    SystemLog.create(
        user_id=user.id if user else 1,
        action='FORENSIC_STATUS_UPDATE',
        description=f"Incident #{incident_id} marked as {new_status}",
        ip_address=request.remote_addr or '127.0.0.1'
    )
    return jsonify({'success': success, 'status': new_status})

@forensic_bp.route('/forensics/export/<int:incident_id>', methods=['GET'])
@login_required
def export_incident(incident_id):
    inc = ForensicIncident.find_by_id(incident_id)
    if not inc:
        return "Incident not found", 404

    dossier = inc.to_dict()
    json_str = json.dumps(dossier, indent=2)

    response = make_response(json_str)
    response.headers['Content-Type'] = 'application/json'
    response.headers['Content-Disposition'] = f'attachment; filename=Forensic_Incident_{incident_id}_{inc.source_ip}.json'
    return response
