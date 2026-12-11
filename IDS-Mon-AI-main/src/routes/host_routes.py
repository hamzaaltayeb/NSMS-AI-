from flask import Blueprint, render_template, request, jsonify
from database.models import KnownHost, SystemLog
from auth.security import login_required, get_current_user, is_admin

host_bp = Blueprint('host', __name__)

@host_bp.route('/hosts')
@login_required
def index():
    user = get_current_user()
    hosts = KnownHost.get_all(limit=100)
    total_hosts = KnownHost.count()
    new_hosts = KnownHost.count(status='NEW')
    return render_template(
        'hosts.html',
        user=user,
        hosts=hosts,
        total_hosts=total_hosts,
        new_hosts=new_hosts,
        is_admin=is_admin()
    )

@host_bp.route('/api/hosts', methods=['GET'])
@login_required
def get_hosts():
    limit = min(int(request.args.get('limit', 50)), 200)
    offset = int(request.args.get('offset', 0))
    status = request.args.get('status')
    search = request.args.get('search')

    hosts = KnownHost.get_all(limit=limit, offset=offset, status=status, search=search)
    total = KnownHost.count(status=status)
    return jsonify({
        'total': total,
        'hosts': [h.to_dict() for h in hosts]
    })

@host_bp.route('/api/hosts/<ip>/status', methods=['PATCH'])
@login_required
def update_host_status(ip):
    data = request.get_json() or {}
    new_status = data.get('status', 'APPROVED').upper()
    notes = data.get('notes')

    if new_status not in ('NEW', 'APPROVED', 'SUSPICIOUS', 'BLOCKED', 'WHITELISTED'):
        return jsonify({'success': False, 'error': 'Invalid status.'}), 400

    KnownHost.set_status(ip, new_status, notes=notes)
    user = get_current_user()
    SystemLog.create(
        user_id=user.id if user else 1,
        action='HOST_STATUS_UPDATE',
        description=f"Host {ip} status changed to {new_status}",
        ip_address=request.remote_addr or '127.0.0.1'
    )
    return jsonify({
        'success': True,
        'ip_address': ip,
        'status': new_status,
        'message': f"Host {ip} marked as {new_status}."
    })
