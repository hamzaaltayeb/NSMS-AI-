from flask import Blueprint, render_template, request, jsonify
from database.models import BlockedIP, DefenseConfig, SystemLog
from auth.security import login_required, get_current_user, is_admin
from engine.active_defense import active_defense

defense_bp = Blueprint('defense', __name__)

@defense_bp.route('/defense')
@login_required
def index():
    user = get_current_user()
    active_blocks = BlockedIP.get_all(limit=100, active_only=True)
    all_blocks_count = BlockedIP.count(active_only=False)
    active_blocks_count = BlockedIP.count(active_only=True)
    config = DefenseConfig.get_all()
    return render_template(
        'defense.html',
        user=user,
        active_blocks=active_blocks,
        active_blocks_count=active_blocks_count,
        all_blocks_count=all_blocks_count,
        config=config,
        is_admin=is_admin()
    )

@defense_bp.route('/api/defense/status', methods=['GET'])
@login_required
def get_defense_status():
    config = DefenseConfig.get_all()
    active_count = BlockedIP.count(active_only=True)
    return jsonify({
        'ips_mode': config.get('ips_mode', 'ENFORCING'),
        'active_blocks_count': active_count,
        'firewall_available': active_defense.firewall_available,
        'whitelist': list(active_defense.whitelist_set),
        'auto_block_threshold': int(config.get('auto_block_threshold', 70)),
        'default_ban_duration': int(config.get('default_ban_duration', 3600))
    })

@defense_bp.route('/api/defense/toggle-mode', methods=['POST'])
@login_required
def toggle_mode():
    data = request.get_json() or {}
    new_mode = data.get('mode', 'ENFORCING').upper()
    if new_mode not in ('ENFORCING', 'MONITOR'):
        return jsonify({'success': False, 'error': 'Invalid IPS mode.'}), 400

    DefenseConfig.set('ips_mode', new_mode)
    user = get_current_user()
    SystemLog.create(
        user_id=user.id if user else 1,
        action='IPS_MODE_CHANGE',
        description=f"Operator changed IPS mode to {new_mode}",
        ip_address=request.remote_addr or '127.0.0.1'
    )
    return jsonify({
        'success': True,
        'ips_mode': new_mode,
        'message': f"IPS operating mode switched to {new_mode}."
    })

@defense_bp.route('/api/defense/block', methods=['POST'])
@login_required
def block_ip():
    data = request.get_json() or {}
    ip = data.get('ip', '').strip()
    reason = data.get('reason', 'Manual Operator Block').strip()
    duration = int(data.get('duration_seconds', 3600))
    attack_type = data.get('attack_type', 'MANUAL')

    if not ip:
        return jsonify({'success': False, 'error': 'IP address is required.'}), 400

    user = get_current_user()
    blocked_by = user.username if user else 'ADMIN'

    success, message = active_defense.block_ip(
        ip_address=ip,
        reason=reason,
        attack_type=attack_type,
        threat_score=100,
        blocked_by=blocked_by,
        duration_seconds=duration,
        notes='Manually banned from SOC Operations Console'
    )

    return jsonify({
        'success': success,
        'message': message
    }), (200 if success else 400)

@defense_bp.route('/api/defense/unblock', methods=['POST'])
@login_required
def unblock_ip():
    data = request.get_json() or {}
    ip = data.get('ip', '').strip()
    if not ip:
        return jsonify({'success': False, 'error': 'IP address is required.'}), 400

    user = get_current_user()
    unblocked_by = user.username if user else 'ADMIN'

    success, message = active_defense.unblock_ip(ip, unblocked_by=unblocked_by)
    return jsonify({
        'success': success,
        'message': message
    })

@defense_bp.route('/api/defense/blocks', methods=['GET'])
@login_required
def get_blocks():
    limit = min(int(request.args.get('limit', 50)), 200)
    offset = int(request.args.get('offset', 0))
    active_only = request.args.get('active_only', 'false').lower() == 'true'

    blocks = BlockedIP.get_all(limit=limit, offset=offset, active_only=active_only)
    total = BlockedIP.count(active_only=active_only)
    return jsonify({
        'total': total,
        'blocks': [b.to_dict() for b in blocks]
    })

@defense_bp.route('/api/defense/whitelist', methods=['POST'])
@login_required
def update_whitelist():
    data = request.get_json() or {}
    whitelist_str = data.get('whitelist', '').strip()
    DefenseConfig.set('whitelist', whitelist_str)
    active_defense.load_state()

    user = get_current_user()
    SystemLog.create(
        user_id=user.id if user else 1,
        action='IPS_WHITELIST_UPDATE',
        description=f"Updated defense whitelist: {whitelist_str}",
        ip_address=request.remote_addr or '127.0.0.1'
    )
    return jsonify({
        'success': True,
        'whitelist': list(active_defense.whitelist_set),
        'message': 'Whitelist updated successfully.'
    })
