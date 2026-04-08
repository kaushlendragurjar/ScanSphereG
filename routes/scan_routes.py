"""
Scan routes for ScanSphareG
Public scan page and private dashboard with scan history
"""
from flask import Blueprint, render_template, request, jsonify, flash, redirect, url_for
from flask_login import login_required, current_user
from flask_wtf import FlaskForm
from wtforms import StringField, SelectField
from wtforms.validators import DataRequired

from models.scan_model import ScanHistory
from utils.vt_api import VirusTotalAPI
from utils.validators import validate_hash, validate_ip, validate_domain, sanitize_query_value
from utils.security import log_activity, sanitize_input

scan_bp = Blueprint('scan', __name__)


class ScanForm(FlaskForm):
    """Scan form with CSRF protection"""
    scan_type = SelectField('Scan Type', choices=[
        ('hash', 'File Hash'),
        ('ip', 'IP Address'),
        ('domain', 'Domain')
    ], validators=[DataRequired()])
    query = StringField('Query', validators=[DataRequired()])


@scan_bp.route('/')
def index():
    """Public home page with scan interface"""
    form = ScanForm()
    return render_template('index.html', form=form)


@scan_bp.route('/scan', methods=['POST'])
def scan():
    """
    Handle scan requests (AJAX endpoint)
    Accessible without login for public scanning
    """
    form = ScanForm()

    if not form.validate_on_submit():
        return jsonify({
            'success': False,
            'error': 'Invalid form submission'
        }), 400

    scan_type = form.scan_type.data
    query = sanitize_input(form.query.data)

    if scan_type == 'hash':
        is_valid, hash_type, error = validate_hash(query)
    elif scan_type == 'ip':
        is_valid, ip_version, error = validate_ip(query)
    elif scan_type == 'domain':
        is_valid, cleaned_domain, error = validate_domain(query)
        if is_valid:
            query = cleaned_domain
    else:
        return jsonify({
            'success': False,
            'error': 'Invalid scan type'
        }), 400

    if not is_valid:
        return jsonify({
            'success': False,
            'error': error
        }), 400

    vt_api = VirusTotalAPI()

    if scan_type == 'hash':
        success, result, error = vt_api.scan_hash(query)
    elif scan_type == 'ip':
        success, result, error = vt_api.scan_ip(query)
    else:
        success, result, error = vt_api.scan_domain(query)

    if not success:
        return jsonify({
            'success': False,
            'error': error
        }), 400

    user_id = current_user.id if current_user.is_authenticated else None

    scan_record = ScanHistory.create(
        user_id=user_id,
        scan_type=scan_type,
        query_value=query,
        result_data=result,
        risk_score=result.get('risk_score', 0),
        malicious=result.get('stats', {}).get('malicious', 0),
        suspicious=result.get('stats', {}).get('suspicious', 0),
        harmless=result.get('stats', {}).get('harmless', 0),
        undetected=result.get('stats', {}).get('undetected', 0)
    )

    log_activity(
        user_id,
        'scan',
        f'{scan_type}: {query}',
        request
    )

    return jsonify({
        'success': True,
        'result': result,
        'scan_id': scan_record.id if scan_record else None
    })


@scan_bp.route('/report/<int:scan_id>')
def report(scan_id):
    """Display detailed scan report"""
    scan = ScanHistory.get_by_id(scan_id)

    if not scan:
        flash('Scan not found', 'danger')
        return redirect(url_for('scan.index'))

    return render_template('report.html', scan=scan)


@scan_bp.route('/dashboard')
@login_required
def dashboard():
    """Private dashboard with user's scan history"""
    page = request.args.get('page', 1, type=int)
    per_page = 20
    offset = (page - 1) * per_page

    history = ScanHistory.get_user_history(
        current_user.id,
        limit=per_page,
        offset=offset
    )

    total_scans = ScanHistory.get_user_scan_count(current_user.id)
    total_pages = (total_scans + per_page - 1) // per_page

    form = ScanForm()

    return render_template(
        'dashboard.html',
        form=form,
        history=history,
        page=page,
        total_pages=total_pages,
        total_scans=total_scans
    )


@scan_bp.route('/dashboard/search')
@login_required
def search_history():
    """Search user's scan history"""
    query = sanitize_input(request.args.get('q', ''))
    scan_type = request.args.get('type', '')

    if scan_type and scan_type not in ['hash', 'ip', 'domain']:
        scan_type = None

    results = ScanHistory.search_history(
        current_user.id,
        query_value=query if query else None,
        scan_type=scan_type if scan_type else None,
        limit=50
    )

    return jsonify({
        'success': True,
        'results': [
            {
                'id': r.id,
                'scan_type': r.scan_type,
                'query_value': r.query_value,
                'risk_score': r.risk_score,
                'risk_level': r.get_risk_level(),
                'created_at': r.created_at.isoformat() if r.created_at else None
            }
            for r in results
        ]
    })


@scan_bp.route('/api/status')
def api_status():
    """Check API status (for health checks)"""
    return jsonify({
        'status': 'healthy',
        'service': 'ScanSphareG'
    })
