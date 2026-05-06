# Import required Flask modules and dependencies
from flask import Flask, render_template, request, jsonify, session, redirect, url_for
from flask_socketio import SocketIO, emit
from flask_cors import CORS
from advanced_detector import AdvancedPhishingDetector
from datetime import datetime, timedelta
import json
import os
import logging
from logging.handlers import RotatingFileHandler
import hashlib
import secrets

# Initialize Flask application
app = Flask(__name__)
# Set secret key for session security with random token for production safety
app.secret_key = 'phishing-detection-secret-key-2024-' + secrets.token_hex(16)
# Configure session to expire after 8 hours of inactivity
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(hours=8)
# Enable CORS for cross-origin requests
CORS(app)
# Initialize SocketIO for real-time communication with CORS enabled
socketio = SocketIO(app, cors_allowed_origins="*")

# Configure application logging
os.makedirs('logs', exist_ok=True)  # Create logs directory if it doesn't exist
# Set up rotating file handler to manage log file sizes
handler = RotatingFileHandler('logs/app.log', maxBytes=10000, backupCount=3)
handler.setLevel(logging.INFO)
app.logger.addHandler(handler)
logging.basicConfig(level=logging.INFO)

# In-memory user database (Note: In production, use a real database like PostgreSQL)
users = {
    'admin': {
        'password_hash': hashlib.sha256('admin123'.encode()).hexdigest(),  # Hashed password
        'role': 'admin',      # Administrator with full access
        'name': 'System Administrator'
    },
    'analyst': {
        'password_hash': hashlib.sha256('analyst123'.encode()).hexdigest(),
        'role': 'analyst',    # Security analyst with analysis permissions
        'name': 'Security Analyst'
    },
    'viewer': {
        'password_hash': hashlib.sha256('viewer123'.encode()).hexdigest(),
        'role': 'viewer',     # Read-only user
        'name': 'View Only User'
    }
}

# Initialize the phishing detection engine
detector = AdvancedPhishingDetector()

class AnalysisManager:
    """Manages analysis storage and retrieval to prevent duplicate counting"""
    def __init__(self):
        self.active_analyses = {}      # Stores currently active analyses
        # Use only ONE storage location for analyses to prevent double counting
        self.analysis_history = []     # Historical analysis data
    
    def add_analysis(self, analysis_id, analysis_data):
        """Add analysis to both active and historical storage"""
        self.active_analyses[analysis_id] = analysis_data
        
        # Remove any existing analysis with same ID to prevent duplicates
        self.analysis_history = [a for a in self.analysis_history if a.get('analysis_id') != analysis_id]
        
        # Add the new analysis to history
        self.analysis_history.append(analysis_data)
        
        # Keep only last 1000 analyses in memory for performance
        if len(self.analysis_history) > 1000:
            self.analysis_history = self.analysis_history[-1000:]
    
    def get_analysis(self, analysis_id):
        """Retrieve specific analysis by ID"""
        return self.active_analyses.get(analysis_id)
    
    def get_recent_analyses(self, limit=50):
        """Get most recent analyses sorted by timestamp"""
        return sorted(self.analysis_history, 
                     key=lambda x: x.get('timestamp', ''), reverse=True)[:limit]

# Create global analysis manager instance
analysis_manager = AnalysisManager()

# Authentication decorator - requires user to be logged in
def login_required(f):
    def decorated_function(*args, **kwargs):
        if 'user' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    decorated_function.__name__ = f.__name__
    return decorated_function

# Role-based access decorator - requires specific user role
def role_required(required_role):
    def decorator(f):
        def decorated_function(*args, **kwargs):
            if 'user' not in session:
                return redirect(url_for('login'))
            user_role = session['user'].get('role', 'viewer')
            if user_role not in required_role:
                return jsonify({'error': 'Insufficient permissions'}), 403
            return f(*args, **kwargs)
        decorated_function.__name__ = f.__name__
        return decorated_function
    return decorator

@app.before_request
def before_request():
    """Execute before each request to handle session management"""
    # Refresh session on each request to keep it alive
    session.permanent = True
    app.permanent_session_lifetime = timedelta(hours=8)
    
    # Check if user is logged in for protected routes
    if request.endpoint and not request.endpoint.startswith('static') and not request.endpoint in ['login', 'health', 'logout']:
        if 'user' not in session:
            return redirect(url_for('login'))

@app.route('/')
def index():
    """Root route - redirects to dashboard if logged in, otherwise to login"""
    if 'user' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    """Handle user authentication"""
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        # Validate input
        if not username or not password:
            return render_template('login.html', error='Please enter both username and password')
        
        user = users.get(username)
        # Check credentials against stored hash
        if user and user['password_hash'] == hashlib.sha256(password.encode()).hexdigest():
            session['user'] = {
                'username': username,
                'role': user['role'],
                'name': user['name'],
                'login_time': datetime.now().isoformat()
            }
            session.permanent = True
            app.logger.info(f"User {username} logged in successfully")
            return redirect(url_for('dashboard'))
        else:
            app.logger.warning(f"Failed login attempt for user: {username}")
            return render_template('login.html', error='Invalid username or password')
    
    return render_template('login.html')

@app.route('/logout')
def logout():
    """Handle user logout and session cleanup"""
    username = session.get('user', {}).get('username', 'Unknown')
    session.clear()  # Remove all session data
    app.logger.info(f"User {username} logged out")
    return redirect(url_for('login'))

@app.route('/dashboard')
@login_required
def dashboard():
    """Main dashboard page - requires authentication"""
    return render_template('dashboard.html', user=session.get('user'))

@app.route('/api/analyze', methods=['POST'])
@login_required
@role_required(['admin', 'analyst'])  # Only admin and analyst can analyze
def analyze_email():
    """Main email analysis endpoint - processes email content for phishing detection"""
    try:
        start_time = datetime.now()
        user = session.get('user', {})
        app.logger.info(f"Analysis request from user: {user.get('username')}")
        
        # Handle file upload or text content
        if 'email_file' in request.files:
            file = request.files['email_file']
            if file.filename == '':
                return jsonify({'error': 'No file selected'}), 400
            
            # Validate file type for security
            if not file.filename.lower().endswith(('.eml', '.msg', '.txt')):
                return jsonify({'error': 'Invalid file type. Please upload .eml, .msg, or .txt files'}), 400
            
            email_content = file.read().decode('utf-8', errors='ignore')
            filename = file.filename
        else:
            # Handle pasted content from JSON
            email_content = request.json.get('email_content', '')
            filename = 'pasted_content.txt'
        
        # Validate content exists
        if not email_content.strip():
            return jsonify({'error': 'No email content provided'}), 400
        
        # Validate content length to prevent abuse
        if len(email_content) > 10 * 1024 * 1024:  # 10MB limit
            return jsonify({'error': 'Email content too large (max 10MB)'}), 400
        
        # Perform advanced phishing analysis using the detector
        app.logger.info(f"Analyzing email: {filename}, Size: {len(email_content)} bytes")
        results = detector.analyze_email_advanced(email_content)
        
        # Add user info to analysis for auditing
        results['analyzed_by'] = user.get('username')
        results['user_role'] = user.get('role')
        results['user_name'] = user.get('name')
        
        # Store analysis ONLY in the AnalysisManager to prevent duplicates
        analysis_manager.add_analysis(results['analysis_id'], results)
        
        # Clear detector's internal history to prevent double counting
        if hasattr(detector, 'analysis_history'):
            detector.analysis_history = []
        
        # Emit real-time update via WebSocket for live dashboard updates
        socketio.emit('analysis_update', {
            'analysis_id': results['analysis_id'],
            'risk_score': results['risk_score'],
            'risk_level': results['risk_level'],
            'timestamp': results['timestamp'],
            'subject': results.get('subject', 'Unknown'),
            'analyzed_by': user.get('username')
        })
        
        # Log performance metrics
        end_time = datetime.now()
        processing_time = (end_time - start_time).total_seconds()
        app.logger.info(f"Analysis completed in {processing_time:.2f}s - Risk: {results['risk_score']}% by {user.get('username')}")
        
        return jsonify(results)
    
    except Exception as e:
        app.logger.error(f"Analysis error: {str(e)}", exc_info=True)
        return jsonify({'error': f'Analysis failed: {str(e)}'}), 500

@app.route('/api/history')
@login_required
def get_analysis_history():
    """Retrieve paginated analysis history with filtering options"""
    try:
        # Get pagination parameters
        page = int(request.args.get('page', 1))
        per_page = int(request.args.get('per_page', 10))
        risk_level = request.args.get('risk_level', '')
        search_query = request.args.get('search', '')
        
        # Get analyses ONLY from AnalysisManager to prevent duplicates
        all_analyses = analysis_manager.analysis_history
        
        # Filter by risk level if specified
        if risk_level:
            all_analyses = [h for h in all_analyses if h.get('risk_level') == risk_level]
        
        # Filter by search query across multiple fields
        if search_query:
            search_lower = search_query.lower()
            all_analyses = [h for h in all_analyses 
                         if search_lower in h.get('subject', '').lower() 
                         or search_lower in h.get('sender', '').lower()
                         or search_lower in h.get('analyzed_by', '').lower()]
        
        # Sort by timestamp (newest first)
        all_analyses.sort(key=lambda x: x.get('timestamp', ''), reverse=True)
        
        # Implement pagination
        total = len(all_analyses)
        start_idx = (page - 1) * per_page
        end_idx = start_idx + per_page
        paginated_history = all_analyses[start_idx:end_idx]
        
        return jsonify({
            'analyses': paginated_history,
            'total': total,
            'page': page,
            'per_page': per_page,
            'total_pages': (total + per_page - 1) // per_page
        })
    
    except Exception as e:
        app.logger.error(f"History error: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/stats')
@login_required
def get_statistics():
    """Generate system statistics and metrics"""
    try:
        # Get analyses ONLY from AnalysisManager to prevent duplicates
        all_analyses = analysis_manager.analysis_history
        
        if not all_analyses:
            # Return sample data for demo when no analyses exist
            return jsonify({
                'total_analyses': 0,
                'high_risk_count': 0,
                'medium_risk_count': 0,
                'low_risk_count': 0,
                'average_risk_score': 0,
                'recent_activity': 0,
                'detection_rate': 0,
                'total_iocs': 0
            })
        
        # Calculate comprehensive statistics
        total_analyses = len(all_analyses)
        high_risk = len([h for h in all_analyses if h.get('risk_level') == 'High'])
        medium_risk = len([h for h in all_analyses if h.get('risk_level') == 'Medium'])
        low_risk = len([h for h in all_analyses if h.get('risk_level') == 'Low'])
        
        # Calculate average risk score
        risk_scores = [h.get('risk_score', 0) for h in all_analyses]
        avg_risk_score = sum(risk_scores) / len(risk_scores) if risk_scores else 0
        
        # Recent activity (last 24 hours)
        day_ago = datetime.now() - timedelta(hours=24)
        recent_analyses = len([h for h in all_analyses 
                             if datetime.fromisoformat(h['timestamp'].replace('Z', '+00:00')) > day_ago])
        
        # Detection rate (percentage of analyses with risk > 0)
        detected_analyses = len([h for h in all_analyses if h.get('risk_score', 0) > 0])
        detection_rate = (detected_analyses / total_analyses * 100) if total_analyses > 0 else 0
        
        # Total IOCs found across all analyses
        total_iocs = sum(len(h.get('iocs', [])) for h in all_analyses)
        
        stats = {
            'total_analyses': total_analyses,
            'high_risk_count': high_risk,
            'medium_risk_count': medium_risk,
            'low_risk_count': low_risk,
            'average_risk_score': round(avg_risk_score, 2),
            'recent_activity': recent_analyses,
            'detection_rate': round(detection_rate, 1),
            'total_iocs': total_iocs
        }
        
        return jsonify(stats)
    
    except Exception as e:
        app.logger.error(f"Stats error: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/export/<analysis_id>')
@login_required
@role_required(['admin', 'analyst'])  # Only analysts and admins can export
def export_analysis(analysis_id):
    """Export analysis report as downloadable text file"""
    try:
        # Check in analysis manager only for the requested analysis
        analysis = analysis_manager.get_analysis(analysis_id)
        
        if not analysis:
            return jsonify({'error': 'Analysis not found'}), 404
        
        # Generate comprehensive report
        report_content = generate_report(analysis)
        
        # Return as downloadable file
        return report_content, 200, {
            'Content-Type': 'text/plain',
            'Content-Disposition': f'attachment; filename=phishing_report_{analysis_id}.txt'
        }
    
    except Exception as e:
        app.logger.error(f"Export error: {str(e)}")
        return jsonify({'error': str(e)}), 500

def generate_report(analysis):
    """Generate comprehensive analysis report in text format"""
    report = []
    report.append("=" * 60)
    report.append("           PHISHING ANALYSIS REPORT")
    report.append("=" * 60)
    report.append(f"Analysis ID: {analysis['analysis_id']}")
    report.append(f"Analysis Date: {analysis['timestamp']}")
    report.append(f"Analyzed By: {analysis.get('analyzed_by', 'Unknown')}")
    report.append(f"Risk Score: {analysis['risk_score']}/100")
    report.append(f"Risk Level: {analysis['risk_level']}")
    report.append("")
    
    # Email Information Section
    report.append("EMAIL INFORMATION:")
    report.append("-" * 30)
    report.append(f"From: {analysis.get('sender', 'N/A')}")
    report.append(f"Subject: {analysis.get('subject', 'N/A')}")
    report.append(f"Date: {analysis.get('date', 'N/A')}")
    report.append(f"To: {analysis.get('to', 'N/A')}")
    report.append("")
    
    # Executive Summary Section
    report.append("EXECUTIVE SUMMARY:")
    report.append("-" * 30)
    report.append(f"Total URLs Analyzed: {len(analysis.get('extracted_urls', []))}")
    report.append(f"Suspicious URLs: {len(analysis.get('url_analysis', {}).get('suspicious_urls', []))}")
    report.append(f"Attachments: {len(analysis.get('attachments', []))}")
    report.append(f"Threat Intel Matches: {len(analysis.get('threat_intel', {}).get('matches', []))}")
    report.append("")
    
    # Detailed Findings Section
    report.append("DETAILED FINDINGS:")
    report.append("-" * 30)
    
    # URL Analysis Details
    url_analysis = analysis.get('url_analysis', {})
    if url_analysis.get('suspicious_urls'):
        report.append("SUSPICIOUS URLs:")
        for url in url_analysis['suspicious_urls']:
            report.append(f"  - {url['url']}")
            for factor in url.get('risk_factors', []):
                report.append(f"    * {factor}")
        report.append("")
    
    # Content Analysis Details
    content_analysis = analysis.get('content_analysis', {})
    if content_analysis.get('suspicious_keywords'):
        report.append("SUSPICIOUS CONTENT:")
        report.append(f"  Keywords: {', '.join(content_analysis['suspicious_keywords'])}")
        if content_analysis.get('urgency_detected'):
            report.append("  Urgency language detected")
        if content_analysis.get('grammar_errors'):
            report.append("  Grammar/spelling errors detected")
        if content_analysis.get('brand_impersonation'):
            report.append("  Brand impersonation detected")
        report.append("")
    
    # Threat Intelligence Details
    threat_intel = analysis.get('threat_intel', {})
    if threat_intel.get('matches'):
        report.append("THREAT INTELLIGENCE:")
        for match in threat_intel['matches']:
            report.append(f"  - {match['type']}: {match['value']} (Confidence: {match.get('confidence', 0)}%)")
        report.append("")
    
    # Indicators of Compromise (IOCs)
    if analysis.get('iocs'):
        report.append("INDICATORS OF COMPROMISE (IOCs):")
        report.append("-" * 30)
        for ioc in analysis['iocs']:
            report.append(f"  - {ioc['type'].upper()}: {ioc['value']}")
        report.append("")
    
    # Security Recommendations
    if analysis.get('recommendations'):
        report.append("SECURITY RECOMMENDATIONS:")
        report.append("-" * 30)
        for rec in analysis['recommendations']:
            report.append(f"  - {rec}")
        report.append("")
    
    report.append("=" * 60)
    report.append("                 END OF REPORT")
    report.append("=" * 60)
    
    return "\n".join(report)

@app.route('/api/user/profile')
@login_required
def get_user_profile():
    """Get current user's profile information"""
    return jsonify(session.get('user'))

@app.route('/api/admin/users')
@login_required
@role_required(['admin'])  # Only admins can access user list
def get_users():
    """Admin endpoint to get user list (without password hashes)"""
    user_list = []
    for username, user_data in users.items():
        user_list.append({
            'username': username,
            'role': user_data['role'],
            'name': user_data['name']
        })
    return jsonify(user_list)

@app.route('/api/sample-analysis')
@login_required
def get_sample_analysis():
    """Return sample analysis data for demonstration and testing"""
    user = session.get('user', {})
    sample_data = {
        'analysis_id': 'sample_12345',
        'timestamp': datetime.now().isoformat(),
        'analyzed_by': user.get('username'),
        'user_role': user.get('role'),
        'user_name': user.get('name'),
        'sender': 'security@paypal-security.com',
        'subject': 'Urgent: Your Account Needs Verification',
        'date': 'Mon, 8 Oct 2024 10:30:00 +0000',
        'to': 'user@company.com',
        'risk_score': 87,
        'risk_level': 'High',
        'risk_breakdown': {
            'url_analysis': 92,
            'content_analysis': 85,
            'sender_analysis': 78,
            'threat_intel': 95
        },
        'extracted_urls': [
            'http://paypal-security.com/verify',
            'http://secure-paypal-update.net/login',
            'http://legitimate-site.com/safe'
        ],
        'url_analysis': {
            'suspicious_urls': [
                {
                    'url': 'http://paypal-security.com/verify',
                    'suspicious': True,
                    'risk_factors': ['Typosquatting detected', 'Suspicious TLD'],
                    'techniques_detected': ['Typosquatting'],
                    'confidence': 85
                },
                {
                    'url': 'http://secure-paypal-update.net/login',
                    'suspicious': True,
                    'risk_factors': ['Brand impersonation', 'New domain'],
                    'techniques_detected': ['Brand Impersonation'],
                    'confidence': 78
                }
            ],
            'safe_urls': [
                {
                    'url': 'http://legitimate-site.com/safe',
                    'suspicious': False,
                    'risk_factors': [],
                    'confidence': 10
                }
            ],
            'risk_score': 92
        },
        'content_analysis': {
            'suspicious_keywords': ['verify', 'account', 'urgent', 'security', 'login', 'password', 'immediately', 'click'],
            'urgency_detected': True,
            'grammar_errors': True,
            'brand_impersonation': True,
            'risk_score': 85
        },
        'sender_analysis': {
            'address': 'security@paypal-security.com',
            'suspicious_domain': True,
            'spoofed_company': True,
            'risk_factors': ['Suspicious domain detected', 'Possible company spoofing detected'],
            'risk_score': 78
        },
        'ml_analysis': {
            'prediction': 'phishing',
            'confidence': 0.92,
            'features_used': 20,
            'risk_contribution': 92
        },
        'threat_intel': {
            'matches': [
                {
                    'type': 'suspicious_domain',
                    'value': 'paypal-security.com',
                    'source': 'virustotal',
                    'confidence': 92,
                    'details': {'positives': 8, 'total': 72}
                }
            ],
            'sources_checked': ['virustotal', 'internal_database'],
            'risk_score': 95
        },
        'iocs': [
            {'type': 'url', 'value': 'http://paypal-security.com/verify', 'confidence': 85},
            {'type': 'url', 'value': 'http://secure-paypal-update.net/login', 'confidence': 78},
            {'type': 'domain', 'value': 'paypal-security.com', 'confidence': 92},
            {'type': 'domain', 'value': 'secure-paypal-update.net', 'confidence': 78}
        ],
        'recommendations': [
            "🚨 IMMEDIATE ACTION REQUIRED: High-confidence phishing detected",
            "Quarantine email and any related artifacts immediately",
            "Notify security team and begin incident response procedures",
            "Check for similar emails across the organization",
            "Update blocklists with identified IOCs",
            "Block domains: paypal-security.com, secure-paypal-update.net"
        ]
    }
    
    return jsonify(sample_data)

@app.route('/api/health')
def health_check():
    """Health check endpoint for monitoring and load balancers"""
    user_count = len([u for u in session.keys() if u == 'user'])
    return jsonify({
        'status': 'healthy',
        'timestamp': datetime.now().isoformat(),
        'version': '1.1.0',
        'analyses_processed': len(analysis_manager.analysis_history),
        'active_users': user_count,
        'storage_location': 'analysis_manager_only'  # Indicates fixed duplicate counting issue
    })

@app.route('/api/session/refresh')
@login_required
def refresh_session():
    """Refresh session to extend user login duration"""
    session.modified = True
    return jsonify({'status': 'session_refreshed', 'timestamp': datetime.now().isoformat()})

# WebSocket event handlers for real-time functionality
@socketio.on('connect')
def handle_connect():
    """Handle new WebSocket connections"""
    if 'user' in session:
        app.logger.info(f'Client connected: {request.sid} (User: {session["user"]["username"]})')
        emit('connection_established', {
            'data': 'Connected to Phishing Detection Dashboard',
            'timestamp': datetime.now().isoformat(),
            'user': session['user']
        })
    else:
        emit('unauthorized', {'data': 'Authentication required'})

@socketio.on('user_authenticated')
def handle_user_authenticated(data):
    """Handle WebSocket user authentication"""
    if 'user' in session:
        app.logger.info(f'User authenticated via WebSocket: {session["user"]["username"]}')
        emit('authentication_confirmed', {
            'username': session['user']['username'],
            'role': session['user']['role']
        })

@socketio.on('disconnect')
def handle_disconnect():
    """Handle WebSocket disconnections"""
    username = session.get('user', {}).get('username', 'Unknown')
    app.logger.info(f'Client disconnected: {request.sid} (User: {username})')

@socketio.on('request_stats')
def handle_stats_request():
    """Handle real-time stats requests via WebSocket"""
    if 'user' not in session:
        emit('unauthorized', {'data': 'Authentication required'})
        return
    
    try:
        stats = get_statistics().get_json()
        emit('stats_update', stats)
    except Exception as e:
        app.logger.error(f"Stats request error: {e}")

# Error handlers for common HTTP errors
@app.errorhandler(404)
def not_found(error):
    return jsonify({'error': 'Resource not found'}), 404

@app.errorhandler(403)
def forbidden(error):
    return jsonify({'error': 'Access forbidden'}), 403

@app.errorhandler(401)
def unauthorized(error):
    return jsonify({'error': 'Authentication required'}), 401

@app.errorhandler(500)
def internal_error(error):
    app.logger.error(f"Internal server error: {error}")
    return jsonify({'error': 'Internal server error'}), 500

@app.errorhandler(413)
def too_large(error):
    return jsonify({'error': 'File too large'}), 413

if __name__ == '__main__':
    # Create necessary directories for application operation
    os.makedirs('uploads', exist_ok=True)
    os.makedirs('static/css', exist_ok=True)
    os.makedirs('static/js', exist_ok=True)
    os.makedirs('static/images', exist_ok=True)
    os.makedirs('models', exist_ok=True)
    
    # Startup information
    print("🚀 Starting Advanced Phishing Detection Platform...")
    print("🔐 Authentication System: Enabled")
    print("📊 Analysis Counting: Fixed (No Duplicates)")
    print("👥 Default Users:")
    print("   - admin / admin123 (Full access)")
    print("   - analyst / analyst123 (Analysis access)") 
    print("   - viewer / viewer123 (View only)")
    print("📊 Dashboard: http://localhost:5000")
    print("🔧 API endpoints available at: http://localhost:5000/api/")
    print("❤️  Health check: http://localhost:5000/api/health")
    print("💡 Storage: All analyses stored in AnalysisManager only")
    
    # Run the application with SocketIO support
    socketio.run(
        app, 
        debug=True,           # Enable debug mode for development
        host='0.0.0.0',      # Bind to all network interfaces
        port=5000,           # Standard Flask port
        allow_unsafe_werkzeug=True  # Allow WebSocket support with debug mode
    )