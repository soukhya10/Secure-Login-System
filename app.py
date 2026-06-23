import os
import re
import secrets
import sqlite3
import base64
import io
from functools import wraps

from flask import Flask, render_template, request, redirect, url_for, flash, session
import bcrypt
import pyotp
import qrcode

app = Flask(__name__)

# SECURITY HIGHLIGHT: Session & Secret Key Configuration
# Generating a cryptographically secure random key. In production, this should be a stable value
# loaded from environment variables (e.g. using python-dotenv).
app.secret_key = os.environ.get('SECRET_KEY', secrets.token_hex(32))

# SECURITY HIGHLIGHT: Secure Cookie Configuration
# These flags instruct the browser on how to treat the session cookie.
# HttpOnly: Prevents client-side scripts (JS) from accessing the session cookie, neutralizing XSS attacks.
# SameSite: 'Lax' mitigates CSRF attacks by ensuring cookies are not sent on cross-site requests.
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    # In production, set SECURE=True to ensure cookie transmission only over HTTPS.
    SESSION_COOKIE_SECURE=False  
)

DB_PATH = os.path.join(os.path.dirname(__file__), 'users.db')

# Ensure the SQLite database and users table exist before we service requests.
from init_db import initialize_database
initialize_database()

def get_db_connection():
    """Establishes a connection to the SQLite database with Row capability."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

# SECURITY HIGHLIGHT: Custom CSRF Protection
# To protect forms without adding bloated third-party dependencies, we maintain a CSRF token in the session.
# We inject it into the templates and verify it before handling any POST request.
@app.context_processor
def inject_csrf_token():
    if 'csrf_token' not in session:
        # Generate a secure random token if it does not exist in this session
        session['csrf_token'] = secrets.token_hex(32)
    return dict(csrf_token=lambda: session['csrf_token'])

@app.before_request
def csrf_protect():
    """Intercepts POST requests to validate the anti-CSRF token."""
    if request.method == "POST" and not app.config.get('TESTING'):
        # Whitelist any routes if necessary, but here we require CSRF for all POST routes
        token = session.get('csrf_token')
        form_token = request.form.get('csrf_token')
        
        if not token or token != form_token:
            flash("Security check failed: CSRF token missing or invalid. Request blocked.", "danger")
            return redirect(url_for('home'))

# Decorator to restrict routes to logged-in users only
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash("Access denied: You must be logged in to view this page.", "warning")
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

# ==========================================
# Input Validation Helpers
# ==========================================
def validate_username(username):
    # Username: Alphanumeric and underscores only, length 3 to 20
    return bool(re.match(r'^[a-zA-Z0-9_]{3,20}$', username))

def validate_email(email):
    # Regex pattern matching standard RFC-compliant email formats
    pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    return bool(re.match(pattern, email))

def validate_password(password):
    """
    Validates password strength:
    - Min 8 characters
    - Must contain at least one uppercase letter, one lowercase letter, one digit, and one special character
    """
    if len(password) < 8:
        return False
    if not any(c.isupper() for c in password):
        return False
    if not any(c.islower() for c in password):
        return False
    if not any(c.isdigit() for c in password):
        return False
    special_chars = "!@#$%^&*()-_=+[]{}|;:',.<>?/`~"
    if not any(c in special_chars for c in password):
        return False
    return True

# ==========================================
# Routes
# ==========================================

@app.route('/')
def home():
    return render_template('index.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    # If already logged in, redirect to dashboard
    if 'user_id' in session:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        email = request.form.get('email', '').strip()
        password = request.form.get('password', '')
        confirm_password = request.form.get('confirm_password', '')

        # Server-side validation
        if not (username and email and password and confirm_password):
            flash("All fields are required.", "danger")
            return render_template('register.html'), 400
            
        if not validate_username(username):
            flash("Username must be 3-20 characters long and alphanumeric.", "danger")
            return render_template('register.html'), 400

        if not validate_email(email):
            flash("Please provide a valid email address.", "danger")
            return render_template('register.html'), 400

        if not validate_password(password):
            flash("Password does not meet complexity requirements.", "danger")
            return render_template('register.html'), 400

        if password != confirm_password:
            flash("Passwords do not match.", "danger")
            return render_template('register.html'), 400

        # SECURITY HIGHLIGHT: Parameterized Queries & Bcrypt Password Hashing
        # Password is salted and hashed using Bcrypt before storage in the DB.
        # bcrypt.hashpw handles salting automatically.
        hashed_password = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

        conn = get_db_connection()
        cursor = conn.cursor()
        
        try:
            # First, check if username or email already exists using parameterized SELECT query
            cursor.execute('SELECT id FROM users WHERE username = ? OR email = ?', (username, email))
            existing_user = cursor.fetchone()
            
            if existing_user:
                # SECURITY HIGHLIGHT: Do not specify if it's the email or username that exists
                # to prevent user enumeration attacks.
                flash("An account with that username or email address already exists.", "danger")
                return render_template('register.html'), 400
            
            # Insert user record with SQL injection protection via parameterized queries
            cursor.execute(
                'INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)',
                (username, email, hashed_password)
            )
            conn.commit()
            flash("Registration successful! Please log in.", "success")
            return redirect(url_for('login'))
        except sqlite3.Error as e:
            flash("An error occurred during database access. Please try again.", "danger")
            return render_template('register.html'), 500
        finally:
            conn.close()

    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        identifier = request.form.get('identifier', '').strip()
        password = request.form.get('password', '')

        if not identifier or not password:
            flash("All fields are required.", "danger")
            return render_template('login.html'), 400

        conn = get_db_connection()
        cursor = conn.cursor()

        try:
            # SECURITY HIGHLIGHT: Parameterized query protects against SQL injection.
            cursor.execute('SELECT * FROM users WHERE username = ? OR email = ?', (identifier, identifier))
            user = cursor.fetchone()
            
            # Check user exists and password matches
            # SECURITY HIGHLIGHT: Verify Bcrypt hash.
            # We use a single generic error message for either incorrect user or incorrect password
            # to prevent unauthorized actors from enumerating valid account names.
            if user and bcrypt.checkpw(password.encode('utf-8'), user['password_hash'].encode('utf-8')):
                # Check if Two-Factor Authentication (2FA) is enabled for this user
                if user['two_factor_enabled'] == 1:
                    # Place user ID in a temporary login session state
                    session['pre_2fa_user_id'] = user['id']
                    return redirect(url_for('login_2fa'))
                else:
                    # Establish fully authenticated session
                    session['user_id'] = user['id']
                    flash("Welcome back!", "success")
                    return redirect(url_for('dashboard'))
            else:
                flash("Invalid credentials. Please check your username/email and password.", "danger")
                return render_template('login.html'), 401
        finally:
            conn.close()

    return render_template('login.html')

@app.route('/login/2fa', methods=['GET', 'POST'])
def login_2fa():
    # Ensure user has passed the primary credentials step first
    if 'pre_2fa_user_id' not in session:
        flash("Please log in first.", "warning")
        return redirect(url_for('login'))

    if request.method == 'POST':
        otp = request.form.get('otp', '').strip()

        if not otp:
            flash("Please enter the 2FA verification code.", "danger")
            return render_template('login_2fa.html'), 400

        conn = get_db_connection()
        cursor = conn.cursor()
        
        try:
            cursor.execute('SELECT * FROM users WHERE id = ?', (session['pre_2fa_user_id'],))
            user = cursor.fetchone()
            
            if user:
                # SECURITY HIGHLIGHT: Time-based One-Time Password verification via pyotp
                totp = pyotp.TOTP(user['totp_secret'])
                
                # verify() checks the current interval and handles slight clock drift
                if totp.verify(otp):
                    # Transition to a fully authenticated user session
                    session['user_id'] = user['id']
                    session.pop('pre_2fa_user_id', None)
                    flash("Welcome back! Two-factor verification successful.", "success")
                    return redirect(url_for('dashboard'))
                else:
                    flash("Invalid authentication code. Please try again.", "danger")
                    return render_template('login_2fa.html'), 401
            else:
                # Fallback if user record is somehow missing in database
                session.pop('pre_2fa_user_id', None)
                flash("Session expired. Please log in again.", "danger")
                return redirect(url_for('login'))
        finally:
            conn.close()

    return render_template('login_2fa.html')

@app.route('/dashboard')
@login_required
def dashboard():
    conn = get_db_connection()
    cursor = conn.cursor()
    
    try:
        cursor.execute('SELECT username, email, two_factor_enabled, created_at FROM users WHERE id = ?', (session['user_id'],))
        user = cursor.fetchone()
        
        if not user:
            # Session exists but user not in DB (edge case)
            session.clear()
            return redirect(url_for('login'))
            
        return render_template(
            'dashboard.html',
            username=user['username'],
            email=user['email'],
            two_factor_enabled=bool(user['two_factor_enabled']),
            created_at=user['created_at']
        )
    finally:
        conn.close()

@app.route('/setup-2fa', methods=['GET', 'POST'])
@login_required
def setup_2fa():
    conn = get_db_connection()
    cursor = conn.cursor()
    
    try:
        cursor.execute('SELECT email, two_factor_enabled, totp_secret FROM users WHERE id = ?', (session['user_id'],))
        user = cursor.fetchone()
        
        if user['two_factor_enabled'] == 1:
            flash("Two-factor authentication is already active.", "info")
            return redirect(url_for('dashboard'))

        if request.method == 'POST':
            otp = request.form.get('otp', '').strip()
            pending_secret = session.get('pending_totp_secret')
            
            if not (otp and pending_secret):
                flash("Verification failed. Please try scanning the QR code again.", "danger")
                return redirect(url_for('setup_2fa'))

            # Verify the code against the pending secret
            totp = pyotp.TOTP(pending_secret)
            if totp.verify(otp):
                # Save the validated TOTP secret in DB and activate 2FA
                cursor.execute(
                    'UPDATE users SET totp_secret = ?, two_factor_enabled = 1 WHERE id = ?',
                    (pending_secret, session['user_id'])
                )
                conn.commit()
                session.pop('pending_totp_secret', None)
                flash("Two-factor authentication has been enabled successfully!", "success")
                return redirect(url_for('dashboard'))
            else:
                flash("Invalid code. Please ensure your device clock is synced and try again.", "danger")
                # Fall through to GET render so they can retry without resetting the secret key

        # GET Request Flow: Generate/retrieve configuration details
        # We store the secret in session temporarily until they verify they have scanned it correctly.
        if 'pending_totp_secret' in session:
            secret = session['pending_totp_secret']
        else:
            secret = pyotp.random_base32()
            session['pending_totp_secret'] = secret

        totp = pyotp.TOTP(secret)
        # Generate dynamic provisioning URL
        provisioning_uri = totp.provisioning_uri(name=user['email'], issuer_name="SecureAuth")

        # SECURITY HIGHLIGHT: Local QR code generation
        # The QR code is generated entirely locally using the 'qrcode' library.
        # No third-party QR generation APIs (like Google Charts) are contacted, keeping the secret fully private.
        qr = qrcode.QRCode(version=1, box_size=10, border=4)
        qr.add_data(provisioning_uri)
        qr.make(fit=True)
        
        img = qr.make_image(fill_color="black", back_color="white")
        buffered = io.BytesIO()
        img.save(buffered, format="PNG")
        
        img_base64 = base64.b64encode(buffered.getvalue()).decode('utf-8')
        qr_code_uri = f"data:image/png;base64,{img_base64}"

        return render_template('setup_2fa.html', secret=secret, qr_code_uri=qr_code_uri)
    finally:
        conn.close()

@app.route('/disable-2fa', methods=['POST'])
@login_required
def disable_2fa():
    # SECURITY HIGHLIGHT: State-changing operations must use POST endpoints
    # to protect against CSRF attacks (which are easier to execute on GET).
    conn = get_db_connection()
    cursor = conn.cursor()
    
    try:
        cursor.execute(
            'UPDATE users SET totp_secret = NULL, two_factor_enabled = 0 WHERE id = ?',
            (session['user_id'],)
        )
        conn.commit()
        flash("Two-factor authentication has been disabled.", "warning")
    finally:
        conn.close()
        
    return redirect(url_for('dashboard'))

@app.route('/logout')
def logout():
    # SECURITY HIGHLIGHT: Session destruction.
    # Completely clear user session keys, purging authentication status.
    session.clear()
    flash("You have been logged out successfully.", "info")
    return redirect(url_for('home'))

if __name__ == '__main__':
    # Local host execution on port 5000
    app.run(host='127.0.0.1', port=5000, debug=True)
