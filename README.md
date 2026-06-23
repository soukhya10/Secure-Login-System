# Secure Login System

A modern, highly secure web application built using **Python Flask**, **SQLite**, and **TOTP Two-Factor Authentication (2FA)**. This application demonstrates industry security standards, including bcrypt password hashing, custom anti-CSRF token verification, parameterized SQL injection protection, and complete server-side input validation.

---

## Key Features

1. **Robust Authentication**:
   - Registration, login, and secure session logout.
   - User credentials checked with **bcrypt** using dynamic salting and work factor configuration.
2. **Two-Factor Authentication (2FA)**:
   - Time-based One-Time Password (TOTP) activation on the dashboard.
   - Fully local QR code generation (no external API calls), ensuring cryptographic keys remain private.
3. **Advanced Web Security**:
   - **Protection against SQL Injection**: Implemented using parameterized SQLite queries (`?` placeholders).
   - **Input Validation**: Double-layered validation (strict HTML5 Regex client-side and full regex verification server-side).
   - **Anti-CSRF Protection**: Native secure session token check on all state-changing endpoints (POST requests).
   - **Secure Sessions**: Set with `HttpOnly` and `SameSite=Lax` cookie flags.
   - **User Enumeration Defense**: Employs generic error messaging to avoid exposing valid user identifiers.
4. **UI Design**:
   - Sleek and premium dark/light mode toggle with state saved in LocalStorage.
   - Elegant glassmorphism elements, CSS transitions, custom buttons, and interactive feedback.

---

## Project Structure

```
d:/secure-login-system/
│
├── app.py                # Main Flask application with routes & security controllers
├── init_db.py            # SQLite database initialization and table schema builder
├── verify_security.py    # Suite of programmatic security unit tests
├── requirements.txt      # Python dependencies
├── README.md             # Project documentation (this file)
│
├── static/               # Static assets folder
│   ├── css/
│   │   └── style.css     # Premium styling, typography, variables, responsive rules
│   └── js/
│       └── main.js       # Client validation, password meter, theme & clipboard toggles
│
└── templates/            # Jinja2 template folder
    ├── base.html         # Base template with responsive navigation bar and dynamic alerts
    ├── index.html        # Landing page with system overview
    ├── login.html        # Secure login form
    ├── login_2fa.html    # Second-step 2FA login verification form
    ├── register.html     # User registration form with validation and strength meter
    ├── dashboard.html    # User statistics and security (enable/disable 2FA) dashboard
    └── setup_2fa.html    # TOTP QR code scan and activation verification form
```

---

## Local Setup Instructions

Follow these steps to set up and run the application locally on Windows:

### 1. Create a Virtual Environment

Open PowerShell (or Command Prompt) in the project directory `d:\secure-login-system` and execute:

```powershell
# Create the virtual environment
python -m venv venv

# Activate the virtual environment
# In PowerShell:
.\venv\Scripts\Activate.ps1

# Or in CMD:
.\venv\Scripts\activate.bat
```

### 2. Install Dependencies

Install the required modules listed in `requirements.txt`:

```powershell
pip install -r requirements.txt
```

### 3. Initialize the Database

Run the database setup script to generate the SQLite file `users.db` and set up the schema:

```powershell
python init_db.py
```

### 4. Run Security Validation Tests

Execute the programmatic test suite to verify that the security parameters (bcrypt hashing, parameterized queries, and route blocks) function properly:

```powershell
python verify_security.py
```

### 5. Run the Application

Start the Flask development server on localhost (`127.0.0.1:5000`):

```powershell
python app.py
```

Open your browser and navigate to: `http://127.0.0.1:5000`

---

## Security Implementation Details

### Hashing Passwords with Bcrypt
Instead of storing user passwords directly, this app hashes them using the `bcrypt` library. Bcrypt incorporates a salt to protect against rainbow table attacks and uses a computationally expensive key derivation function, mitigating brute-force attacks.
```python
hashed_password = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
```

### Parameterized SQL Queries
To protect the SQLite database from SQL Injection, every SQL command utilizes parameters (`?`) rather than Python string formatting.
```python
# SECURE: Input parameters are separated from the command structure
cursor.execute('SELECT * FROM users WHERE username = ? OR email = ?', (identifier, identifier))
```

### Custom CSRF Protection
A token is generated cryptographically (`secrets.token_hex(32)`) and bound to the user's session. Forms require a hidden input containing this token, which is validated before Flask processes any POST actions.
```python
@app.before_request
def csrf_protect():
    if request.method == "POST" and not app.config.get('TESTING'):
        token = session.get('csrf_token')
        form_token = request.form.get('csrf_token')
        if not token or token != form_token:
            abort(400) # Invalid or missing token
```

### Local TOTP Generation
When configuring 2FA, the app creates a provisioning URL locally and generates an inline PNG data URI using the `qrcode` library. By avoiding external API calls to generate QR codes, user credentials and secret keys are never leaked to external servers.
