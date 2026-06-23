import os
import unittest
import sqlite3
import bcrypt
from app import app, get_db_connection, DB_PATH
from init_db import initialize_database

class SecureLoginSystemSecurityTests(unittest.TestCase):
    
    @classmethod
    def setUpClass(cls):
        # Ensure database is clean and initialized for testing
        if os.path.exists(DB_PATH):
            os.remove(DB_PATH)
        initialize_database()
        
        # Configure app for testing
        app.config['TESTING'] = True
        app.config['SECRET_KEY'] = 'test-secret-key-12345'
        cls.client = app.test_client()

    def setUp(self):
        # Clear out users table before each test to maintain clean state
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute('DELETE FROM users')
        conn.commit()
        conn.close()

    def test_database_schema(self):
        """1. Verify database schema contains all required fields including 2FA fields."""
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("PRAGMA table_info(users)")
        columns = [row['name'] for row in cursor.fetchall()]
        conn.close()
        
        required_columns = ['id', 'username', 'email', 'password_hash', 'totp_secret', 'two_factor_enabled', 'created_at']
        for col in required_columns:
            self.assertIn(col, columns, f"Database table missing required column: {col}")

    def test_bcrypt_hashing_security(self):
        """2. Verify passwords are encrypted using Bcrypt and NOT stored in plaintext."""
        username = "sec_test_user"
        email = "test@secure.com"
        plaintext_pw = "SecureP@ss123"
        
        # Register user
        response = self.client.post('/register', data={
            'username': username,
            'email': email,
            'password': plaintext_pw,
            'confirm_password': plaintext_pw
        }, follow_redirects=True)
        
        self.assertEqual(response.status_code, 200)

        # Retrieve user from DB and inspect password hashing
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute('SELECT * FROM users WHERE username = ?', (username,))
        user = cursor.fetchone()
        conn.close()
        
        self.assertIsNotNone(user)
        db_password_hash = user['password_hash']
        
        # Assertions to verify secure password storage
        self.assertNotEqual(db_password_hash, plaintext_pw, "Security Failure: Password stored in plaintext!")
        self.assertTrue(db_password_hash.startswith('$2b$'), "Security Failure: Password hash is not a standard bcrypt hash.")
        self.assertEqual(len(db_password_hash), 60, "Security Failure: Bcrypt password hash length should be 60 characters.")
        
        # Double check crypt verification
        self.assertTrue(bcrypt.checkpw(plaintext_pw.encode('utf-8'), db_password_hash.encode('utf-8')))

    def test_input_validation_server_side(self):
        """3. Verify strict backend input validation rules on registration."""
        # Short password
        res = self.client.post('/register', data={
            'username': 'validuser', 'email': 'valid@email.com', 'password': 'short', 'confirm_password': 'short'
        })
        self.assertEqual(res.status_code, 400)
        
        # No uppercase/special character password
        res = self.client.post('/register', data={
            'username': 'validuser', 'email': 'valid@email.com', 'password': 'simplepassword123', 'confirm_password': 'simplepassword123'
        })
        self.assertEqual(res.status_code, 400)

        # Invalid email format
        res = self.client.post('/register', data={
            'username': 'validuser', 'email': 'invalid-email-format', 'password': 'SecureP@ss123', 'confirm_password': 'SecureP@ss123'
        })
        self.assertEqual(res.status_code, 400)

        # Invalid username characters (spaces, special characters)
        res = self.client.post('/register', data={
            'username': 'user name!', 'email': 'valid@email.com', 'password': 'SecureP@ss123', 'confirm_password': 'SecureP@ss123'
        })
        self.assertEqual(res.status_code, 400)

    def test_user_enumeration_prevention(self):
        """4. Verify registration and login handle validation errors generically or safely."""
        # Setup existing user
        self.client.post('/register', data={
            'username': 'mainuser', 'email': 'main@secure.com', 'password': 'SecureP@ss123', 'confirm_password': 'SecureP@ss123'
        })
        
        # Duplicate registration test
        res = self.client.post('/register', data={
            'username': 'mainuser', 'email': 'other@email.com', 'password': 'SecureP@ss123', 'confirm_password': 'SecureP@ss123'
        })
        self.assertEqual(res.status_code, 400)
        
        # Login test with bad username
        res = self.client.post('/login', data={
            'identifier': 'nonexistent_user', 'password': 'SomePassword123!'
        })
        self.assertEqual(res.status_code, 401)
        # Verify generic alert messages
        self.assertIn(b"Invalid credentials", res.data)

    def test_parameterized_queries_sqli_protection(self):
        """5. Verify parameterized query protection against SQL injection attempts."""
        # Attempt standard SQL injection payloads on login fields
        sqli_payloads = [
            "admin' OR '1'='1",
            "' OR 1=1 --",
            "\" OR \"\"=\"",
            "admin' UNION SELECT * FROM users --"
        ]
        
        for payload in sqli_payloads:
            # Login payload SQL injection attempt
            res = self.client.post('/login', data={
                'identifier': payload,
                'password': 'password123'
            })
            # Should fail authentication gracefully with 401, not crash with SQL syntax error or log in
            self.assertEqual(res.status_code, 401)
            self.assertIn(b"Invalid credentials", res.data)

    def test_session_management_and_access_control(self):
        """6. Verify access controls: direct dashboard visits without session are blocked."""
        # Access dashboard as an unauthenticated guest
        response = self.client.get('/dashboard', follow_redirects=True)
        
        # Verify redirect to login page
        self.assertIn(b"Access denied: You must be logged in to view this page.", response.data)
        self.assertIn(b"Welcome Back", response.data) # redirected to login page

if __name__ == '__main__':
    unittest.main()
