import sqlite3
import os

DB_PATH = os.path.join(os.path.dirname(__file__), 'users.db')

def initialize_database():
    """Initializes the SQLite database schema."""
    print(f"Initializing database at: {DB_PATH}")
    
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    # Create users table with all required security fields
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            totp_secret TEXT,
            two_factor_enabled INTEGER DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    # Create indexes to speed up lookup and enforce integrity
    cursor.execute('CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username ON users(username)')
    cursor.execute('CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email ON users(email)')
    
    conn.commit()
    conn.close()
    
    print("Database initialized successfully with users table.")

if __name__ == '__main__':
    initialize_database()
