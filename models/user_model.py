"""
User model for ScanSphareG
Implements secure password hashing and account lockout
"""
import re
from datetime import datetime, timedelta
from flask_login import UserMixin
import bcrypt

from utils.database import execute_query, get_db_cursor
from config import Config


class User(UserMixin):
    """User model with secure authentication methods"""

    def __init__(self, id, username, email, password_hash=None,
                 failed_attempts=0, locked_until=None, is_active=True,
                 created_at=None, updated_at=None):
        self.id = id
        self.username = username
        self.email = email
        self.password_hash = password_hash
        self.failed_attempts = failed_attempts
        self.locked_until = locked_until
        self._is_active = is_active
        self.created_at = created_at
        self.updated_at = updated_at

    @property
    def is_active(self):
        """Override Flask-Login's is_active property"""
        return self._is_active

    def is_locked(self):
        """Check if account is currently locked"""
        if self.locked_until is None:
            return False
        return datetime.utcnow() < self.locked_until

    def get_remaining_lockout_time(self):
        """Get remaining lockout time in seconds"""
        if not self.is_locked():
            return 0
        delta = self.locked_until - datetime.utcnow()
        return int(delta.total_seconds())

    @staticmethod
    def hash_password(password):
        """Hash password using bcrypt with configured cost factor"""
        salt = bcrypt.gensalt(rounds=Config.BCRYPT_LOG_ROUNDS)
        return bcrypt.hashpw(password.encode('utf-8'), salt).decode('utf-8')

    def check_password(self, password):
        """Verify password against stored hash"""
        if not self.password_hash:
            return False
        return bcrypt.checkpw(
            password.encode('utf-8'),
            self.password_hash.encode('utf-8')
        )

    @staticmethod
    def validate_password_strength(password):
        """
        Validate password meets security requirements

        Returns: (bool, str) - (is_valid, error_message)
        """
        if len(password) < Config.PASSWORD_MIN_LENGTH:
            return False, f"Password must be at least {Config.PASSWORD_MIN_LENGTH} characters"

        if not re.search(r'[A-Z]', password):
            return False, "Password must contain at least one uppercase letter"

        if not re.search(r'[a-z]', password):
            return False, "Password must contain at least one lowercase letter"

        if not re.search(r'\d', password):
            return False, "Password must contain at least one digit"

        if not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
            return False, "Password must contain at least one special character"

        return True, ""

    @staticmethod
    def validate_username(username):
        """
        Validate username format

        Returns: (bool, str) - (is_valid, error_message)
        """
        if len(username) < 3 or len(username) > 50:
            return False, "Username must be between 3 and 50 characters"

        if not re.match(r'^[a-zA-Z0-9_]+$', username):
            return False, "Username can only contain letters, numbers, and underscores"

        return True, ""

    @classmethod
    def get_by_id(cls, user_id):
        """Fetch user by ID"""
        query = """
            SELECT id, username, email, password_hash, failed_attempts,
                   locked_until, is_active, created_at, updated_at
            FROM users WHERE id = %s
        """
        result = execute_query(query, (user_id,), fetch_one=True)
        if result:
            return cls(**result)
        return None

    @classmethod
    def get_by_username(cls, username):
        """Fetch user by username"""
        query = """
            SELECT id, username, email, password_hash, failed_attempts,
                   locked_until, is_active, created_at, updated_at
            FROM users WHERE username = %s
        """
        result = execute_query(query, (username,), fetch_one=True)
        if result:
            return cls(**result)
        return None

    @classmethod
    def get_by_email(cls, email):
        """Fetch user by email"""
        query = """
            SELECT id, username, email, password_hash, failed_attempts,
                   locked_until, is_active, created_at, updated_at
            FROM users WHERE email = %s
        """
        result = execute_query(query, (email.lower(),), fetch_one=True)
        if result:
            return cls(**result)
        return None

    @classmethod
    def create(cls, username, email, password):
        """
        Create a new user with hashed password

        Returns: User object or None on failure
        """
        password_hash = cls.hash_password(password)
        query = """
            INSERT INTO users (username, email, password_hash)
            VALUES (%s, %s, %s)
        """
        user_id = execute_query(query, (username, email.lower(), password_hash))
        if user_id:
            return cls.get_by_id(user_id)
        return None

    @classmethod
    def username_exists(cls, username):
        """Check if username is already taken"""
        query = "SELECT COUNT(*) as count FROM users WHERE username = %s"
        result = execute_query(query, (username,), fetch_one=True)
        return result['count'] > 0 if result else False

    @classmethod
    def email_exists(cls, email):
        """Check if email is already registered"""
        query = "SELECT COUNT(*) as count FROM users WHERE email = %s"
        result = execute_query(query, (email.lower(),), fetch_one=True)
        return result['count'] > 0 if result else False

    def increment_failed_attempts(self):
        """Increment failed login attempts and lock if threshold reached"""
        self.failed_attempts += 1

        if self.failed_attempts >= Config.MAX_LOGIN_ATTEMPTS:
            self.locked_until = datetime.utcnow() + Config.LOCKOUT_DURATION
            query = """
                UPDATE users
                SET failed_attempts = %s, locked_until = %s
                WHERE id = %s
            """
            execute_query(query, (self.failed_attempts, self.locked_until, self.id))
        else:
            query = "UPDATE users SET failed_attempts = %s WHERE id = %s"
            execute_query(query, (self.failed_attempts, self.id))

    def reset_failed_attempts(self):
        """Reset failed attempts after successful login"""
        query = """
            UPDATE users
            SET failed_attempts = 0, locked_until = NULL
            WHERE id = %s
        """
        execute_query(query, (self.id,))
        self.failed_attempts = 0
        self.locked_until = None

    def get_remaining_attempts(self):
        """Get remaining login attempts before lockout"""
        return max(0, Config.MAX_LOGIN_ATTEMPTS - self.failed_attempts)
