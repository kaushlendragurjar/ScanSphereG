"""
Security utilities for ScanSphareG
Input sanitization, activity logging, and security helpers
"""
import re
import secrets
import hashlib
from datetime import datetime, timedelta
from functools import wraps

import bleach
from flask import request, abort
from flask_login import current_user

from utils.database import execute_query


def sanitize_input(text):
    """
    Sanitize user input to prevent XSS attacks

    Args:
        text: Raw user input

    Returns:
        Sanitized string
    """
    if text is None:
        return None

    cleaned = bleach.clean(
        str(text),
        tags=[],
        attributes={},
        strip=True
    )
    return cleaned.strip()


def log_activity(user_id, action, details, req=None):
    """
    Log user activity for security auditing

    Args:
        user_id: User ID or None for anonymous
        action: Action type (e.g., 'login_success', 'scan')
        details: Additional details about the action
        req: Flask request object
    """
    if req is None:
        req = request

    ip_address = get_client_ip(req)
    user_agent = req.user_agent.string[:500] if req.user_agent else None

    query = """
        INSERT INTO activity_logs (user_id, action, details, ip_address, user_agent)
        VALUES (%s, %s, %s, %s, %s)
    """
    try:
        execute_query(query, (user_id, action, details, ip_address, user_agent))
    except Exception:
        pass


def get_client_ip(req=None):
    """
    Get the real client IP address, accounting for proxies

    Args:
        req: Flask request object

    Returns:
        Client IP address string
    """
    if req is None:
        req = request

    if req.headers.get('X-Forwarded-For'):
        ip = req.headers.get('X-Forwarded-For').split(',')[0].strip()
    elif req.headers.get('X-Real-IP'):
        ip = req.headers.get('X-Real-IP')
    else:
        ip = req.remote_addr

    return ip or '0.0.0.0'


def generate_secure_token(length=32):
    """
    Generate a cryptographically secure random token

    Args:
        length: Token length in bytes (default 32)

    Returns:
        Hex-encoded token string
    """
    return secrets.token_hex(length)


def hash_token(token):
    """
    Hash a token for secure storage

    Args:
        token: Raw token string

    Returns:
        SHA256 hash of the token
    """
    return hashlib.sha256(token.encode('utf-8')).hexdigest()


def create_password_reset_token(user_id, expires_hours=1):
    """
    Create a password reset token for a user

    Args:
        user_id: User ID
        expires_hours: Token validity in hours

    Returns:
        (token, token_hash) tuple
    """
    token = generate_secure_token()
    token_hash = hash_token(token)
    expires_at = datetime.utcnow() + timedelta(hours=expires_hours)

    query = """
        INSERT INTO password_reset_tokens (user_id, token_hash, expires_at)
        VALUES (%s, %s, %s)
    """
    execute_query(query, (user_id, token_hash, expires_at))

    return token, token_hash


def verify_password_reset_token(token):
    """
    Verify a password reset token

    Args:
        token: Raw token string

    Returns:
        User ID if valid, None otherwise
    """
    token_hash = hash_token(token)

    query = """
        SELECT user_id FROM password_reset_tokens
        WHERE token_hash = %s
          AND expires_at > %s
          AND used = FALSE
    """
    result = execute_query(query, (token_hash, datetime.utcnow()), fetch_one=True)

    return result['user_id'] if result else None


def mark_token_used(token):
    """Mark a password reset token as used"""
    token_hash = hash_token(token)
    query = "UPDATE password_reset_tokens SET used = TRUE WHERE token_hash = %s"
    execute_query(query, (token_hash,))


def log_api_usage(api_name, endpoint, request_type, request_data=None,
                  response_code=None, response_time_ms=None, error_message=None):
    """
    Log API usage for monitoring and debugging

    Args:
        api_name: Name of the API (e.g., 'virustotal')
        endpoint: API endpoint called
        request_type: HTTP method
        request_data: Request payload (sanitized)
        response_code: HTTP response code
        response_time_ms: Response time in milliseconds
        error_message: Error message if failed
    """
    query = """
        INSERT INTO api_usage_logs
        (api_name, endpoint, request_type, request_data, response_code, response_time_ms, error_message)
        VALUES (%s, %s, %s, %s, %s, %s, %s)
    """
    try:
        execute_query(query, (
            api_name, endpoint, request_type, request_data,
            response_code, response_time_ms, error_message
        ))
    except Exception:
        pass


def is_safe_url(target):
    """
    Check if a URL is safe to redirect to (prevents open redirect attacks)

    Args:
        target: URL to check

    Returns:
        True if safe, False otherwise
    """
    if not target:
        return False

    from urllib.parse import urlparse, urljoin
    from flask import request

    ref_url = urlparse(request.host_url)
    test_url = urlparse(urljoin(request.host_url, target))

    return (
        test_url.scheme in ('http', 'https') and
        ref_url.netloc == test_url.netloc
    )
