"""
Database connection and utilities for ScanSphareG
Uses MySQL with parameterized queries for SQL injection prevention
"""
import mysql.connector
from mysql.connector import pooling
from contextlib import contextmanager
from flask import current_app, g


class Database:
    """Database connection manager with connection pooling"""

    _pool = None

    @classmethod
    def init_pool(cls, app):
        """Initialize connection pool from app config"""
        if cls._pool is None:
            dbconfig = {
                'host': app.config['MYSQL_HOST'],
                'port': app.config['MYSQL_PORT'],
                'user': app.config['MYSQL_USER'],
                'password': app.config['MYSQL_PASSWORD'],
                'database': app.config['MYSQL_DATABASE'],
                'charset': 'utf8mb4',
                'collation': 'utf8mb4_unicode_ci',
                'autocommit': False
            }
            cls._pool = pooling.MySQLConnectionPool(
                pool_name="scansphare_pool",
                pool_size=5,
                pool_reset_session=True,
                **dbconfig
            )
        return cls._pool

    @classmethod
    def get_connection(cls):
        """Get a connection from the pool"""
        if cls._pool is None:
            cls.init_pool(current_app)
        return cls._pool.get_connection()


@contextmanager
def get_db_connection():
    """Context manager for database connections"""
    conn = None
    try:
        conn = Database.get_connection()
        yield conn
        conn.commit()
    except Exception as e:
        if conn:
            conn.rollback()
        raise e
    finally:
        if conn:
            conn.close()


@contextmanager
def get_db_cursor(dictionary=True):
    """Context manager for database cursors"""
    with get_db_connection() as conn:
        cursor = conn.cursor(dictionary=dictionary)
        try:
            yield cursor
        finally:
            cursor.close()


def execute_query(query, params=None, fetch_one=False, fetch_all=False):
    """
    Execute a parameterized query safely

    Args:
        query: SQL query with %s placeholders
        params: Tuple of parameters to substitute
        fetch_one: Return single row
        fetch_all: Return all rows

    Returns:
        Query result or lastrowid for INSERT
    """
    with get_db_cursor() as cursor:
        cursor.execute(query, params or ())

        if fetch_one:
            return cursor.fetchone()
        elif fetch_all:
            return cursor.fetchall()
        else:
            return cursor.lastrowid


def init_db(app):
    """Initialize database connection pool with app context"""
    with app.app_context():
        Database.init_pool(app)
