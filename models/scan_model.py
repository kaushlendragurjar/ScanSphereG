"""
Scan history model for ScanSphareG
Stores scan results for dashboard history
"""
import json
from datetime import datetime

from utils.database import execute_query


class ScanHistory:
    """Model for storing and retrieving scan history"""

    def __init__(self, id, user_id, scan_type, query_value, result_json,
                 risk_score, malicious_count, suspicious_count,
                 harmless_count, undetected_count, created_at):
        self.id = id
        self.user_id = user_id
        self.scan_type = scan_type
        self.query_value = query_value
        self.result_json = result_json
        self.risk_score = risk_score
        self.malicious_count = malicious_count
        self.suspicious_count = suspicious_count
        self.harmless_count = harmless_count
        self.undetected_count = undetected_count
        self.created_at = created_at

    @property
    def result(self):
        """Parse stored JSON result"""
        if isinstance(self.result_json, str):
            return json.loads(self.result_json)
        return self.result_json

    @classmethod
    def create(cls, user_id, scan_type, query_value, result_data,
               risk_score=0, malicious=0, suspicious=0, harmless=0, undetected=0):
        """
        Create a new scan history record

        Args:
            user_id: User ID or None for anonymous scans
            scan_type: 'hash', 'ip', or 'domain'
            query_value: The scanned value
            result_data: API response data (dict)
            risk_score: Calculated risk score (0-100)
            malicious: Count of malicious detections
            suspicious: Count of suspicious detections
            harmless: Count of harmless detections
            undetected: Count of undetected

        Returns:
            ScanHistory object or None
        """
        result_json = json.dumps(result_data) if isinstance(result_data, dict) else result_data

        query = """
            INSERT INTO scan_history
            (user_id, scan_type, query_value, result_json, risk_score,
             malicious_count, suspicious_count, harmless_count, undetected_count)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
        """
        scan_id = execute_query(query, (
            user_id, scan_type, query_value, result_json, risk_score,
            malicious, suspicious, harmless, undetected
        ))

        if scan_id:
            return cls.get_by_id(scan_id)
        return None

    @classmethod
    def get_by_id(cls, scan_id):
        """Fetch scan by ID"""
        query = """
            SELECT id, user_id, scan_type, query_value, result_json,
                   risk_score, malicious_count, suspicious_count,
                   harmless_count, undetected_count, created_at
            FROM scan_history WHERE id = %s
        """
        result = execute_query(query, (scan_id,), fetch_one=True)
        if result:
            return cls(**result)
        return None

    @classmethod
    def get_user_history(cls, user_id, limit=50, offset=0):
        """
        Get scan history for a user

        Args:
            user_id: User ID
            limit: Maximum records to return
            offset: Pagination offset

        Returns:
            List of ScanHistory objects
        """
        query = """
            SELECT id, user_id, scan_type, query_value, result_json,
                   risk_score, malicious_count, suspicious_count,
                   harmless_count, undetected_count, created_at
            FROM scan_history
            WHERE user_id = %s
            ORDER BY created_at DESC
            LIMIT %s OFFSET %s
        """
        results = execute_query(query, (user_id, limit, offset), fetch_all=True)
        return [cls(**row) for row in results] if results else []

    @classmethod
    def get_user_scan_count(cls, user_id):
        """Get total scan count for a user"""
        query = "SELECT COUNT(*) as count FROM scan_history WHERE user_id = %s"
        result = execute_query(query, (user_id,), fetch_one=True)
        return result['count'] if result else 0

    @classmethod
    def search_history(cls, user_id, query_value=None, scan_type=None, limit=50):
        """
        Search user's scan history

        Args:
            user_id: User ID
            query_value: Search term for query_value
            scan_type: Filter by scan type
            limit: Maximum results

        Returns:
            List of ScanHistory objects
        """
        conditions = ["user_id = %s"]
        params = [user_id]

        if query_value:
            conditions.append("query_value LIKE %s")
            params.append(f"%{query_value}%")

        if scan_type:
            conditions.append("scan_type = %s")
            params.append(scan_type)

        params.append(limit)

        query = f"""
            SELECT id, user_id, scan_type, query_value, result_json,
                   risk_score, malicious_count, suspicious_count,
                   harmless_count, undetected_count, created_at
            FROM scan_history
            WHERE {' AND '.join(conditions)}
            ORDER BY created_at DESC
            LIMIT %s
        """
        results = execute_query(query, tuple(params), fetch_all=True)
        return [cls(**row) for row in results] if results else []

    def get_risk_level(self):
        """Get risk level category based on score"""
        if self.risk_score >= 70:
            return 'high'
        elif self.risk_score >= 40:
            return 'medium'
        elif self.risk_score > 0:
            return 'low'
        return 'clean'

    def get_risk_color(self):
        """Get color class for risk level"""
        level = self.get_risk_level()
        colors = {
            'high': 'danger',
            'medium': 'warning',
            'low': 'info',
            'clean': 'success'
        }
        return colors.get(level, 'secondary')
