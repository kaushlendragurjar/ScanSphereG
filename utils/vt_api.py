"""
VirusTotal API integration for ScanSphareG
Secure API calls with rate limiting and error handling
"""
import time
import requests
from flask import current_app

from utils.security import log_api_usage
from utils.validators import validate_hash, validate_ip, validate_domain


class VirusTotalAPI:
    """VirusTotal API v3 wrapper with security features"""

    BASE_URL = "https://www.virustotal.com/api/v3"
    TIMEOUT = 30

    def __init__(self, api_key=None):
        """Initialize with API key from config or parameter"""
        self.api_key = api_key or current_app.config.get('VIRUSTOTAL_API_KEY', '')
        self.headers = {
            'x-apikey': self.api_key,
            'Accept': 'application/json',
            'User-Agent': 'ScanSphareG/1.0'
        }

    def _make_request(self, endpoint, method='GET', params=None):
        """
        Make a secure API request

        Args:
            endpoint: API endpoint path
            method: HTTP method
            params: Query parameters

        Returns:
            (success, data, error_message)
        """
        if not self.api_key:
            return False, None, "VirusTotal API key not configured"

        url = f"{self.BASE_URL}/{endpoint}"
        start_time = time.time()

        try:
            if method == 'GET':
                response = requests.get(
                    url,
                    headers=self.headers,
                    params=params,
                    timeout=self.TIMEOUT
                )
            else:
                response = requests.post(
                    url,
                    headers=self.headers,
                    json=params,
                    timeout=self.TIMEOUT
                )

            response_time = int((time.time() - start_time) * 1000)

            log_api_usage(
                api_name='virustotal',
                endpoint=endpoint,
                request_type=method,
                request_data=str(params)[:500] if params else None,
                response_code=response.status_code,
                response_time_ms=response_time
            )

            if response.status_code == 200:
                return True, response.json(), None
            elif response.status_code == 404:
                return False, None, "Resource not found in VirusTotal database"
            elif response.status_code == 429:
                return False, None, "API rate limit exceeded. Please try again later."
            elif response.status_code == 401:
                return False, None, "Invalid API key"
            elif response.status_code == 403:
                return False, None, "API access forbidden"
            else:
                return False, None, f"API error: {response.status_code}"

        except requests.exceptions.Timeout:
            log_api_usage(
                api_name='virustotal',
                endpoint=endpoint,
                request_type=method,
                error_message='Request timeout'
            )
            return False, None, "Request timed out. Please try again."

        except requests.exceptions.ConnectionError:
            log_api_usage(
                api_name='virustotal',
                endpoint=endpoint,
                request_type=method,
                error_message='Connection error'
            )
            return False, None, "Connection error. Please check your internet connection."

        except Exception as e:
            log_api_usage(
                api_name='virustotal',
                endpoint=endpoint,
                request_type=method,
                error_message=str(e)[:500]
            )
            return False, None, "An unexpected error occurred"

    def scan_hash(self, file_hash):
        """
        Look up a file hash in VirusTotal

        Args:
            file_hash: MD5, SHA1, or SHA256 hash

        Returns:
            (success, scan_result, error_message)
        """
        is_valid, hash_type, error = validate_hash(file_hash)
        if not is_valid:
            return False, None, error

        file_hash = file_hash.strip().lower()
        success, data, error = self._make_request(f"files/{file_hash}")

        if not success:
            return False, None, error

        return True, self._parse_file_result(data), None

    def scan_ip(self, ip_address):
        """
        Look up an IP address in VirusTotal

        Args:
            ip_address: IPv4 or IPv6 address

        Returns:
            (success, scan_result, error_message)
        """
        is_valid, ip_version, error = validate_ip(ip_address)
        if not is_valid:
            return False, None, error

        ip_address = ip_address.strip()
        success, data, error = self._make_request(f"ip_addresses/{ip_address}")

        if not success:
            return False, None, error

        return True, self._parse_ip_result(data), None

    def scan_domain(self, domain):
        """
        Look up a domain in VirusTotal

        Args:
            domain: Domain name

        Returns:
            (success, scan_result, error_message)
        """
        is_valid, cleaned_domain, error = validate_domain(domain)
        if not is_valid:
            return False, None, error

        success, data, error = self._make_request(f"domains/{cleaned_domain}")

        if not success:
            return False, None, error

        return True, self._parse_domain_result(data), None

    def _parse_file_result(self, data):
        """Parse file scan result into standardized format"""
        attributes = data.get('data', {}).get('attributes', {})
        stats = attributes.get('last_analysis_stats', {})

        malicious = stats.get('malicious', 0)
        suspicious = stats.get('suspicious', 0)
        harmless = stats.get('harmless', 0)
        undetected = stats.get('undetected', 0)
        total = malicious + suspicious + harmless + undetected

        risk_score = self._calculate_risk_score(malicious, suspicious, total)

        return {
            'type': 'file',
            'query': data.get('data', {}).get('id', ''),
            'risk_score': risk_score,
            'stats': {
                'malicious': malicious,
                'suspicious': suspicious,
                'harmless': harmless,
                'undetected': undetected,
                'total': total
            },
            'details': {
                'sha256': attributes.get('sha256', ''),
                'sha1': attributes.get('sha1', ''),
                'md5': attributes.get('md5', ''),
                'file_type': attributes.get('type_description', 'Unknown'),
                'file_size': attributes.get('size', 0),
                'file_name': attributes.get('meaningful_name', ''),
                'first_seen': attributes.get('first_submission_date', 0),
                'last_seen': attributes.get('last_submission_date', 0),
                'times_submitted': attributes.get('times_submitted', 0)
            },
            'engines': self._extract_engine_results(attributes.get('last_analysis_results', {}))
        }

    def _parse_ip_result(self, data):
        """Parse IP scan result into standardized format"""
        attributes = data.get('data', {}).get('attributes', {})
        stats = attributes.get('last_analysis_stats', {})

        malicious = stats.get('malicious', 0)
        suspicious = stats.get('suspicious', 0)
        harmless = stats.get('harmless', 0)
        undetected = stats.get('undetected', 0)
        total = malicious + suspicious + harmless + undetected

        risk_score = self._calculate_risk_score(malicious, suspicious, total)

        return {
            'type': 'ip',
            'query': data.get('data', {}).get('id', ''),
            'risk_score': risk_score,
            'stats': {
                'malicious': malicious,
                'suspicious': suspicious,
                'harmless': harmless,
                'undetected': undetected,
                'total': total
            },
            'details': {
                'asn': attributes.get('asn', 0),
                'as_owner': attributes.get('as_owner', ''),
                'country': attributes.get('country', ''),
                'continent': attributes.get('continent', ''),
                'reputation': attributes.get('reputation', 0),
                'last_analysis_date': attributes.get('last_analysis_date', 0)
            },
            'engines': self._extract_engine_results(attributes.get('last_analysis_results', {}))
        }

    def _parse_domain_result(self, data):
        """Parse domain scan result into standardized format"""
        attributes = data.get('data', {}).get('attributes', {})
        stats = attributes.get('last_analysis_stats', {})

        malicious = stats.get('malicious', 0)
        suspicious = stats.get('suspicious', 0)
        harmless = stats.get('harmless', 0)
        undetected = stats.get('undetected', 0)
        total = malicious + suspicious + harmless + undetected

        risk_score = self._calculate_risk_score(malicious, suspicious, total)

        return {
            'type': 'domain',
            'query': data.get('data', {}).get('id', ''),
            'risk_score': risk_score,
            'stats': {
                'malicious': malicious,
                'suspicious': suspicious,
                'harmless': harmless,
                'undetected': undetected,
                'total': total
            },
            'details': {
                'registrar': attributes.get('registrar', ''),
                'creation_date': attributes.get('creation_date', 0),
                'last_update_date': attributes.get('last_update_date', 0),
                'reputation': attributes.get('reputation', 0),
                'categories': attributes.get('categories', {}),
                'last_analysis_date': attributes.get('last_analysis_date', 0)
            },
            'engines': self._extract_engine_results(attributes.get('last_analysis_results', {}))
        }

    def _calculate_risk_score(self, malicious, suspicious, total):
        """
        Calculate risk score (0-100) based on detection stats

        Args:
            malicious: Count of malicious detections
            suspicious: Count of suspicious detections
            total: Total number of engines

        Returns:
            Risk score 0-100
        """
        if total == 0:
            return 0

        malicious_weight = (malicious / total) * 100
        suspicious_weight = (suspicious / total) * 50

        score = malicious_weight + suspicious_weight
        return min(100, int(score))

    def _extract_engine_results(self, results, limit=20):
        """Extract relevant engine results for display"""
        engines = []

        malicious_engines = [
            {'engine': name, 'result': data.get('result', ''), 'category': 'malicious'}
            for name, data in results.items()
            if data.get('category') == 'malicious'
        ]

        suspicious_engines = [
            {'engine': name, 'result': data.get('result', ''), 'category': 'suspicious'}
            for name, data in results.items()
            if data.get('category') == 'suspicious'
        ]

        engines.extend(malicious_engines[:limit])
        engines.extend(suspicious_engines[:limit - len(engines)])

        return engines
