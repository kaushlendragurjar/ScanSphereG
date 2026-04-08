"""
Input validators for ScanSphareG
Validates hashes, IPs, and domains before API calls
"""
import re
import ipaddress
from urllib.parse import urlparse


def validate_hash(hash_value):
    """
    Validate file hash format (MD5, SHA1, SHA256)

    Args:
        hash_value: Hash string to validate

    Returns:
        (is_valid, hash_type, error_message)
    """
    if not hash_value:
        return False, None, "Hash value is required"

    hash_value = hash_value.strip().lower()

    md5_pattern = re.compile(r'^[a-f0-9]{32}$')
    sha1_pattern = re.compile(r'^[a-f0-9]{40}$')
    sha256_pattern = re.compile(r'^[a-f0-9]{64}$')

    if md5_pattern.match(hash_value):
        return True, 'md5', None
    elif sha1_pattern.match(hash_value):
        return True, 'sha1', None
    elif sha256_pattern.match(hash_value):
        return True, 'sha256', None
    else:
        return False, None, "Invalid hash format. Provide MD5 (32 chars), SHA1 (40 chars), or SHA256 (64 chars)"


def validate_ip(ip_value):
    """
    Validate IP address format (IPv4 or IPv6)

    Args:
        ip_value: IP address string to validate

    Returns:
        (is_valid, ip_version, error_message)
    """
    if not ip_value:
        return False, None, "IP address is required"

    ip_value = ip_value.strip()

    try:
        ip_obj = ipaddress.ip_address(ip_value)

        if ip_obj.is_private:
            return False, None, "Private IP addresses cannot be scanned"
        if ip_obj.is_loopback:
            return False, None, "Loopback addresses cannot be scanned"
        if ip_obj.is_multicast:
            return False, None, "Multicast addresses cannot be scanned"
        if ip_obj.is_reserved:
            return False, None, "Reserved addresses cannot be scanned"
        if ip_obj.is_link_local:
            return False, None, "Link-local addresses cannot be scanned"

        version = 4 if isinstance(ip_obj, ipaddress.IPv4Address) else 6
        return True, version, None

    except ValueError:
        return False, None, "Invalid IP address format"


def validate_domain(domain_value):
    """
    Validate domain name format

    Args:
        domain_value: Domain string to validate

    Returns:
        (is_valid, cleaned_domain, error_message)
    """
    if not domain_value:
        return False, None, "Domain is required"

    domain_value = domain_value.strip().lower()

    if domain_value.startswith(('http://', 'https://')):
        try:
            parsed = urlparse(domain_value)
            domain_value = parsed.netloc or parsed.path
        except Exception:
            return False, None, "Invalid URL format"

    domain_value = domain_value.split('/')[0]
    domain_value = domain_value.split(':')[0]

    domain_pattern = re.compile(
        r'^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$'
    )

    if not domain_pattern.match(domain_value):
        return False, None, "Invalid domain format"

    if len(domain_value) > 253:
        return False, None, "Domain name too long"

    blocked_domains = ['localhost', 'localhost.localdomain', '127.0.0.1', '0.0.0.0']
    if domain_value in blocked_domains:
        return False, None, "This domain cannot be scanned"

    return True, domain_value, None


def get_scan_type_label(scan_type):
    """Get human-readable label for scan type"""
    labels = {
        'hash': 'File Hash',
        'ip': 'IP Address',
        'domain': 'Domain'
    }
    return labels.get(scan_type, scan_type)


def sanitize_query_value(value, scan_type):
    """
    Sanitize and normalize query value based on scan type

    Args:
        value: Raw input value
        scan_type: Type of scan

    Returns:
        Sanitized value
    """
    if not value:
        return None

    value = str(value).strip()

    if scan_type == 'hash':
        return value.lower()
    elif scan_type == 'ip':
        return value
    elif scan_type == 'domain':
        value = value.lower()
        if value.startswith(('http://', 'https://')):
            parsed = urlparse(value)
            value = parsed.netloc or parsed.path
        return value.split('/')[0].split(':')[0]

    return value
