
import ipaddress


class IPChecker:

    def analyze_ip(self, ip):

        ip = str(ip).strip()

        # Check 1: Empty input
        if not ip:
            return {
                "valid": False,
                "message": "IP address cannot be empty."
            }

        # Check 2: Validate IP address
        try:
            address = ipaddress.ip_address(ip)

        except ValueError:
            return {
                "valid": False,
                "message": "Invalid IP address format."
            }

        # Check 3: IP version
        ip_version = f"IPv{address.version}"

        # Check 4: IP classification
        if address.is_loopback:
            ip_type = "Loopback IP"

        elif address.is_private:
            ip_type = "Private IP"

        elif address.is_global:
            ip_type = "Public IP"

        else:
            ip_type = "Reserved / Special-purpose IP"

        # Check 5: Additional IP information
        result = {
            "valid": True,
            "ip_address": str(address),
            "ip_version": ip_version,
            "ip_type": ip_type,
            "is_private": address.is_private,
            "is_global": address.is_global,
            "is_loopback": address.is_loopback,
            "is_reserved": address.is_reserved
        }

        return result
