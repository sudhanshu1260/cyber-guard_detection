
import re
from collections import Counter


class SecurityLogAnalyzer:

    def analyze_logs(self, log_text):

        if not log_text or not log_text.strip():
            return {
                "valid": False,
                "message": "No log data provided."
            }

        lines = [line.strip() for line in log_text.splitlines() if line.strip()]

        failed_logins = 0
        successful_logins = 0
        suspicious_entries = []
        failed_ips = []

        for line in lines:

            lower_line = line.lower()

            # Failed login detection
            if (
                "failed password" in lower_line
                or "login failed" in lower_line
                or "authentication failure" in lower_line
                or "invalid password" in lower_line
            ):
                failed_logins += 1

                match = re.search(
                    r"\bfrom\s+(\d{1,3}(?:\.\d{1,3}){3})\b",
                    line,
                    re.IGNORECASE
                )

                if match:
                    failed_ips.append(match.group(1))

                suspicious_entries.append({
                    "type": "Failed Login",
                    "log": line
                })

            # Successful login detection
            elif (
                "accepted password" in lower_line
                or "login successful" in lower_line
                or "authentication successful" in lower_line
            ):
                successful_logins += 1

        # Count failed attempts from each IP
        ip_counts = Counter(failed_ips)

        repeated_failed_ips = {
            ip: count
            for ip, count in ip_counts.items()
            if count >= 3
        }

        # Risk assessment
        if failed_logins >= 10 or repeated_failed_ips:
            risk_level = "High"
        elif failed_logins >= 3:
            risk_level = "Medium"
        else:
            risk_level = "Low"

        return {
            "valid": True,
            "total_logs": len(lines),
            "failed_logins": failed_logins,
            "successful_logins": successful_logins,
            "repeated_failed_ips": repeated_failed_ips,
            "suspicious_entries": suspicious_entries,
            "risk_level": risk_level
        }
