
import re
import ipaddress
from urllib.parse import urlparse, unquote


class PhishingDetector:

    def __init__(self):

        self.shorteners = [
            "bit.ly",
            "tinyurl.com",
            "t.co",
            "shorturl.at",
            "is.gd",
            "cutt.ly",
            "rb.gy"
        ]

        self.suspicious_keywords = [
            "login",
            "verify",
            "password",
            "account",
            "update",
            "secure",
            "banking",
            "signin",
            "credential",
            "confirm",
            "wallet",
            "payment"
        ]

    def analyze_url(self, url):

        url = str(url).strip()

        if not url:
            return {
                "valid": False,
                "risk_score": 0,
                "risk_level": "Invalid",
                "indicators": ["URL cannot be empty."]
            }

        # Add HTTPS if scheme is missing
        if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
            url = "https://" + url

        try:
            parsed = urlparse(url)
            hostname = parsed.hostname

            if (
                parsed.scheme not in ("http", "https")
                or not hostname
                or any(char.isspace() for char in url)
                or "\\" in url
            ):
                raise ValueError("Invalid URL")

            # Validate port
            _ = parsed.port

        except ValueError:
            return {
                "valid": False,
                "risk_score": 0,
                "risk_level": "Invalid",
                "indicators": ["Invalid URL format."]
            }

        indicators = []
        score = 0

        hostname = hostname.lower().rstrip(".")
        decoded_url = unquote(url).lower()

        # Check 1: HTTP vs HTTPS
        if parsed.scheme == "http":
            indicators.append(
                "URL uses HTTP instead of HTTPS."
            )
            score += 15

        # Check 2: IP Address Detection
        is_ip_address = False

        try:
            ipaddress.ip_address(hostname)
            is_ip_address = True

            indicators.append(
                "URL uses an IP address instead of a domain."
            )
            score += 25

        except ValueError:
            pass

        # Check 3: URL Shortener Detection
        if hostname in self.shorteners:
            indicators.append(
                "URL uses a known URL shortening service."
            )
            score += 20

        # Check 4: Suspicious Keywords
        found_keywords = [
            word for word in self.suspicious_keywords
            if re.search(
                r"\b" + re.escape(word) + r"\b",
                decoded_url
            )
        ]

        if found_keywords:
            indicators.append(
                "Suspicious keywords found: "
                + ", ".join(found_keywords)
            )
            score += min(25, len(found_keywords) * 5)

        # Check 5: URL Length
        if len(url) > 100:
            indicators.append(
                "Unusually long URL."
            )
            score += 10

        # Check 6: Embedded Credentials
        if parsed.username is not None or parsed.password is not None:
            indicators.append(
                "URL contains embedded username or password."
            )
            score += 25

        # Check 7: Multiple Subdomains
        # IP addresses must not be counted as subdomains
        if not is_ip_address and len(hostname.split(".")) > 3:
            indicators.append(
                "URL contains multiple subdomains."
            )
            score += 10

        # Final Risk Score
        score = min(score, 100)

        # Risk Classification
        if score >= 50:
            risk_level = "High"

        elif score >= 25:
            risk_level = "Medium"

        elif score > 0:
            risk_level = "Low"

        else:
            risk_level = "No obvious warning"

        if not indicators:
            indicators.append(
                "No configured suspicious indicators detected."
            )

        return {
            "valid": True,
            "url": url,
            "domain": hostname,
            "risk_score": score,
            "risk_level": risk_level,
            "indicators": indicators
        }
