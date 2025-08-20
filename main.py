import whois
import ssl, socket
from datetime import datetime

# Function to get domain age in days
def get_domain_age(domain):
    try:
        w = whois.whois(domain)
        creation_date = w.creation_date
        if isinstance(creation_date, list):  # Sometimes WHOIS returns multiple dates
            creation_date = creation_date[0]
        age_days = (datetime.now() - creation_date).days
        return age_days
    except Exception as e:
        print(f"[ERROR] WHOIS lookup failed: {e}")
        return None

# Function to check SSL certificate validity
def check_ssl(domain):
    try:
        context = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                return True
    except Exception:
        return False

# Function to check for suspicious keywords in URL
def suspicious_keywords(url):
    keywords = ['login', 'verify', 'update', 'free', 'secure', 'account', 'bank']
    return any(kw in url.lower() for kw in keywords)

def check_url(url):
    domain = url.replace("http://", "").replace("https://", "").split("/")[0]
    results = {}
    score = 0

    # Domain Age
    age = get_domain_age(domain)
    results["domain_age_days"] = age
    if age is not None and age < 180:
        score += 2

    # SSL Validity
    ssl_ok = check_ssl(domain)
    results["ssl_valid"] = ssl_ok
    if not ssl_ok:
        score += 3

    # Keyword presence
    keyword_found = suspicious_keywords(url)
    results["suspicious_keywords"] = keyword_found
    if keyword_found:
        score += 2

    # Final status
    if score <= 2:
        status = "Safe"
    elif score <= 5:
        status = "Suspicious"
    else:
        status = "Likely Phishing"

    results["score"] = score
    results["status"] = status
    return results


# Testing with an example
if __name__ == "__main__":
    url_input = input("Enter a URL to check: ")
    print(check_url(url_input))
