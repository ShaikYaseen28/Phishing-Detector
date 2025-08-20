import socket
import ssl
import whois
import requests
import re
import pandas as pd
from datetime import datetime
import streamlit as st

HISTORY_FILE = "scan_results.csv"

# --- Helper Functions ---
def get_domain_age(domain):
    try:
        w = whois.whois(domain)
        if w.creation_date:
            creation = w.creation_date[0] if isinstance(w.creation_date, list) else w.creation_date
            age_days = (datetime.now() - creation).days
            return age_days
    except Exception:
        return None
    return None

def check_ssl(domain):
    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=domain) as s:
            s.settimeout(3)
            s.connect((domain, 443))
            return "Valid"
    except Exception:
        return "Invalid"

def check_google_index(domain):
    try:
        response = requests.get(f"https://www.google.com/search?q=site:{domain}", timeout=5, headers={"User-Agent": "Mozilla/5.0"})
        if "did not match any documents" in response.text:
            return "Not Indexed"
        return "Indexed"
    except Exception:
        return "Unknown"

def check_special_chars(url):
    return "Yes" if re.search(r"[@\-]", url) else "No"

def get_ip(domain):
    try:
        return socket.gethostbyname(domain)
    except Exception:
        return None

def final_verdict(age, ssl_status, google_index, special_chars):
    score = 0
    if not age or age < 180:  # < 6 months
        score += 1
    if ssl_status == "Invalid":
        score += 1
    if google_index != "Indexed":
        score += 1
    if special_chars == "Yes":
        score += 1

    if score == 0:
        return "✅ Safe"
    elif score == 1 or score == 2:
        return "⚠️ Suspicious"
    else:
        return "❌ Likely Phishing"

def save_history(data):
    df = pd.DataFrame([data])
    try:
        old = pd.read_csv(HISTORY_FILE)
        df = pd.concat([old, df], ignore_index=True)
    except FileNotFoundError:
        pass
    df.to_csv(HISTORY_FILE, index=False)

def show_history():
    try:
        return pd.read_csv(HISTORY_FILE)
    except FileNotFoundError:
        return pd.DataFrame()

# --- Streamlit UI ---
st.title("🔎 Phishing Detector")

url = st.text_input("Enter the URL or domain to scan:")

if st.button("Scan"):
    if url:
        domain = url.replace("http://", "").replace("https://", "").replace("www.", "").split("/")[0]

        age = get_domain_age(domain)
        ssl_status = check_ssl(domain)
        google_index = check_google_index(domain)
        special_chars = check_special_chars(url)
        ip_address = get_ip(domain)
        verdict = final_verdict(age, ssl_status, google_index, special_chars)

        result = {
            "Timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "URL": url,
            "Final Result": verdict,
            "Domain Age (days)": age if age else "None",
            "SSL Certificate": ssl_status,
            "Google Index": google_index,
            "Special Characters": special_chars,
            "IP Address": ip_address if ip_address else "None"
        }

        # Show current result
        st.subheader("📌 Scan Result")
        for k, v in result.items():
            st.write(f"**{k}:** {v}")

        # Save to history
        save_history(result)

# Show history
st.subheader("📜 Scan History")
history_df = show_history()
if not history_df.empty:
    st.dataframe(history_df)
else:
    st.write("(No previous scans found.)")
