# 🛡️ Phishing Detector

A simple phishing detection tool that checks whether a website/domain is **Safe**, **Suspicious**, or **Likely Phishing**.  
It also saves all scanned results for history tracking.

---

## 🚀 How It Works
1. Enter a website URL in the app.
2. The tool analyzes the domain for risk factors (length, structure, keywords, etc.).
3. Displays results with visual icons:
   - ✅ Safe  
   - ⚠️ Suspicious  
   - ❌ Likely Phishing  
4. Stores scanned websites in a history table for later review.
5. Shows **phishing awareness tips** after each scan.

---

## 🛠️ Tech Used
- **Python 3.13+**
- **Streamlit** (for interactive UI)
- **Pandas** (for saving/loading scan results)
- **CSV storage** for history

---

## 📸 Example Screenshots
*(Add your own app screenshots here)*

- **Scan Input & Result**  
  ![Result Screenshot](screenshots/result.png)

- **Scan History Table**  
  ![History Screenshot](screenshots/history.png)

---

## 💡 Awareness Tips
- ✅ Always check the domain carefully.  
- ⚠️ Avoid clicking unknown or shortened links.  
- 🔑 Never share passwords or OTPs.  

---

## ▶️ Run the App
```bash
streamlit run app.py
