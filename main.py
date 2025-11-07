# main.py
from flask import Flask, render_template, request, send_from_directory
import imaplib
import email
from email.header import decode_header
from dotenv import load_dotenv
import os
from fpdf import FPDF
from bs4 import BeautifulSoup
import re
from urllib.parse import urlparse 

# Load .env
load_dotenv()
EMAIL_USER = os.getenv("EMAIL_USER")
EMAIL_PASS = os.getenv("EMAIL_PASS")

# Phishing keywords
with open("phishing.txt", "r") as f:
    phishing_keywords = [line.strip().lower() for line in f.readlines()]

# High-urgency keywords get bonus points
high_urgency_keywords = [
    "urgent", "action required", "immediate attention", "account suspended", 
    "security alert", "password", "login", "verify", "unauthorized access", 
    "compromised", "account locked"
]

app = Flask(__name__)

# Helper function to extract domain from email or URL
def extract_domain(data):
    try:
        if '@' in data:
            # It's an email address (e.g., "Sender <sender@example.com>")
            match = re.search(r'@([\w.-]+)', data)
            if match:
                return match.group(1).lower().replace('www.', '')
        else:
            # It's a URL
            parsed_url = urlparse(data)
            if parsed_url.netloc:
                return parsed_url.netloc.lower().replace('www.', '')
    except Exception as e:
        print(f"Error extracting domain from {data}: {e}")
    return None

def decode_header_field(header_val):
    if not header_val: return ""
    try:
        decoded, encoding = decode_header(header_val)[0]
        return decoded.decode(encoding if encoding else "utf-8") if isinstance(decoded, bytes) else decoded
    except Exception:
        return str(header_val)

def analyze_urls(email_body):
    urls = re.findall(r'https?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+', email_body)
    return urls

def check_emails():
    results = []
    if not EMAIL_USER or not EMAIL_PASS:
        results.append({"subject": "Configuration Error", "body": "EMAIL_USER or EMAIL_PASS not set in .env file.", "matched_keywords": ["Error"], "from": "-", "date": "-", "threat_score": 0, "threat_reasons": []})
        return results
        
    try:
        mail = imaplib.IMAP4_SSL("imap.gmail.com")
        mail.login(EMAIL_USER, EMAIL_PASS)
        mail.select("inbox")
        status, messages = mail.search(None, '(NOT SEEN)')
        
        email_ids = messages[0].split()
        if not email_ids:
            mail.logout()
            return [{"subject": "Scan Complete: No Unread Emails Found", "body": "There were no new or unread emails to scan.", "matched_keywords": ["-"], "from": "-", "date": "-", "threat_score": 0, "threat_reasons": ["No unread emails."]}]

        for num in email_ids:
            threat_score = 0
            threat_reasons = []
            matched_keywords = []

            status, data = mail.fetch(num, "(RFC822)")
            msg = email.message_from_bytes(data[0][1])
            
            subject = decode_header_field(msg["Subject"])
            from_email = decode_header_field(msg.get("From"))
            sender_domain = extract_domain(from_email)

            email_body = ""
            if msg.is_multipart():
                for part in msg.walk():
                    if part.get_content_type() in ["text/plain", "text/html"] and "attachment" not in str(part.get("Content-Disposition")):
                        payload = part.get_payload(decode=True)
                        if payload:
                            charset = part.get_content_charset() or 'utf-8'
                            try:
                                text = payload.decode(charset, 'ignore')
                                if part.get_content_type() == "text/html":
                                    soup = BeautifulSoup(text, "html.parser")
                                    email_body += soup.get_text(separator=' ', strip=True)
                                else:
                                    email_body += text
                            except Exception:
                                continue
            else:
                payload = msg.get_payload(decode=True)
                if payload:
                    charset = msg.get_content_charset() or 'utf-8'
                    email_body = payload.decode(charset, 'ignore')
            
            email_body_lower = email_body.lower()
            subject_lower = subject.lower()

            for keyword in phishing_keywords:
                if keyword in subject_lower or keyword in email_body_lower:
                    if keyword not in matched_keywords: 
                        matched_keywords.append(keyword)
                        threat_score += 1 
                        # This line is fixed to make the report clearer
                        threat_reasons.append(f"Keyword found: '{keyword}' (+1 point)")
                        
                        if keyword in high_urgency_keywords:
                            threat_score += 3
                            threat_reasons.append(f"High-urgency keyword: '{keyword}' (+3 points)")

            analyzed_urls = analyze_urls(email_body)
            unique_urls = list(set(analyzed_urls))

            if unique_urls: 
                for url in unique_urls: 
                    threat_score += 2
                    threat_reasons.append(f"Link found in body (+2 points)")
                    
                    if re.match(r'https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url):
                        threat_score += 10
                        threat_reasons.append(f"Link is a raw IP address (+10 points)")
                    
                    link_domain = extract_domain(url)
                    if sender_domain and link_domain and link_domain != sender_domain:
                        threat_score += 15
                        threat_reasons.append(f"Domain Mismatch: Sender is '{sender_domain}' but link is '{link_domain}' (+15 points)")

            if threat_score > 0 or analyzed_urls:
                results.append({
                    "subject": subject,
                    "date": msg["Date"] or "-",
                    "from": from_email,
                    "matched_keywords": matched_keywords if matched_keywords else ["-"],
                    "body": email_body,
                    "analyzed_urls": unique_urls if unique_urls else [], 
                    "threat_score": threat_score,
                    "threat_reasons": threat_reasons
                })

            # --- START: NEW "MOVE TO SPAM" LOGIC ---
            # Set your score threshold for action
            HIGH_RISK_THRESHOLD = 20 

            if threat_score >= HIGH_RISK_THRESHOLD:
                # This email is high risk. Move it to the Spam folder.
                try:
                    # [Gmail]/Spam is the standard name for the Gmail spam folder
                    # Note: IMAP uses 'COPY' then 'STORE' (to delete) to "move"
                    # We'll just copy and flag for deletion.
                    
                    # 1. Copy to Spam folder
                    mail.copy(num, '"[Gmail]/Spam"')
                    print(f"COPIED: Subject '{subject}' (Score: {threat_score}) copied to Spam.")
                    
                    # 2. Mark original for deletion
                    mail.store(num, '+FLAGS', r'(\Deleted)')
                    print(f"MARKED FOR DELETION: Original email '{subject}'.")

                    # Add to the report
                    threat_reasons.append(f"Action: Email moved to [Gmail]/Spam.")

                except Exception as e:
                    print(f"Could not move email: {e}")
            else:
                # This email is safe. Mark it as "Read" (Seen) 
                # so we don't scan it again.
                try:
                    mail.store(num, '+FLAGS', r'(\Seen)')
                    print(f"MARKED AS READ: Subject '{subject}' (Score: {threat_score})")
                except Exception as e:
                    print(f"Could not mark email as read: {e}")
            # --- END: NEW "MOVE TO SPAM" LOGIC ---

        # After the loop, permanently delete the emails we marked
        mail.expunge()
        print("Expunged emails marked for deletion.")

        mail.logout()
    except Exception as e:
        print(f"TERMINAL ERROR: {e}")
        results.append({"subject": "Error During Scan", "body": f"An error occurred: {e}. Check terminal for details.", "matched_keywords": ["Error"], "from": "-", "date": "-", "threat_score": -1, "threat_reasons": [f"Error: {e}"]})

    if not results:
        results.append({"subject": "Scan Complete: No Threats Found", "body": "Scanned all unread emails, but none matched the phishing criteria.", "matched_keywords": ["-"], "from": "-", "date": "-", "threat_score": 0, "threat_reasons": ["No threats found."]})
    
    return results



def generate_pdf(results):
    if not os.path.exists("reports"):
        os.makedirs("reports")
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Arial", size=12)
    pdf.cell(0, 10, "Phishing Scan Report", 1, 1, 'C')
    pdf.ln(10)
    for res in results:
        if res.get('threat_score', 0) > 0:
            pdf.set_font("Arial", 'B', 12)
            pdf.multi_cell(0, 10, f"Subject: {res['subject']}", border=1)
            pdf.set_font("Arial", '', 12)
            
            keywords_str = ", ".join(res.get('matched_keywords', ['-']))
            pdf.multi_cell(0, 10, f"From: {res['from']}\nDate: {res['date']}\nThreat Score: {res['threat_score']}\nKeywords Found: {keywords_str}", border=1)
            
            if res.get('analyzed_urls'):
                pdf.multi_cell(0, 10, "URLs Found:", border=0)
                for url in res['analyzed_urls']:
                    pdf.multi_cell(0, 5, f" - {url}", border=0)
            
            if res.get('threat_reasons'):
                 pdf.multi_cell(0, 10, "Threat Breakdown:", border=0)
                 for reason in res['threat_reasons']:
                    reason_simple = reason.encode('latin-1', 'replace').decode('latin-1')
                    pdf.multi_cell(0, 5, f" - {reason_simple}", border=0)

            pdf.ln(5)
    filename = "report.pdf"
    pdf.output(os.path.join("reports", filename))
    return filename

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/scan", methods=["POST"])
def scan():
    results = check_emails()
    pdf_report = None
    if any(res.get('threat_score', 0) > 0 for res in results):
        pdf_report = generate_pdf(results)
    return render_template("index.html", results=results, pdf_report=pdf_report)

@app.route("/reports/<filename>")
def download_report(filename):
    return send_from_directory("reports", filename, as_attachment=True)

if __name__ == "__main__":
    app.run(debug=True, port=3000)