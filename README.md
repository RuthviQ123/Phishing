Secure Email Gateway Phishing Prevention
Secure Email Gateway (SEG) is a full-stack cybersecurity solution that allows individuals and organizations to automatically sanitize their inboxes. The SEG helps to intuitively and instantly automate threat detection, handling logistics like quarantine and reporting. Our solution provides the capability of deep analysis (headers, attachments, URLs), as well as a persistent dashboard for historical review. It boasts a suite of 5-layer heuristic detection rules and customizes protection using smart whitelisting to match your trusted network.

This is the full source code of the solution, featuring a Python Flask backend and a responsive HTML/JS frontend.

⏩ Quick Links
📖 What is included

🚀 Features

🔧 Setup

⚙️ Prerequisites

💻 Technologies

📷 Screenshots

📐 High Level Architecture

⚠️ Disclaimer

❓ What is included:
Our security solution contains three separate modules for threat management. These include the Threat Engine, the Web Dashboard, and the Quarantine Database. Below, the capabilities of all three modules have been listed:

The Threat Engine (Backend): Connects to the live email server via IMAP. It analyzes headers for spoofing, scans attachments for malware signatures, and performs advanced URL domain validation. (Runs on Python 3.x).

The Web Dashboard (Frontend): Allows users to initiate scans, view real-time "High Risk" vs "Low Risk" cards, and download detailed PDF Incident Reports.

The Quarantine Database: A persistent SQLite storage that logs every threat detected, maintaining a history of subject lines, sender details, and threat scores even after the application is closed.

🔥 Features:
5-Layer Heuristic Detection: Scans Keywords, Urgency, Attachments, Spoofing (SPF/DKIM), and URL Mismatches.

Automated Remediation: Automatically moves high-risk emails to the Spam folder.

Inbox Hygiene: Automatically marks safe/low-risk emails as "Read" to clear the queue.

Smart Whitelisting: Prevents false positives by recognizing trusted domains (e.g., Google, YouTube) and distinguishing them from impersonation attacks.

Persistent Logging: Saves all threats to a local quarantine.db database.

PDF Reporting: Generates professional "Incident Reports" with a full breakdown of the threat score.

Mobile Responsive Dashboard: Works on desktop and mobile browsers.

Dark/Light Mode: Includes a theme toggle for better user experience.

🔂 Setup:
As mentioned above, the solution requires a Python environment. To setup the gateway, follow the steps below:

Install Python: Ensure you have Python installed on your machine (Version 3.10 or higher recommended).

Install Dependencies: Go to the project directory and enter the following command:

Bash

pip install -r requirements.txt
Configure Environment: Create a .env file in the root directory and set your credentials (see Prerequisites below).

Run the Application:

Bash

python main.py
Access Dashboard: Open your browser and navigate to http://127.0.0.1:3000.

🖼️ Screenshots:
<img width="1918" height="1028" alt="Screenshot 2025-12-02 145817" src="https://github.com/user-attachments/assets/e5f26513-4210-4238-b486-6e2642984a2e" />

<img width="1919" height="932" alt="image" src="https://github.com/user-attachments/assets/a713b105-8999-4541-8954-e39722e258c6" />


🔧 High Level Architecture:
Input: User clicks "Scan" -> Frontend sends request to Flask.

Fetch: imaplib connects to Gmail (SSL) -> Fetches (NOT SEEN) emails.

Process:

BeautifulSoup strips HTML.

re & urllib extract URLs and Headers.

sqlite3 logs threats.

Action: High Score -> Move to Spam. Low Score -> Mark Read.

Output: JSON results sent to UI -> PDF generated.

ℹ️ Prerequisites:
To run this system, you need to configure the following keys in your .env file.

Required Credentials:

EMAIL_USER: Your Gmail address (e.g., user@gmail.com)

EMAIL_PASS: Your Gmail App Password (Not your login password. Generate this in Google Account > Security > App Passwords).

System Requirements:

Python 3.x

Active Internet Connection (for IMAP connectivity)

🛠️ Technologies:
Backend: Python, Flask, imaplib, email, sqlite3

Frontend: HTML5, CSS3, JavaScript (ES6)

Analysis: BeautifulSoup4, Regex (re), urllib

Reporting: FPDF

⚠️ Disclaimer
This tool is for educational and defensive purposes only. It is designed to help users protect their own inboxes from phishing. The developers are not responsible for any misuse of the code or data loss.
