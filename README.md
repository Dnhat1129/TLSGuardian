# TLS Guardian

**SSL/TLS Security Analysis Platform**

TLS Guardian is a web-based security analysis platform designed to scan HTTPS connections, analyze X.509 digital certificates, and assess TLS security configurations.

The project uses React for the frontend and FastAPI for the backend. It collects information from real TLS connections and provides security assessments with recommendations for improving website security.

## Features

### 1. TLS Scanner

Scan a website's HTTPS connection on port 443 and collect information about its TLS configuration.

- Detect the negotiated TLS version (TLS 1.2 or TLS 1.3).
- Identify the negotiated Cipher Suite.
- Display cipher protocol and encryption strength.
- Retrieve the server IP address.
- Extract basic X.509 certificate information.
- Check certificate verification and validity.
- Inspect HTTP Strict Transport Security (HSTS) headers using HTTPS HEAD and GET requests, including supported same-domain HTTPS redirects.

### 2. Certificate Analyzer

Analyze X.509 digital certificates provided by HTTPS servers.

- Certificate subject and issuer.
- Common Name (CN) and Subject Alternative Names (SAN).
- Certificate serial number and validity period.
- Public key algorithm and key size.
- Digital signature algorithm.
- SHA-256 certificate fingerprint.
- X.509 extensions and key usage information.
- Certificate chain analysis.
- PKI and certificate-related information.

### 3. Security Assessment

Evaluate the security configuration using information collected by TLS Scanner.

The assessment includes:

- TLS protocol version.
- Cipher Suite configuration.
- Certificate verification.
- Certificate validity and expiration.
- Public key strength.
- Certificate signature algorithm.
- HSTS configuration.

The system calculates a security score from 0 to 100 and classifies the result into four levels:

| Score | Security Level |
|---|---|
| 90–100 | Excellent |
| 80–89 | Good |
| 65–79 | Moderate |
| 0–64 | Poor |

It also displays detected issues, warnings, and recommendations.

### 4. PDF Security Report

Generate a printable security assessment report using the browser's built-in print functionality.

The report includes:

- Website and scan information.
- TLS connection details.
- Certificate information.
- Security score and assessment level.
- Detailed security checks.
- Detected risks and recommendations.
- Scoring methodology and assessment limitations.

To export a PDF, open Security Assessment, click **Export PDF**, select **Save as PDF**, and save the report.

## Technology Stack

| Component | Technology |
|---|---|
| Frontend | React 19 |
| Frontend Build Tool | Vite 8 |
| Backend | Python, FastAPI |
| API Server | Uvicorn |
| Certificate Analysis | Python cryptography |
| TLS Communication | Python ssl and socket |
| API Documentation | Swagger UI |
| Styling | CSS |

## Project Structure

```text
TLSGuardian/
│
├── .venv/
│
├── backend/
│   ├── app/
│   │   ├── services/
│   │   │   ├── __init__.py
│   │   │   ├── tls_scanner.py
│   │   │   └── certificate_analyzer.py
│   │   │
│   │   └── main.py
│   │
│   └── requirements.txt
│
├── frontend/
│   ├── src/
│   │   ├── pages/
│   │   │   ├── Certificate.jsx
│   │   │   └── Assessment.jsx
│   │   │
│   │   ├── App.jsx
│   │   ├── App.css
│   │   ├── index.css
│   │   └── main.jsx
│   │
│   └── package.json
│
└── README.md
```

## Requirements

- Windows 10 or Windows 11.
- Python 3.11 or newer.
- Node.js 22 LTS or newer.
- npm.
- Internet connection for scanning public HTTPS websites.

## Installation and Setup

### 1. Clone or open the project

The project is located at:

```powershell
D:\TLSGuardian
```

Open the project using Visual Studio Code:

```powershell
cd D:\TLSGuardian
code .
```

### 2. Set up the Python environment

Open PowerShell in the project directory:

```powershell
cd D:\TLSGuardian

python -m venv .venv
```

Activate the virtual environment:

```powershell
.\.venv\Scripts\Activate.ps1
```

Install backend dependencies:

```powershell
cd backend

python -m pip install --upgrade pip

python -m pip install -r requirements.txt
```

### 3. Install frontend dependencies

Open a second PowerShell terminal:

```powershell
cd D:\TLSGuardian\frontend

npm install
```

## Running the Application

The backend and frontend must run in separate terminal windows.

### Start Backend

In the first PowerShell terminal:

```powershell
cd D:\TLSGuardian

.\.venv\Scripts\Activate.ps1

cd backend

python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Backend URL:

```text
http://127.0.0.1:8000
```

API documentation:

```text
http://127.0.0.1:8000/docs
```

Health endpoint:

```text
http://127.0.0.1:8000/api/health
```

### Start Frontend

In the second PowerShell terminal:

```powershell
cd D:\TLSGuardian\frontend

npm run dev
```

Open the application:

```text
http://localhost:5173
```

## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | `/` | Backend information |
| GET | `/api/health` | Backend health check |
| POST | `/api/tls/scan` | Scan an HTTPS website |
| POST | `/api/certificate/analyze` | Analyze an X.509 certificate |

Example request:

```http
POST /api/tls/scan
Content-Type: application/json
```

Request body:

```json
{
  "domain": "google.com"
}
```

## How to Use

1. Start the backend and frontend.
2. Open TLS Guardian in the browser.
3. Navigate to **TLS Scanner**.
4. Enter a website domain, such as `google.com` or `github.com`.
5. Click **Scan Website**.
6. Navigate to **Certificate Analyzer** to inspect the certificate and its extensions.
7. Navigate to **Security Assessment** to view the security score, risks, and recommendations.
8. Click **Export PDF** to generate a security assessment report.

## Assessment Scope and Limitations

TLS Guardian is a TLS configuration analysis and educational