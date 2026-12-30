
# SentinelAuth
### Intelligent Login Security & Threat Detection Platform

![Python](https://img.shields.io/badge/Python-3.14-blue)
![FastAPI](https://img.shields.io/badge/FastAPI-Backend-green)
![React](https://img.shields.io/badge/React-Frontend-blue)
![Security](https://img.shields.io/badge/Application-Security-red)
![Tests](https://img.shields.io/badge/Security_Tests-13_Passed-success)

SentinelAuth is a full-stack application security project designed to protect user authentication systems through secure password storage, multi-factor authentication, JWT-based access control, brute-force protection, and security event monitoring.

## Features

- Argon2 password hashing
- JWT authentication and token expiration
- Time-based One-Time Password (TOTP) multi-factor authentication
- Separate MFA challenge and access tokens
- Persistent brute-force detection
- Automatic 15-minute login lockout
- Security event logging
- Risk scoring and threat monitoring dashboard
- Protected API endpoints
- Automated security testing
- JSON and Markdown audit report generation

## Technology Stack

### Backend
- Python
- FastAPI
- SQLite
- Argon2
- PyJWT
- PyOTP

### Frontend
- React
- Vite
- JavaScript
- Recharts
- Lucide React

### Testing
- Pytest
- FastAPI TestClient
- HTTPX

## Architecture

```text
             User
              |
              v
       React Frontend
              |
              v
        FastAPI Backend
              |
      Authentication Layer
              |
    +---------+---------+
    |         |         |
    v         v         v
   JWT       MFA     Argon2
    |         |         |
    +---------+---------+
              |
              v
       Security Engine
              |
    +---------+---------+
    |         |         |
    v         v         v
  SQLite   Lockout   Event Logs
              |
              v
      Security Dashboard
```

## Authentication Workflow

1. User submits username and password.
2. Backend verifies the password using Argon2.
3. Failed attempts are tracked for brute-force detection.
4. Excessive failures trigger a temporary login lockout.
5. Successful password authentication generates an MFA challenge when MFA is enabled.
6. User verifies a TOTP code.
7. Backend issues a time-limited JWT access token.
8. Protected endpoints validate the token before returning data.

## Security API Endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/register` | Register account |
| POST | `/login` | Authenticate credentials |
| POST | `/mfa/setup` | Configure MFA |
| POST | `/mfa/activate` | Activate MFA |
| POST | `/login/mfa` | Verify MFA |
| GET | `/dashboard` | Security metrics |
| GET | `/events` | Security event records |
| GET | `/health` | Health check |

## Project Structure

```text
SentinelAuth/
├── backend/
│   ├── main.py
│   ├── test_security.py
│   ├── sentinelauth.db
│   ├── venv/
│   └── requirements.txt
├── frontend/
│   ├── src/
│   ├── public/
│   ├── package.json
│   └── vite.config.js
├── reports/
│   ├── security_audit.json
│   └── security_audit.md
├── generate_report.py
└── README.md
```

## Installation

### 1. Clone the Repository

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
cd SentinelAuth
```

### 2. Setup Backend

```bash
cd backend
python3 -m venv venv
source venv/bin/activate
pip install fastapi uvicorn argon2-cffi pyjwt pyotp pytest httpx
```

### 3. Start Backend

```bash
uvicorn main:app --reload
```

Backend API:

http://localhost:8000

Swagger Documentation:

http://localhost:8000/docs

### 4. Start Frontend

Open a new Terminal:

```bash
cd SentinelAuth/frontend
npm install
npm run dev
```

Frontend:

http://localhost:5173

## Automated Security Testing

Run the tests:

```bash
cd SentinelAuth/backend
source venv/bin/activate
pytest -v test_security.py
```

Generate a security audit:

```bash
cd SentinelAuth
python generate_report.py
```

## Security Test Results

Latest automated test run:

- Total Tests: 13
- Passed: 13
- Failed: 0
- Errors: 0
- Audit Status: PASS

Audit reports are available in the `reports/` directory.

## Future Improvements

- Refresh token rotation
- Email-based security alerts
- IP reputation analysis
- Rate limiting middleware
- Risk-based adaptive authentication
- Docker deployment
- CI/CD security testing
- Cloud deployment

## Disclaimer

SentinelAuth is an educational and portfolio application security project. It is not independently audited or certified for production use.

## Author

**Vasanth Kumar B**

Information Technology | Application Security | AI & Cybersecurity

---

Built to explore intelligent authentication security and threat detection.
