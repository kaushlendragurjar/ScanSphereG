# ScanSphareG – Master AI Prompt File

---


## Step 1 – Project Initialization Prompt

You are a senior cybersecurity engineer and secure software architect.

We are building a production-style secure threat intelligence web application named ScanSphareG.

System details:
- Device: MacBook Air Intel
- OS: macOS
- Backend: Flask (Python)
- Frontend: HTML, CSS, JS
- Database: MySQL
- External APIs: VirusTotal (free API), AbuseIPDB
- Virtual environment required
- Follow MVC architecture
- Apply Secure Software Development Lifecycle (SSDLC)
- Apply Application Security best practices
- Use Cryptography for password hashing (bcrypt)
- Implement login attempt limitation (3 attempts)
- Protect against XSS, CSRF, SQL injection
- Use environment variables for API keys
- Clean folder structure
- Production-ready structure

Instructions:
- Do NOT ask for confirmation.
- Do NOT simplify.
- Generate complete implementation step by step.
- Provide terminal commands and file content clearly.
- Assume everything should be auto-executable.

Start by generating:
1. Project folder creation commands
2. Virtual environment setup
3. Required package installation
4. Initial clean project structure

---

## Step 2 – Core Structure Setup
Now generate:

1. app.py (secure structure)
2. config.py using environment variables
3. .env example file
4. requirements.txt
5. Database connection setup (MySQL secure config)
6. Initialize CSRF protection
7. Setup Flask-Login
8. Add security headers (Content Security Policy)

Follow production-level structure.
Do not ask questions.

---


## Step 3 – Authentication Module

Now generate full authentication module:

1. User model (MySQL table schema)
2. Signup route with:
   - bcrypt hashing
   - username validation
   - email validation
3. Login route with:
   - 3 failed attempts lock
   - account lock logic
4. Logout route
5. CSRF protected forms
6. Protection against SQL injection
7. Secure session management
8. Error handling
9. Flash messaging
10. Secure password policy (minimum length, complexity)

Follow clean MVC structure.
Generate complete code for:
- routes/auth_routes.py
- models/user_model.py
- templates/login.html
- templates/signup.html


---


## STEP 4 – Dashboard + Public Access
Now generate dashboard system:

Requirements:
- Public scan page accessible without login
- Private dashboard with scan history
- Dark theme interface
- Tabs for File, IP, Domain
- Risk score display
- Clean modern UI

Generate:
- routes/scan_routes.py
- templates/index.html
- templates/dashboard.html
- templates/report.html
- static/css/style.css
- static/js/scan.js

Make interface similar to VirusTotal style.
Secure against XSS.

---


## STEP 5 – VirusTotal API Integration

Now integrate VirusTotal API:

Requirements:
- Use API key from environment variable
- Secure HTTP headers
- Validate hash format before sending
- Handle API rate limiting
- Handle API errors
- Store scan history in database

Generate:
- utils/vt_api.py
- hash validation function
- IP validation function
- domain validation function
- secure API call logic
- proper error handling

No simplification.
Production-ready implementation.

---

## STEP 6 – Security Hardening (Subject Integration)
Now apply advanced security hardening:

1. Add CSP headers
2. Add X-Frame-Options
3. Add X-Content-Type-Options
4. Enable CSRF globally
5. Implement rate limiting
6. Log suspicious activity
7. Add activity log table
8. Add password reset token system (secure token)
9. Implement input sanitization
10. Add secure cookie settings

Generate updated app.py and security utilities.
Explain which subject concept is applied in each feature.
Do not ask for confirmation.

---


## STEP 7 – Database Schema (Final Secure Version)
 
Generate complete MySQL schema:

Tables:
- users
- scan_history
- activity_logs
- api_usage_logs

Include:
- indexes
- foreign keys
- constraints
- security best practices

Provide SQL script ready to execute.

---



## Step 8 - Production Deployment (Optional Advanced)

Now prepare ScanSphareG for production deployment:

- Use Gunicorn
- Setup Nginx reverse proxy
- HTTPS configuration concept
- Environment security
- Database hardening
- Logging best practices
- Secure cloud deployment explanation

Provide macOS compatible setup steps.

---


## bonus step 
Refactor the entire project to improve:
- Security
- Modularity
- Readability
- MVC compliance
- Production readiness

Keep same functionality.

---
