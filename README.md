# Advanced Multi-Factor Authentication (MFA) & Session API

An enterprise-grade Node.js & Express backend API that demonstrates modern web application security workflows. This project integrates multi-layered protection mechanisms, including IP-based rate limiting, consecutive brute-force account locking, time-based two-factor authentication (2FA via Email TOTP), and cryptographically signed stateless sessions managed via HttpOnly cookies.

## 🚀 Key Features

*   **IP-Based Rate Limiting:** Utilizes `express-rate-limit` to throttle high-frequency requests at critical entry-points, protecting the server against distributed denial-of-service (DDoS) attempts.
*   **3-Strike Brute Force Prevention:** Implements a stateful server-side account locking mechanism. Consecutive password validation failures (3 counts) temporarily lock the targeted account record for 2 minutes.
*   **Time-Based One-Time Password (TOTP):** Generates non-persistent, cryptographic 6-digit OTP tokens calculated entirely via timestamp metrics using the `otpauth` standard. No OTP records are stored in the database.
*   **Automated Email Dispatch:** Integrates `nodemailer` to route and transmit verification tokens dynamically using localized SMTP transporters (Ethereal test accounts).
*   **Immutable Tokenized Sessions:** Issues compact, JSON Web Tokens (JWT) bound securely to client environments within an immutable `HttpOnly` cookie wrapper, mitigating cross-site scripting (XSS) data interception risks.

## 🛠️ Tech Stack & Dependencies

*   **Runtime Environment:** Node.js
*   **Backend Framework:** Express.js
*   **Database Object Modeling:** MongoDB via Mongoose ODM
*   **Cryptographic Libraries:** `bcryptjs` (Password Hashing), `jsonwebtoken` (Session Signing)
*   **Security & Utils:** `express-rate-limit`, `otpauth`, `cookie-parser`, `nodemailer`, `dotenv`

---

## 💻 Setup and Installation

### 1. Clone & Initialize
Navigate to your repository directory and install the necessary package distributions:
```bash
npm install

```

### 2. Configure Environment Variables

Create a `.env` file in the root structure of the application and populate the keys as follows:

```env
PORT=8080
MONGO_URI=mongodb+srv://<username>:<password>@cluster.mongodb.net/ultimateAuthDB
JWT_SECRET=your_fallback_cryptographic_signing_key_2026

# Localized Test SMTP Parameters (Ethereal Mail Configuration)
EMAIL_USER=your ethereal.email
EMAIL_PASS=your ethereal.pw

```

### 3. Execution (Development Mode)

Run the application locally monitored by the `nodemon` instance watcher:

```bash
npm run dev

```

---

## 🛰️ API Endpoint Architecture

### 1. Account Creation

* **Route:** `/api/auth/register`
* **Method:** `POST`
* **Payload (JSON):**
```json
{
  "email": "user@example.com",
  "password": "mySecurePassword123"
}

```


* **Description:** Performs duplication checks, hashes plain-text inputs with dynamic salts, and instantiates user documentation parameters inside MongoDB.

### 2. Multi-Factor Authentication Phase 1 (Password Entry)

* **Route:** `/api/auth/login-step1`
* **Method:** `POST`
* **Payload (JSON):**
```json
{
  "email": "user@example.com",
  "password": "mySecurePassword123"
}

```


* **Description:** Validates credentials. Evaluates current user account lock vectors. Triggers the TOTP matrix generation engine and schedules dispatch via Nodemailer to the authenticated mailbox routing index.

### 3. Multi-Factor Authentication Phase 2 (OTP Validation)

* **Route:** `/api/auth/login-step2`
* **Method:** `POST`
* **Payload (JSON):**
```json
{
  "email": "user@example.com",
  "otpCode": "123456"
}

```


* **Description:** Validates incoming user tokens against the cryptographic window. On successful check, encodes claims into a compact signed JWT and appends the payload into the client's storage sandbox environment using an `HttpOnly` response cookie.

### 4. Authenticated Resource (Encrypted Dashboard View)

* **Route:** `/api/auth/dashboard`
* **Method:** `GET`
* **Headers:** Implicit (Handled automatically by Browser/Postman cookie jars)
* **Description:** Protected dashboard architecture route. Employs middleware checking routines to intercept requests, read incoming browser biscuits via `cookie-parser`, and cross-verify JWT validation properties before exposing payload content records.

---

## 🔒 Production Security Checklists Included

1. **Strict Cookie Constraints:** Secure flags are set to protect session parameters from visibility over unencrypted channels (`httpOnly: true`).
2. **Stateless MFA Architecture:** Eliminates DB write operations on OTP verification sweeps, minimizing computational costs per request.
3. **Automated Cooldown Cycles:** Automatically tracking chronological values for account locks using timestamps (`lockUntil > Date.now()`).

```

---

