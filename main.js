const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');
const nodemailer = require('nodemailer');
const OTPAuth = require('otpauth');
const rateLimit = require('express-rate-limit');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 8080;

// ==========================================
// 1. MIDDLEWARE CONFIGURATION
// ==========================================
app.use(cors({ origin: 'http://localhost:3000', credentials: true })); 
app.use(express.json());
app.use(cookieParser()); 

// Global IP-Based Rate Limiter for Login (Max 5 requests per 15 minutes)
const loginRateLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, 
  max: 5, 
  message: { 
    success: false, 
    message: "Too many login attempts from this IP. Please try again after 15 minutes." 
  }
});

// ==========================================
// 2. DATABASE CONNECTION & SCHEMA
// ==========================================
mongoose.connect(process.env.MONGO_URI)
  .then(() => console.log("MongoDB secure connection established successfully!"))
  .catch((err) => console.error("Database connection failed:", err));

const secureUserSchema = new mongoose.Schema({
  email: { type: String, required: true, unique: true },
  password: { type: String, required: true },
  otpSecret: { type: String },
  failedAttempts: { type: Number, default: 0 }, // Tracks failed password entry
  lockUntil: { type: Date } // Timestamp when account lock expires
});

const User = mongoose.model('UltimateSecureUser', secureUserSchema);

// ==========================================
// 3. NODEMAILER TRANSPORTER SETUP
// ==========================================
const transporter = nodemailer.createTransport({
  host: 'smtp.ethereal.email',
  port: 587,
  secure: false, 
  auth: {
    user: process.env.EMAIL_USER,
    pass: process.env.EMAIL_PASS
  }
});

// ==========================================
// 4. AUTHENTICATION MIDDLEWARE (COOKIE-BASED)
// ==========================================
const authorizeUser = (req, res, next) => {
  const token = req.cookies.authToken;

  if (!token) {
    return res.status(401).json({ success: false, message: "Access Denied: Session Token Missing" });
  }

  try {
    const verified = jwt.verify(token, process.env.JWT_SECRET);
    req.user = verified;
    next();
  } catch (error) {
    res.status(403).json({ success: false, message: "Authentication Failed: Token Expired or Tampered" });
  }
};

// ==========================================
// 5. API ENDPOINTS (ROUTES)
// ==========================================

// ROUTE 1: User Registration
app.post('/api/auth/register', async (req, res) => {
  try {
    const { email, password } = req.body;

    const existingUser = await User.findOne({ email });
    if (existingUser) return res.status(400).json({ success: false, message: "Email already registered" });
    
    const salt = await bcrypt.genSalt(10);
    const hashedPassword = await bcrypt.hash(password, salt);

    const newUser = new User({ email, password: hashedPassword });
    await newUser.save();

    res.status(201).json({ success: true, message: "User account secured and created successfully!" });
  } catch (error) {
    res.status(500).json({ success: false, message: error.message });
  }
});

// ROUTE 2: Login Step 1 - Password Auth + Brute Force Prevention + TOTP Dispatch
app.post('/api/auth/login-step1', loginRateLimiter, async (req, res) => {
  try {
    const { email, password } = req.body;

    const user = await User.findOne({ email });
    if (!user) {
      return res.status(400).json({ success: false, message: "Invalid access credentials" });
    }

    // A. Check if the account is currently locked
    if (user.lockUntil && user.lockUntil > Date.now()) {
      const remainingTime = Math.ceil((user.lockUntil - Date.now()) / 1000);
      return res.status(403).json({ 
        success: false, 
        message: `Account is temporarily locked due to multiple failures. Try again after ${remainingTime} seconds.` 
      });
    }

    // B. Verify Password
    const isPasswordValid = await bcrypt.compare(password, user.password);
    
    if (!isPasswordValid) {
      user.failedAttempts += 1;
      
      // If failed 3 times, lock the account for 2 minutes
      if (user.failedAttempts >= 3) {
        user.lockUntil = Date.now() + 2 * 60 * 1000; 
        user.failedAttempts = 0; // Reset counter for next cycle
        await user.save();
        return res.status(403).json({ 
          success: false, 
          message: "Account locked for 2 minutes due to 3 consecutive failed password attempts." 
        });
      }
      
      await user.save();
      return res.status(400).json({ success: false, message: "Invalid access credentials" });
    }

    // C. Password is correct -> Reset failure tracking fields
    user.failedAttempts = 0;
    user.lockUntil = undefined;

    // D. Generate or retrieve 2FA Secret Key
    if (!user.otpSecret) {
      user.otpSecret = new OTPAuth.Secret({ size: 20 }).base32;
    }
    await user.save();

    // E. Setup TOTP Engine (Period increased to 300 seconds / 5 mins for relaxed manual testing)
    let totp = new OTPAuth.TOTP({
      issuer: "MernMfaApp",
      label: user.email,
      algorithm: "SHA1",
      digits: 6,
      period: 300, 
      secret: user.otpSecret
    });

    const generatedOTP = totp.generate();

    // F. Live Dispatch: Mail transmission via Nodemailer
    const mailOptions = {
      from: '"MERN Absolute Security" <security@mernmfa.com>',
      to: user.email,
      subject: "Your Two-Factor Authentication (2FA) Security Code",
      text: `Your 6-digit verification code is: ${generatedOTP}. It will expire in 5 minutes.`
    };

    await transporter.sendMail(mailOptions);

    res.status(200).json({ 
      success: true, 
      message: "Step 1 complete: Password authenticated. OTP code transmitted to Ethereal Inbox.",
      email: user.email 
    });

  } catch (error) {
    res.status(500).json({ success: false, message: error.message });
  }
});

// ROUTE 3: Login Step 2 - OTP Token Verification + HttpOnly Cookie Issuance
app.post('/api/auth/login-step2', async (req, res) => {
  try {
    const { email, otpCode } = req.body;

    const user = await User.findOne({ email });
    if (!user) return res.status(400).json({ success: false, message: "User session reference invalid" });

    // Build matching TOTP instance for validation
    let totp = new OTPAuth.TOTP({
      issuer: "MernMfaApp",
      label: user.email,
      algorithm: "SHA1",
      digits: 6,
      period: 300, 
      secret: user.otpSecret
    });

    // Validate token with 1-period buffer window
    let delta = totp.validate({ token: otpCode, window: 1 });

    if (delta === null) {
      return res.status(400).json({ success: false, message: "Security validation failed: Invalid or expired OTP" });
    }

    // Session Authorization: Sign compact JWT
    const sessionToken = jwt.sign({ userId: user._id }, process.env.JWT_SECRET, { expiresIn: '1h' });

    // Mount JWT inside an immutable HttpOnly Cookie container
    res.cookie('authToken', sessionToken, {
      httpOnly: true,  
      secure: false, // Set to true if utilizing HTTPS in production Environment
      maxAge: 3600000 // 1 Hour lifespan 
    });

    res.status(200).json({ 
      success: true, 
      message: "Multi-factor authentication successful! Secure HttpOnly cookie initialized." 
    });

  } catch (error) {
    res.status(500).json({ success: false, message: error.message });
  }
});

// ROUTE 4: Protected Resource
app.get('/api/auth/dashboard', authorizeUser, (req, res) => {
  res.status(200).json({
    success: true,
    message: "Authorized Access: Welcome to the encrypted administration dashboard!",
    authenticatedUserId: req.user.userId
  });
});

// Server Initialization
app.listen(PORT, () => {
  console.log(`Ultimate Secure Server is running smoothly on port ${PORT}`);
});