import express from 'express';
import User from '../../models/User.js';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import {
    issueEmailOtp,
    verifyEmailOtpCode,
    normalizeEmail,
    isValidEmail,
} from '../../utils/emailOtpService.js';

const router = express.Router();

const generateToken = (res, userId) => {
    const token = jwt.sign({ id: userId }, process.env.JWT_SECRET || 'secret', { expiresIn: '7d' });
    res.cookie('jwt', token, {
        httpOnly: true,
        secure: process.env.NODE_ENV === 'production',
        sameSite: 'lax',
        maxAge: 7 * 24 * 60 * 60 * 1000
    });
};

// Register User (requires verified Email OTP)
router.post('/register', async (req, res) => {
    const name = String(req.body.name || '').trim();
    const normalizedEmail = normalizeEmail(req.body.email);
    const mobile = String(req.body.mobile || '').replace(/\D/g, '').replace(/^91(?=\d{10}$)/, '');
    const password = String(req.body.password || '');
    const otp = String(req.body.otp || '').trim();

    if (!name || !isValidEmail(normalizedEmail) || !/^[6-9]\d{9}$/.test(mobile) || password.length < 6) {
        return res.status(400).json({
            success: false,
            message: 'Valid name, email, 10-digit mobile number, and password (min 6 chars) are required.',
        });
    }

    if (!/^\d{6}$/.test(otp)) {
        return res.status(400).json({
            success: false,
            message: 'A 6-digit email verification code is required.',
        });
    }

    try {
        const existingUser = await User.findOne({ $or: [{ email: normalizedEmail }, { mobile }] }).select('_id').lean();
        if (existingUser) {
            return res.status(409).json({ success: false, message: 'Email or mobile number is already registered.' });
        }

        await verifyEmailOtpCode({ email: normalizedEmail, otp, purpose: 'signup' });

        const hashedPassword = await bcrypt.hash(password, 10);
        const user = new User({
            name,
            email: normalizedEmail,
            password: hashedPassword,
            mobile,
            role: 'user',
            isEmailVerified: true,
        });

        await user.save();
        generateToken(res, user._id);

        res.status(201).json({
            success: true,
            message: 'User registered and email verified successfully.',
            user: { _id: user._id, name: user.name, email: user.email, isEmailVerified: true }
        });
    } catch (error) {
        console.error('API Register error:', error.message);
        res.status(error.status || 400).json({
            success: false,
            message: error.message || 'Server error during registration',
        });
    }
});

// Login User (Password)
router.post('/login', async (req, res) => {
    const normalizedEmail = normalizeEmail(req.body.email);
    const password = String(req.body.password || '');

    if (!isValidEmail(normalizedEmail) || !password) {
        return res.status(400).json({ success: false, message: 'Email and password are required.' });
    }

    try {
        const user = await User.findOne({ email: normalizedEmail }).lean();

        if (user && (await bcrypt.compare(password, user.password))) {
            generateToken(res, user._id);
            res.json({
                success: true,
                message: 'Login successful',
                user: { _id: user._id, name: user.name, email: user.email, isEmailVerified: user.isEmailVerified }
            });
        } else {
            res.status(401).json({ success: false, message: 'Invalid email or password.' });
        }
    } catch (error) {
        console.error('API Login error:', error.message);
        res.status(500).json({ success: false, message: 'Server error during login.' });
    }
});

// Send Email OTP
router.post('/send-otp', async (req, res) => {
    const normalizedEmail = normalizeEmail(req.body.email);
    const purpose = req.body.purpose === 'signup' ? 'signup' : 'login';

    if (!isValidEmail(normalizedEmail)) {
        return res.status(400).json({ success: false, message: 'Please enter a valid email address.' });
    }

    try {
        let name = String(req.body.name || '').trim();
        if (purpose === 'login') {
            const existing = await User.findOne({ email: normalizedEmail }).select('name').lean();
            if (!existing) {
                return res.status(404).json({ success: false, message: 'No account found for this email. Please sign up first.' });
            }
            name = existing.name;
        } else {
            const existing = await User.findOne({ email: normalizedEmail }).select('_id').lean();
            if (existing) {
                return res.status(409).json({ success: false, message: 'Email is already registered.' });
            }
        }

        const result = await issueEmailOtp({ email: normalizedEmail, name, purpose });
        res.json(result);
    } catch (error) {
        console.error('API Send Email OTP error:', error.message);
        res.status(error.status || 400).json({ success: false, message: error.message });
    }
});

// Verify Email OTP + Login
router.post('/verify-otp', async (req, res) => {
    const { email, otp } = req.body;

    if (!email || !otp) {
        return res.status(400).json({ success: false, message: 'Email address and 6-digit OTP are required.' });
    }

    try {
        const { email: normalizedEmail } = await verifyEmailOtpCode({ email, otp, purpose: 'login' });

        const user = await User.findOne({ email: normalizedEmail });
        if (!user) {
            return res.status(404).json({ success: false, message: 'User not found. Please sign up first.' });
        }

        if (!user.isEmailVerified) {
            user.isEmailVerified = true;
            await user.save();
        }

        generateToken(res, user._id);
        res.json({
            success: true,
            message: 'Email verified successfully.',
            user: { _id: user._id, name: user.name, email: user.email, isEmailVerified: true }
        });
    } catch (error) {
        console.error('Email OTP verification error in authRoutes:', error.message);
        res.status(error.status || 400).json({ success: false, message: error.message || 'OTP verification failed.' });
    }
});

export default router;
