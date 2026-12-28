import express from 'express';
import User from '../models/User.js';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import { protect, admin } from '../middleware/authMiddleware.js';
import {
    issueEmailOtp,
    verifyEmailOtpCode,
    normalizeEmail,
    isValidEmail,
} from '../utils/emailOtpService.js';

const router = express.Router();

// ── Helpers ────────────────────────────────────────────────────────────────────
const sanitizeUser = (user) => {
    const obj = typeof user.toObject === 'function' ? user.toObject() : { ...user };
    delete obj.password;
    delete obj.emailVerificationToken;
    delete obj.emailVerificationExpires;
    return obj;
};

const normalizeMobile = (mobile) => {
    let m = String(mobile || '').replace(/\D/g, '');
    if (m.startsWith('91') && m.length === 12) m = m.slice(2);
    return m;
};

const isValidIndianMobile = (mobile) => /^[6-9]\d{9}$/.test(normalizeMobile(mobile));

const generateToken = (res, userId) => {
    const token = jwt.sign({ id: userId }, process.env.JWT_SECRET || 'secret', { expiresIn: '7d' });
    res.cookie('jwt', token, {
        httpOnly: true,
        secure: process.env.NODE_ENV === 'production',
        sameSite: 'lax',
        maxAge: 7 * 24 * 60 * 60 * 1000
    });
};

// ─────────────────────────────────────────────────────────────────────────────
// AUTH ROUTES
// ─────────────────────────────────────────────────────────────────────────────

// Check Auth Status
router.get('/check-auth', protect, (req, res) => {
    res.status(200).json({ user: sanitizeUser(req.user), isAuthenticated: true });
});

// Admin-only: List all users (never expose password hashes or tokens)
router.get('/', protect, admin, async (req, res) => {
    try {
        const users = await User.find({})
            .select('-password -emailVerificationToken -emailVerificationExpires')
            .lean();
        res.json({ success: true, count: users.length, users });
    } catch (error) {
        res.status(500).json({ success: false, error: error.message });
    }
});

// ─────────────────────────────────────────────────────────────────────────────
// SEND / RESEND EMAIL OTP (Login & Signup)
// POST /api/users/send-otp
// POST /api/users/resend-otp
// Body: { email, purpose?: 'login' | 'signup', name?, mobile? }
// ─────────────────────────────────────────────────────────────────────────────
const handleSendEmailOtpRequest = async (req, res) => {
    const { email, name, mobile } = req.body;
    const purpose = req.body.purpose === 'signup' ? 'signup' : 'login';
    const normalizedEmail = normalizeEmail(email);

    if (!isValidEmail(normalizedEmail)) {
        return res.status(400).json({
            success: false,
            message: 'Please enter a valid email address.',
        });
    }

    try {
        let recipientName = name ? String(name).trim() : '';

        if (purpose === 'login') {
            const existingUser = await User.findOne({ email: normalizedEmail })
                .select('name email')
                .lean();
            if (!existingUser) {
                return res.status(404).json({
                    success: false,
                    message: 'No account found for this email. Please create an account first.',
                });
            }
            recipientName = existingUser.name;
        } else {
            // Signup: reject duplicates before sending an email OTP
            const existingEmail = await User.findOne({ email: normalizedEmail }).select('_id').lean();
            if (existingEmail) {
                return res.status(409).json({
                    success: false,
                    message: 'This email is already registered. Please log in instead.',
                });
            }

            if (mobile) {
                const cleanMobile = normalizeMobile(mobile);
                if (!isValidIndianMobile(cleanMobile)) {
                    return res.status(400).json({
                        success: false,
                        message: 'Please enter a valid 10-digit Indian mobile number.',
                    });
                }
                const existingMobile = await User.findOne({ mobile: cleanMobile }).select('_id').lean();
                if (existingMobile) {
                    return res.status(409).json({
                        success: false,
                        message: 'This mobile number is already registered.',
                    });
                }
            }
        }

        const result = await issueEmailOtp({
            email: normalizedEmail,
            name: recipientName,
            purpose,
        });

        res.json(result);
    } catch (error) {
        console.error('Send email OTP error:', error.message);
        res.status(error.status || 500).json({
            success: false,
            message: error.message || 'Failed to send verification code.',
        });
    }
};

router.post('/send-otp', handleSendEmailOtpRequest);
router.post('/resend-otp', handleSendEmailOtpRequest);

// ─────────────────────────────────────────────────────────────────────────────
// VERIFY EMAIL OTP + LOGIN
// POST /api/users/verify-otp
// Body: { email, otp }
// ─────────────────────────────────────────────────────────────────────────────
router.post('/verify-otp', async (req, res) => {
    const { email, otp } = req.body;

    if (!email || !otp) {
        return res.status(400).json({
            success: false,
            message: 'Email address and 6-digit verification code are required.',
        });
    }

    try {
        const { email: normalizedEmail } = await verifyEmailOtpCode({
            email,
            otp,
            purpose: 'login',
        });

        const user = await User.findOne({ email: normalizedEmail });
        if (!user) {
            return res.status(404).json({
                success: false,
                message: 'No account found for this email. Please create an account first.',
            });
        }

        if (!user.isEmailVerified) {
            user.isEmailVerified = true;
            user.emailVerificationToken = null;
            user.emailVerificationExpires = null;
            await user.save();
        }

        generateToken(res, user._id);
        res.json({
            success: true,
            user: sanitizeUser(user),
            message: 'Login successful',
        });
    } catch (error) {
        console.error('Verify email OTP login error:', error.message);
        res.status(error.status || 400).json({
            success: false,
            message: error.message || 'Verification failed.',
        });
    }
});

// ─────────────────────────────────────────────────────────────────────────────
// PASSWORD LOGIN
// POST /api/users/login
// Body: { email, password }   (email field also accepts 10-digit mobile)
// ─────────────────────────────────────────────────────────────────────────────
router.post('/login', async (req, res) => {
    const identifier = String(req.body.email || '').trim();
    const password = String(req.body.password || '');

    if (!identifier || !password) {
        return res.status(400).json({
            success: false,
            message: 'Email/mobile and password are required.',
        });
    }

    try {
        const normalizedEmail = normalizeEmail(identifier);
        const normalizedMobile = normalizeMobile(identifier);

        const query = isValidEmail(normalizedEmail)
            ? { email: normalizedEmail }
            : { mobile: normalizedMobile };

        const user = await User.findOne(query).lean();

        if (user && (await bcrypt.compare(password, user.password))) {
            generateToken(res, user._id);
            res.status(200).json({
                success: true,
                user: sanitizeUser(user),
                message: 'Login successful',
            });
        } else {
            res.status(401).json({ success: false, message: 'Invalid email or password.' });
        }
    } catch (error) {
        console.error('Login error:', error.message);
        res.status(500).json({ success: false, message: 'An error occurred during login.' });
    }
});

// ─────────────────────────────────────────────────────────────────────────────
// SIGNUP — with Email OTP verification
// POST /api/users/signup
// Body: { name, email, password, mobile, otp }
// ─────────────────────────────────────────────────────────────────────────────
router.post('/signup', async (req, res) => {
    const name = String(req.body.name || '').trim();
    const normalizedEmail = normalizeEmail(req.body.email);
    const password = String(req.body.password || '');
    const cleanMobile = normalizeMobile(req.body.mobile);
    const otpCode = String(req.body.otp || '').trim();

    if (!name || name.length < 2) {
        return res.status(400).json({ success: false, message: 'Please enter your full name.' });
    }
    if (!isValidEmail(normalizedEmail)) {
        return res.status(400).json({ success: false, message: 'Please enter a valid email address.' });
    }
    if (!isValidIndianMobile(cleanMobile)) {
        return res.status(400).json({ success: false, message: 'Please enter a valid 10-digit Indian mobile number.' });
    }
    if (password.length < 6) {
        return res.status(400).json({ success: false, message: 'Password must be at least 6 characters.' });
    }
    if (!/^\d{6}$/.test(otpCode)) {
        return res.status(400).json({ success: false, message: 'Please enter the 6-digit email verification code.' });
    }

    try {
        // 1. Check duplicates first (avoid burning the OTP on a duplicate submission)
        const existingEmail = await User.findOne({ email: normalizedEmail }).select('_id').lean();
        if (existingEmail) {
            return res.status(409).json({ success: false, message: 'Email is already registered.' });
        }

        const existingMobile = await User.findOne({ mobile: cleanMobile }).select('_id').lean();
        if (existingMobile) {
            return res.status(409).json({ success: false, message: 'Mobile number is already registered.' });
        }

        // 2. Verify email OTP against bcrypt hash in MongoDB
        await verifyEmailOtpCode({
            email: normalizedEmail,
            otp: otpCode,
            purpose: 'signup',
        });

        // 3. Create user (always force role: 'user' — never accept role from client)
        const hashedPassword = await bcrypt.hash(password, 10);
        const user = new User({
            name,
            email: normalizedEmail,
            password: hashedPassword,
            mobile: cleanMobile,
            role: 'user',
            isEmailVerified: true,
        });
        await user.save();

        // Issue session cookie so the newly verified user is signed in immediately
        generateToken(res, user._id);

        res.status(201).json({
            success: true,
            user: sanitizeUser(user),
            message: 'Account created and email verified successfully!',
        });
    } catch (error) {
        console.error('Signup error:', error.message);
        res.status(error.status || 400).json({
            success: false,
            message: error.message || 'Registration failed.',
        });
    }
});

// ─────────────────────────────────────────────────────────────────────────────
// LOGOUT
// ─────────────────────────────────────────────────────────────────────────────
router.get('/logout', (req, res) => {
    res.cookie('jwt', '', {
        httpOnly: true,
        secure: process.env.NODE_ENV === 'production',
        sameSite: 'lax',
        expires: new Date(0),
    });
    res.status(200).json({ success: true, message: 'Logged out successfully' });
});

// ─────────────────────────────────────────────────────────────────────────────
// USER PROFILE & ADDRESSES
// ─────────────────────────────────────────────────────────────────────────────

// Update Profile
router.put('/profile', protect, async (req, res) => {
    const { name, mobile, email } = req.body;

    try {
        const user = await User.findById(req.user._id);
        if (!user) return res.status(404).json({ success: false, message: 'User not found' });

        if (name) user.name = String(name).trim();
        if (mobile) {
            const cleanMobile = normalizeMobile(mobile);
            if (!isValidIndianMobile(cleanMobile)) {
                return res.status(400).json({ success: false, message: 'Invalid 10-digit mobile number' });
            }
            user.mobile = cleanMobile;
        }

        if (email && normalizeEmail(email) !== user.email.toLowerCase()) {
            const normalizedEmail = normalizeEmail(email);
            if (!isValidEmail(normalizedEmail)) {
                return res.status(400).json({ success: false, message: 'Invalid email address format' });
            }
            const existing = await User.findOne({ email: normalizedEmail, _id: { $ne: user._id } }).lean();
            if (existing) {
                return res.status(409).json({ success: false, message: 'Email already in use' });
            }
            user.email = normalizedEmail;
            user.isEmailVerified = false;
            user.emailVerificationToken = null;
            user.emailVerificationExpires = null;
        }

        await user.save();
        res.json({ success: true, message: 'Profile updated successfully', user: sanitizeUser(user) });
    } catch (error) {
        console.error('Update profile error:', error.message);
        res.status(500).json({ success: false, message: 'Failed to update profile' });
    }
});

// Add Address
router.post('/addresses', protect, async (req, res) => {
    const { street, city, state, zipCode, country, isDefault } = req.body;

    if (!street || !city || !state || !zipCode || !country) {
        return res.status(400).json({ success: false, message: 'All address fields are required' });
    }

    try {
        const user = await User.findById(req.user._id);
        if (!user) return res.status(404).json({ success: false, message: 'User not found' });

        const isFirst = user.addresses.length === 0;
        const newAddress = { street, city, state, zipCode, country, isDefault: isFirst || isDefault };

        if (newAddress.isDefault && !isFirst) {
            user.addresses.forEach(addr => addr.isDefault = false);
        }

        user.addresses.push(newAddress);
        await user.save();
        res.status(201).json({ success: true, message: 'Address added successfully', user: sanitizeUser(user) });
    } catch (error) {
        console.error('Add address error:', error.message);
        res.status(500).json({ success: false, message: 'Failed to add address' });
    }
});

// Delete Address
router.delete('/addresses/:id', protect, async (req, res) => {
    try {
        const user = await User.findById(req.user._id);
        if (!user) return res.status(404).json({ success: false, message: 'User not found' });

        user.addresses = user.addresses.filter(addr => addr._id.toString() !== req.params.id);

        if (user.addresses.length > 0 && !user.addresses.some(a => a.isDefault)) {
            user.addresses[0].isDefault = true;
        }

        await user.save();
        res.json({ success: true, message: 'Address removed successfully', user: sanitizeUser(user) });
    } catch (error) {
        console.error('Delete address error:', error.message);
        res.status(500).json({ success: false, message: 'Failed to delete address' });
    }
});

// ─────────────────────────────────────────────────────────────────────────────
// EMAIL OTP VERIFICATION (for verifying email from Profile Dashboard)
// ─────────────────────────────────────────────────────────────────────────────

// Send Email OTP
router.post('/send-email-otp', protect, async (req, res) => {
    try {
        const user = await User.findById(req.user._id);
        if (!user) return res.status(404).json({ success: false, message: 'User not found' });

        if (user.isEmailVerified) {
            return res.status(400).json({ success: false, message: 'Email is already verified' });
        }

        const result = await issueEmailOtp({
            email: user.email,
            name: user.name,
            purpose: 'verify-email',
        });

        res.json(result);
    } catch (error) {
        console.error('Send email OTP error:', error.message);
        res.status(error.status || 500).json({
            success: false,
            message: error.message || 'Failed to send verification code.',
        });
    }
});

// Verify Email OTP
router.post('/verify-email-otp', protect, async (req, res) => {
    const { otp } = req.body;
    if (!otp) return res.status(400).json({ success: false, message: 'Verification code is required' });

    try {
        const user = await User.findById(req.user._id);
        if (!user) return res.status(404).json({ success: false, message: 'User not found' });

        if (user.isEmailVerified) {
            return res.status(400).json({ success: false, message: 'Email is already verified' });
        }

        await verifyEmailOtpCode({
            email: user.email,
            otp,
            purpose: 'verify-email',
        });

        user.isEmailVerified = true;
        user.emailVerificationToken = null;
        user.emailVerificationExpires = null;
        await user.save();

        res.json({ success: true, message: 'Email verified successfully!', user: sanitizeUser(user) });
    } catch (error) {
        console.error('Verify email OTP error:', error.message);
        res.status(error.status || 400).json({
            success: false,
            message: error.message || 'Verification failed.',
        });
    }
});

export default router;
