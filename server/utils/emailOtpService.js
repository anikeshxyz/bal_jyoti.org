import crypto from 'crypto';
import bcrypt from 'bcryptjs';
import EmailOtp from '../models/EmailOtp.js';
import { sendEmailOtp, isEmailConfigured } from './emailService.js';

const OTP_TTL_MINUTES = Number(process.env.OTP_TTL_MINUTES) || 10;
const OTP_MAX_ATTEMPTS = Number(process.env.OTP_MAX_ATTEMPTS) || 5;
const RESEND_COOLDOWN_MS = 30 * 1000;

export const normalizeEmail = (email) => String(email || '').trim().toLowerCase();

export const isValidEmail = (email) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalizeEmail(email));

/**
 * Generates a cryptographically strong 6-digit OTP, emails it, and stores
 * only its bcrypt hash in MongoDB. Never returns the OTP value.
 */
export const issueEmailOtp = async ({ email, name, purpose = 'login' }) => {
    const normalizedEmail = normalizeEmail(email);
    if (!isValidEmail(normalizedEmail)) {
        const err = new Error('Please enter a valid email address.');
        err.status = 400;
        throw err;
    }

    if (!isEmailConfigured()) {
        const err = new Error(
            'Email service is not configured yet. Please add EMAIL_USER and EMAIL_PASS in server/.env.'
        );
        err.status = 503;
        throw err;
    }

    // Enforce resend cooldown
    const existing = await EmailOtp.findOne({ email: normalizedEmail, purpose });
    if (existing && existing.lastSentAt) {
        const elapsed = Date.now() - existing.lastSentAt.getTime();
        if (elapsed < RESEND_COOLDOWN_MS) {
            const waitSec = Math.ceil((RESEND_COOLDOWN_MS - elapsed) / 1000);
            const err = new Error(`Please wait ${waitSec} seconds before requesting a new code.`);
            err.status = 429;
            throw err;
        }
    }

    // Cryptographically secure 6-digit OTP
    const otp = crypto.randomInt(100000, 1000000).toString();
    const codeHash = await bcrypt.hash(otp, 10);
    const expiresAt = new Date(Date.now() + OTP_TTL_MINUTES * 60 * 1000);

    // Deliver the email FIRST — if SMTP fails, don't leave a dangling code or fake success.
    const sent = await sendEmailOtp(normalizedEmail, name, otp, {
        purpose,
        ttlMinutes: OTP_TTL_MINUTES,
    });

    if (!sent) {
        const err = new Error('Could not send verification email. Please try again later.');
        err.status = 502;
        throw err;
    }

    await EmailOtp.findOneAndUpdate(
        { email: normalizedEmail, purpose },
        {
            email: normalizedEmail,
            purpose,
            codeHash,
            attempts: 0,
            lastSentAt: new Date(),
            expiresAt,
        },
        { upsert: true, new: true }
    );

    return {
        success: true,
        message: `Verification code sent to ${normalizedEmail}`,
        expiresInMinutes: OTP_TTL_MINUTES,
        resendCooldownSeconds: Math.ceil(RESEND_COOLDOWN_MS / 1000),
    };
};

/**
 * Verifies a 6-digit email OTP against its bcrypt hash in MongoDB.
 * Enforces expiry, max attempts, and single-use deletion.
 */
export const verifyEmailOtpCode = async ({ email, otp, purpose = 'login' }) => {
    const normalizedEmail = normalizeEmail(email);
    const cleanOtp = String(otp || '').trim();

    if (!isValidEmail(normalizedEmail)) {
        const err = new Error('Please enter a valid email address.');
        err.status = 400;
        throw err;
    }

    if (!/^\d{6}$/.test(cleanOtp)) {
        const err = new Error('Please enter a valid 6-digit verification code.');
        err.status = 400;
        throw err;
    }

    const record = await EmailOtp.findOne({ email: normalizedEmail, purpose });
    if (!record) {
        const err = new Error('No verification code found or it has expired. Please request a new one.');
        err.status = 400;
        throw err;
    }

    if (record.expiresAt < new Date()) {
        await EmailOtp.deleteOne({ _id: record._id });
        const err = new Error('Verification code has expired. Please request a new one.');
        err.status = 400;
        throw err;
    }

    if (record.attempts >= OTP_MAX_ATTEMPTS) {
        await EmailOtp.deleteOne({ _id: record._id });
        const err = new Error('Too many failed attempts. Please request a new verification code.');
        err.status = 429;
        throw err;
    }

    const isMatch = await bcrypt.compare(cleanOtp, record.codeHash);
    if (!isMatch) {
        record.attempts += 1;
        if (record.attempts >= OTP_MAX_ATTEMPTS) {
            await EmailOtp.deleteOne({ _id: record._id });
            const err = new Error('Too many failed attempts. Please request a new verification code.');
            err.status = 429;
            throw err;
        }
        await record.save();
        const remaining = OTP_MAX_ATTEMPTS - record.attempts;
        const err = new Error(`Invalid verification code. ${remaining} attempt${remaining === 1 ? '' : 's'} remaining.`);
        err.status = 400;
        throw err;
    }

    // Valid code — delete immediately to prevent reuse
    await EmailOtp.deleteOne({ _id: record._id });

    return { success: true, email: normalizedEmail };
};
