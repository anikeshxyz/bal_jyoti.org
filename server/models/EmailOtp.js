import mongoose from 'mongoose';

// Short-lived store for Email OTPs (login & signup).
// Stores only a bcrypt hash of the code, enforces max attempts, resend cooldown,
// and auto-deletes expired documents via MongoDB TTL index.
const emailOtpSchema = new mongoose.Schema({
    email: {
        type: String,
        required: true,
        lowercase: true,
        trim: true,
        index: true,
    },
    purpose: {
        type: String,
        enum: ['login', 'signup', 'verify-email', 'admin-login'],
        required: true,
    },
    codeHash: {
        type: String,
        required: true,
    },
    attempts: {
        type: Number,
        default: 0,
    },
    lastSentAt: {
        type: Date,
        required: true,
        default: Date.now,
    },
    expiresAt: {
        type: Date,
        required: true,
    },
}, {
    timestamps: true,
    collection: 'email_otps',
});

// One active OTP per email + purpose (re-send overwrites it).
emailOtpSchema.index({ email: 1, purpose: 1 }, { unique: true });

// TTL index — MongoDB removes expired docs automatically.
emailOtpSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

const EmailOtp = mongoose.models.EmailOtp || mongoose.model('EmailOtp', emailOtpSchema);
export default EmailOtp;
