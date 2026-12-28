import crypto from 'crypto';
import mongoose from 'mongoose';
import dotenv from 'dotenv';
import bcrypt from 'bcryptjs';
import Admin from '../models/Admin.js';
import dbConnect from '../config/db.js';

dotenv.config();

const ALLOWED_ADMIN_EMAIL = (process.env.ADMIN_ALLOWED_EMAIL || 'anikeshraj001@gmail.com').trim().toLowerCase();

const seedAdmin = async () => {
    await dbConnect();

    try {
        // Remove any legacy/unauthorized admin records
        const removed = await Admin.deleteMany({ email: { $ne: ALLOWED_ADMIN_EMAIL } });
        if (removed.deletedCount > 0) {
            console.log(`Removed ${removed.deletedCount} unauthorized admin record(s).`);
        }

        const existingAdmin = await Admin.findOne({ email: ALLOWED_ADMIN_EMAIL });
        if (existingAdmin) {
            console.log(`Authorized admin already exists: ${ALLOWED_ADMIN_EMAIL}`);
            process.exit(0);
        }

        const randomPassword = await bcrypt.hash(crypto.randomBytes(32).toString('hex'), 10);
        const admin = new Admin({
            email: ALLOWED_ADMIN_EMAIL,
            password: randomPassword,
            role: 'admin',
        });

        await admin.save();
        console.log(`Authorized admin created (OTP-only): ${ALLOWED_ADMIN_EMAIL}`);
        process.exit(0);
    } catch (error) {
        console.error('Error seeding admin:', error);
        process.exit(1);
    }
};

seedAdmin();
