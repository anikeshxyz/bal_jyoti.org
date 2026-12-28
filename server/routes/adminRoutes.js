import crypto from 'crypto';
import express from 'express';
import Admin from '../models/Admin.js';
import Product from '../models/Product.js';
import Order from '../models/Order.js';
import User from '../models/User.js';
import bcrypt from 'bcryptjs';
import { protect } from '../middleware/adminAuth.js';
import {
    issueEmailOtp,
    verifyEmailOtpCode,
    normalizeEmail,
    isValidEmail,
} from '../utils/emailOtpService.js';
import multer from 'multer';
import path from 'path';
import fs from 'fs';

const router = express.Router();

const getAllowedAdminEmail = () =>
    (process.env.ADMIN_ALLOWED_EMAIL || 'anikeshraj001@gmail.com').trim().toLowerCase();

// Multer Config
const storage = multer.memoryStorage();

function checkFileType(file, cb) {
    const filetypes = /jpg|jpeg|png|webp/;
    const extname = filetypes.test(path.extname(file.originalname).toLowerCase());
    const mimetype = filetypes.test(file.mimetype);

    if (extname && mimetype) {
        return cb(null, true);
    } else {
        cb('Images only!');
    }
}

const upload = multer({
    storage,
    fileFilter: function (req, file, cb) {
        checkFileType(file, cb);
    },
});

// Root Admin Redirect
router.get('/', (req, res) => {
    res.redirect('/admin/login');
});

// Login Page (Single allowlisted Gmail, OTP-only)
router.get('/login', (req, res) => {
    const allowedEmail = getAllowedAdminEmail();
    if (req.session?.admin && req.session.admin.email?.toLowerCase() === allowedEmail) {
        return res.redirect('/admin/dashboard');
    }
    res.render('admin/login', { error: null, title: 'Login' });
});

// Login Action (Step 1 -> Allowlist check + sends real Email OTP)
router.post('/login', async (req, res) => {
    const allowedEmail = getAllowedAdminEmail();
    const enteredEmail = normalizeEmail(req.body.email);

    if (!isValidEmail(enteredEmail)) {
        return res.status(400).render('admin/login', {
            error: 'Please enter a valid email address.',
            title: 'Login',
        });
    }

    if (enteredEmail !== allowedEmail) {
        return res.status(403).render('admin/login', {
            error: 'Access denied. Only the authorized admin email is allowed to sign in.',
            title: 'Login',
        });
    }

    try {
        await issueEmailOtp({
            email: allowedEmail,
            name: 'Admin',
            purpose: 'admin-login',
        });

        req.session.pendingAdminLogin = { email: allowedEmail };
        req.session.save((err) => {
            if (err) console.error('Session error storing pending admin login:', err);
            res.redirect('/admin/verify-login-otp');
        });
    } catch (error) {
        console.error('Admin send OTP error:', error.message);
        res.status(error.status || 500).render('admin/login', {
            error: error.message || 'Could not send verification code. Please try again.',
            title: 'Login',
        });
    }
});

// Verify Login OTP Form (Step 2)
router.get('/verify-login-otp', (req, res) => {
    const allowedEmail = getAllowedAdminEmail();
    if (!req.session?.pendingAdminLogin || req.session.pendingAdminLogin.email !== allowedEmail) {
        return res.redirect('/admin/login');
    }
    res.render('admin/verify_otp', {
        error: null,
        notice: `A 6-digit verification code has been sent to ${allowedEmail}. Check your inbox (and spam folder).`,
        email: allowedEmail,
        actionUrl: '/admin/verify-login-otp',
    });
});

// Resend Admin Login OTP
router.post('/resend-login-otp', async (req, res) => {
    const allowedEmail = getAllowedAdminEmail();
    if (!req.session?.pendingAdminLogin || req.session.pendingAdminLogin.email !== allowedEmail) {
        return res.redirect('/admin/login');
    }

    try {
        await issueEmailOtp({
            email: allowedEmail,
            name: 'Admin',
            purpose: 'admin-login',
        });
        res.render('admin/verify_otp', {
            error: null,
            notice: `A new verification code has been sent to ${allowedEmail}.`,
            email: allowedEmail,
            actionUrl: '/admin/verify-login-otp',
        });
    } catch (error) {
        res.status(error.status || 500).render('admin/verify_otp', {
            error: error.message || 'Could not resend verification code.',
            notice: null,
            email: allowedEmail,
            actionUrl: '/admin/verify-login-otp',
        });
    }
});

// Verify Login OTP Action (Step 2)
router.post('/verify-login-otp', async (req, res) => {
    const allowedEmail = getAllowedAdminEmail();
    if (!req.session?.pendingAdminLogin || req.session.pendingAdminLogin.email !== allowedEmail) {
        return res.redirect('/admin/login');
    }

    const otp = String(req.body.otp || '').trim();

    try {
        await verifyEmailOtpCode({
            email: allowedEmail,
            otp,
            purpose: 'admin-login',
        });

        // Ensure the single authorized Admin record exists (password is random & unused)
        let admin = await Admin.findOne({ email: allowedEmail });
        if (!admin) {
            const randomPassword = await bcrypt.hash(crypto.randomBytes(32).toString('hex'), 10);
            admin = new Admin({ email: allowedEmail, password: randomPassword, role: 'admin' });
            await admin.save();
        }

        const safeAdmin = { _id: admin._id, email: admin.email, role: admin.role || 'admin' };
        req.session.admin = safeAdmin;
        delete req.session.pendingAdminLogin;

        req.session.save((err) => {
            if (err) console.error('Session save error:', err);
            res.redirect('/admin/dashboard');
        });
    } catch (error) {
        res.status(error.status || 400).render('admin/verify_otp', {
            error: error.message || 'Invalid or expired verification code.',
            notice: null,
            email: allowedEmail,
            actionUrl: '/admin/verify-login-otp',
        });
    }
});

// Disable admin signup — only the single allowlisted Gmail may access /admin
router.get('/signup', (req, res) => res.redirect('/admin/login'));
router.post('/signup', (req, res) => res.redirect('/admin/login'));
router.get('/verify-signup-otp', (req, res) => res.redirect('/admin/login'));
router.post('/verify-signup-otp', (req, res) => res.redirect('/admin/login'));

// Logout
router.get('/logout', (req, res) => {
    req.session.destroy(() => {
        // Redirect back to the frontend's home page
        const protocol = req.headers['x-forwarded-proto'] || req.protocol;
        const host = req.headers['x-forwarded-host'] || req.get('host');
        res.redirect(`${protocol}://${host}/`);
    });
});

// Dashboard
router.get('/dashboard', protect, async (req, res) => {
    try {
        const productCount = await Product.countDocuments();
        const userCount = await User.countDocuments();
        const orders = await Order.find({});
        const orderCount = orders.length;
        const totalSales = orders.reduce((sum, order) => sum + (order.totalPrice || 0), 0);

        res.render('admin/dashboard', {
            admin: req.session.admin,
            productCount,
            userCount,
            orderCount,
            totalSales,
            path: '/dashboard',
            title: 'Dashboard'
        });
    } catch (error) {
        console.error('Error fetching dashboard stats:', error);
        res.render('admin/dashboard', {
            admin: req.session.admin,
            productCount: 0, userCount: 0, orderCount: 0, totalSales: 0,
            path: '/dashboard',
            title: 'Dashboard'
        });
    }
});

// List Products
router.get('/products', protect, async (req, res) => {
    try {
        const products = await Product.find({}).lean();
        res.render('admin/products', { products, path: '/products', admin: req.session.admin, title: 'Manage Products' });
    } catch (error) {
        res.status(500).send('Server Error');
    }
});

// Add Product Form
router.get('/products/add', protect, (req, res) => {
    res.render('admin/add_product', {
        path: '/products',
        admin: req.session.admin,
        success: req.query.success === 'true',
        title: 'Add Product'
    });
});

// Add Product Action
router.post('/products/add', protect, upload.array('images', 10), async (req, res) => {
const { name, price, originalPrice, discount, description, category, subCategory, countInStock,
            material, dimensions, components, ecoFeatures, countryOfOrigin } = req.body;
    let finalImages = [];

    // Handle artisan image URL
    let artisanImage = req.body.artisanImageUrl ? req.body.artisanImageUrl.trim() : '';

    if (req.body.imageUrls) {
        const urls = req.body.imageUrls.split('\n').map(u => u.trim()).filter(Boolean);
        for (let url of urls) {
            const driveFileRegex = /(?:https?:\/\/)?(?:www\.)?drive\.google\.com\/file\/d\/([a-zA-Z0-9_-]+)/;
            const driveUcRegex = /(?:https?:\/\/)?(?:www\.)?drive\.google\.com\/uc\?(?:.*&)?id=([a-zA-Z0-9_-]+)/;
            
            let match = url.match(driveFileRegex);
            if (!match) {
                match = url.match(driveUcRegex);
            }
            if (match && match[1]) {
                finalImages.push(`https://lh3.googleusercontent.com/d/${match[1]}`);
            } else {
                finalImages.push(url);
            }
        }
    }

    if (req.files && req.files.length > 0) {
        const uploadDir = path.join(process.cwd(), 'public', 'uploads');
        if (!fs.existsSync(uploadDir)) {
            fs.mkdirSync(uploadDir, { recursive: true });
        }
        for (let file of req.files) {
            const ext = path.extname(file.originalname).toLowerCase() || '.jpg';
            const filename = `image-${Date.now()}-${Math.round(Math.random() * 1E9)}${ext}`;
            const uploadPath = path.join(uploadDir, filename);
            fs.writeFileSync(uploadPath, file.buffer);
            finalImages.push(`/uploads/${filename}`);
        }
    }

    let image = finalImages.length > 0 ? finalImages[0] : '';

    try {
        const product = new Product({
            name, price, 
            originalPrice: originalPrice || 0,
            discount: discount || '',
            description, image,
            images: finalImages,
            category, subCategory, countInStock,
            material: material || '',
            dimensions: dimensions || '',
            components: components || '',
            ecoFeatures: ecoFeatures || '',
            countryOfOrigin: countryOfOrigin || 'India',
            artisanImage: artisanImage || '',
        });
        await product.save();
        res.redirect('/admin/products/add?success=true');
    } catch (error) {
        console.error("Product Add Error:", error);
        res.status(500).send(`Error creating product: ${error.message}`);
    }
});

// Edit Product Form
router.get('/products/edit/:id', protect, async (req, res) => {
    try {
        const product = await Product.findById(req.params.id).lean();
        if (product) {
            res.render('admin/edit_product', { product, path: '/products', admin: req.session.admin, title: 'Edit Product' });
        } else {
            res.redirect('/admin/products');
        }
    } catch (error) {
        res.redirect('/admin/products');
    }
});

// Edit Product Action
router.post('/products/edit/:id', protect, upload.array('images', 10), async (req, res) => {
    const { name, description, price, originalPrice, discount, category, subCategory, countInStock, clearGallery,
            material, dimensions, components, ecoFeatures, countryOfOrigin } = req.body;
    
    try {
        const product = await Product.findById(req.params.id);
        if (!product) {
            return res.status(404).send('Product not found');
        }

        let finalImages = clearGallery === 'true' ? [] : [...product.images];

        if (req.body.imageUrls) {
            const urls = req.body.imageUrls.split('\n').map(u => u.trim()).filter(Boolean);
            for (let url of urls) {
                const driveFileRegex = /(?:https?:\/\/)?(?:www\.)?drive\.google\.com\/file\/d\/([a-zA-Z0-9_-]+)/;
                const driveUcRegex = /(?:https?:\/\/)?(?:www\.)?drive\.google\.com\/uc\?(?:.*&)?id=([a-zA-Z0-9_-]+)/;
                
                let match = url.match(driveFileRegex);
                if (!match) {
                    match = url.match(driveUcRegex);
                }
                if (match && match[1]) {
                    finalImages.push(`https://lh3.googleusercontent.com/d/${match[1]}`);
                } else {
                    finalImages.push(url);
                }
            }
        }

        if (req.files && req.files.length > 0) {
            const uploadDir = path.join(process.cwd(), 'public', 'uploads');
            if (!fs.existsSync(uploadDir)) {
                fs.mkdirSync(uploadDir, { recursive: true });
            }
            for (let file of req.files) {
                const ext = path.extname(file.originalname).toLowerCase() || '.jpg';
                const filename = `image-${Date.now()}-${Math.round(Math.random() * 1E9)}${ext}`;
                const uploadPath = path.join(uploadDir, filename);
                fs.writeFileSync(uploadPath, file.buffer);
                finalImages.push(`/uploads/${filename}`);
            }
        }

        product.name = name;
        product.description = description;
        product.price = price;
        product.originalPrice = originalPrice || 0;
        product.discount = discount || '';
        product.category = category;
        product.subCategory = subCategory;
        product.countInStock = countInStock;
        product.material = material || '';
        product.dimensions = dimensions || '';
        product.components = components || '';
        product.ecoFeatures = ecoFeatures || '';
        product.countryOfOrigin = countryOfOrigin || 'India';
        if (req.body.artisanImageUrl && req.body.artisanImageUrl.trim()) {
            product.artisanImage = req.body.artisanImageUrl.trim();
        }

        if (finalImages.length > 0) {
            product.image = finalImages[0];
            product.images = finalImages;
        }

        await product.save();
        res.redirect('/admin/products');
    } catch (error) {
        console.error("Product Edit Error:", error);
        res.status(500).send(`Error updating product: ${error.message}`);
    }
});

// Delete Product
router.get('/products/delete/:id', protect, async (req, res) => {
    try {
        await Product.findByIdAndDelete(req.params.id);
        res.redirect('/admin/products');
    } catch (error) {
        res.status(500).send('Error deleting product');
    }
});

router.get('/orders', protect, async (req, res) => {
    try {
        const orders = await Order.find({}).populate('user', 'name email').sort({ createdAt: -1 }).lean();
        res.render('admin/orders', { path: '/orders', admin: req.session.admin, orders, title: 'Manage Orders' });
    } catch (error) {
        console.error('Error fetching orders:', error);
        res.status(500).send('Server Error');
    }
});

// Update Order Status
router.post('/orders/:id/status', protect, async (req, res) => {
    try {
        const order = await Order.findById(req.params.id);
        if (order) {
            order.status = req.body.status;
            if (req.body.status === 'Delivered' && !order.isDelivered) {
                order.isDelivered = true;
                order.deliveredAt = Date.now();
            }
            await order.save();
            res.redirect('/admin/orders');
        } else {
            res.status(404).send('Order not found');
        }
    } catch (error) {
        console.error('Error updating order:', error);
        res.status(500).send('Error updating order');
    }
});

// Users Route
router.get('/users', protect, async (req, res) => {
    try {
        const users = await User.find({}).sort({ createdAt: -1 }).lean();
        res.render('admin/users', { path: '/users', admin: req.session.admin, users, title: 'Manage Users' });
    } catch (error) {
        console.error('Error fetching users:', error);
        res.status(500).send('Server Error');
    }
});

export default router;
