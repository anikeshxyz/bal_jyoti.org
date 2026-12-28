import express from 'express';
import crypto from 'crypto';
import Razorpay from 'razorpay';
import Order from '../models/Order.js';
import Product from '../models/Product.js';
import { sendOrderReceiptEmail } from '../utils/emailService.js';
import { protect } from '../middleware/authMiddleware.js';

const router = express.Router();

const ALLOWED_PAYMENT_METHODS = ['COD', 'UPI', 'CARD', 'WALLET', 'NETBANKING', 'RAZORPAY'];
const COD_FEE = 10;

// ─── Razorpay helpers (lazy init + placeholder detection) ──────────────────────
let _razorpay = null;
let _razorpayKeyPair = null;

const isPlaceholder = (val) => {
    const v = String(val || '').trim();
    return !v || /xxxxxxxx|your_razorpay|replace_me/i.test(v);
};

export const isRazorpayConfigured = () => {
    return !isPlaceholder(process.env.RAZORPAY_KEY_ID) && !isPlaceholder(process.env.RAZORPAY_KEY_SECRET);
};

function getRazorpay() {
    const keyId = process.env.RAZORPAY_KEY_ID?.trim();
    const keySecret = process.env.RAZORPAY_KEY_SECRET?.trim();
    if (!isRazorpayConfigured()) {
        const err = new Error(
            'Online payments are not configured yet. Please add valid RAZORPAY_KEY_ID and RAZORPAY_KEY_SECRET in server/.env.'
        );
        err.status = 503;
        throw err;
    }

    const pair = `${keyId}|${keySecret}`;
    if (!_razorpay || _razorpayKeyPair !== pair) {
        _razorpay = new Razorpay({ key_id: keyId, key_secret: keySecret });
        _razorpayKeyPair = pair;
    }
    return _razorpay;
}

function safeCompareHex(a, b) {
    const bufA = Buffer.from(String(a || ''), 'utf8');
    const bufB = Buffer.from(String(b || ''), 'utf8');
    if (bufA.length !== bufB.length) return false;
    return crypto.timingSafeEqual(bufA, bufB);
}

// ─── Server-side order validation & price calculation ──────────────────────────
async function buildValidatedOrder(rawItems, rawAddress, rawPaymentMethod) {
    if (!Array.isArray(rawItems) || rawItems.length === 0) {
        const err = new Error('Your cart is empty.');
        err.status = 400;
        throw err;
    }

    const paymentMethod = String(rawPaymentMethod || 'COD').toUpperCase();
    if (!ALLOWED_PAYMENT_METHODS.includes(paymentMethod)) {
        const err = new Error('Unsupported payment method.');
        err.status = 400;
        throw err;
    }

    const addr = rawAddress || {};
    const shippingAddress = {
        street: String(addr.street || '').trim(),
        city: String(addr.city || '').trim(),
        state: String(addr.state || '').trim(),
        zipCode: String(addr.zipCode || '').trim(),
        country: String(addr.country || 'India').trim(),
    };
    if (!shippingAddress.street || !shippingAddress.city || !shippingAddress.state || !shippingAddress.zipCode) {
        const err = new Error('Please provide a complete shipping address.');
        err.status = 400;
        throw err;
    }

    // Re-fetch authoritative prices from MongoDB (never trust client totals)
    const validatedItems = [];
    let itemsPrice = 0;

    for (const item of rawItems) {
        const productId = item?.product;
        const qty = Number(item?.qty);

        if (!productId || !Number.isInteger(qty) || qty < 1 || qty > 100) {
            const err = new Error('Invalid order item or quantity.');
            err.status = 400;
            throw err;
        }

        const product = await Product.findById(productId).lean();
        if (!product) {
            const err = new Error('One or more products in your cart are no longer available.');
            err.status = 404;
            throw err;
        }

        const unitPrice = Number(product.price);
        if (!Number.isFinite(unitPrice) || unitPrice <= 0) {
            const err = new Error(`Invalid price configured for "${product.name}".`);
            err.status = 400;
            throw err;
        }

        validatedItems.push({
            name: product.name,
            qty,
            image: product.image || product.images?.[0] || '/placeholder.jpg',
            price: unitPrice,
            product: product._id,
            size: item.size ? String(item.size).trim() : undefined,
            color: item.color ? String(item.color).trim() : undefined,
        });

        itemsPrice += unitPrice * qty;
    }

    itemsPrice = Math.round(itemsPrice * 100) / 100;
    const taxPrice = 0;
    const shippingPrice = paymentMethod === 'COD' ? COD_FEE : 0;
    const totalPrice = Math.round((itemsPrice + taxPrice + shippingPrice) * 100) / 100;

    return {
        orderItems: validatedItems,
        shippingAddress,
        paymentMethod,
        itemsPrice,
        taxPrice,
        shippingPrice,
        totalPrice,
    };
}

async function markOrderPaid({ order, razorpayPaymentId, razorpayOrderId }) {
    if (order.isPaid) return false;

    order.isPaid = true;
    order.paidAt = new Date();
    order.paymentResult = {
        id: razorpayPaymentId,
        status: 'PAYMENT_SUCCESS',
        update_time: new Date().toISOString(),
        razorpay_order_id: razorpayOrderId,
    };
    await order.save();

    if (order.user?.email) {
        sendOrderReceiptEmail(order.user.email, order.user.name, order)
            .catch((err) => console.error('[Email] Receipt error:', err.message));
    }
    return true;
}

// ─── Razorpay Webhook (server-to-server fallback if buyer closes tab) ─────────
// @route   POST /api/orders/razorpay/webhook
// @access  Public (verified by X-Razorpay-Signature HMAC-SHA256)
router.post('/razorpay/webhook', async (req, res) => {
    const webhookSecret = process.env.RAZORPAY_WEBHOOK_SECRET?.trim();
    if (!webhookSecret || isPlaceholder(webhookSecret)) {
        return res.status(503).json({ success: false, message: 'Webhook secret not configured.' });
    }

    const signature = req.headers['x-razorpay-signature'];
    const rawBody = req.rawBody || (Buffer.isBuffer(req.body) ? req.body : Buffer.from(JSON.stringify(req.body || {})));

    if (!signature) {
        return res.status(400).json({ success: false, message: 'Missing webhook signature.' });
    }

    const expected = crypto.createHmac('sha256', webhookSecret).update(rawBody).digest('hex');
    if (!safeCompareHex(expected, signature)) {
        console.warn('[Razorpay Webhook] Signature mismatch');
        return res.status(400).json({ success: false, message: 'Invalid webhook signature.' });
    }

    try {
        const event = Buffer.isBuffer(req.body) ? JSON.parse(req.body.toString('utf8')) : req.body;
        const eventType = event?.event;

        if (eventType === 'payment.captured' || eventType === 'order.paid') {
            const paymentEntity = event?.payload?.payment?.entity;
            const razorpayOrderId = paymentEntity?.order_id || event?.payload?.order?.entity?.id;
            const razorpayPaymentId = paymentEntity?.id;

            if (razorpayOrderId) {
                const order = await Order.findOne({ 'paymentResult.razorpay_order_id': razorpayOrderId })
                    .populate('user', 'name email');
                if (order && razorpayPaymentId) {
                    await markOrderPaid({ order, razorpayPaymentId, razorpayOrderId });
                }
            }
        }

        return res.json({ status: 'ok' });
    } catch (error) {
        console.error('[Razorpay Webhook] Error:', error.message);
        return res.status(500).json({ success: false, message: 'Webhook processing error.' });
    }
});

// ─── Create new COD order ──────────────────────────────────────────────────────
// @route   POST /api/orders
// @access  Private
router.post('/', protect, async (req, res) => {
    try {
        const orderData = await buildValidatedOrder(
            req.body.orderItems,
            req.body.shippingAddress,
            'COD'
        );

        const order = new Order({
            user: req.user._id,
            ...orderData,
            isPaid: false,
        });

        const createdOrder = await order.save();

        if (req.user?.email) {
            sendOrderReceiptEmail(req.user.email, req.user.name, createdOrder)
                .catch((err) => console.error('[Email] COD receipt error:', err.message));
        }

        res.status(201).json({ success: true, order: createdOrder });
    } catch (error) {
        console.error('Create Order Error:', error.message);
        res.status(error.status || 500).json({
            success: false,
            message: error.message || 'Server error creating order',
        });
    }
});

// ─── Get logged-in user's orders ───────────────────────────────────────────────
// @route   GET /api/orders/myorders
// @access  Private
router.get('/myorders', protect, async (req, res) => {
    try {
        const orders = await Order.find({ user: req.user._id }).sort({ createdAt: -1 });
        res.json({ success: true, orders });
    } catch (error) {
        console.error('Fetch Orders Error:', error.message);
        res.status(500).json({ success: false, message: 'Server error fetching orders' });
    }
});

// ─── Create Razorpay order + pending DB order (server-computed total) ──────────
// @route   POST /api/orders/razorpay/create-order
// @access  Private
router.post('/razorpay/create-order', protect, async (req, res) => {
    let savedOrder = null;
    try {
        const razorpay = getRazorpay();
        const requestedMethod = req.body.paymentMethod === 'COD' ? 'UPI' : (req.body.paymentMethod || 'UPI');

        const orderData = await buildValidatedOrder(
            req.body.orderItems,
            req.body.shippingAddress,
            requestedMethod
        );

        // 1. Save pending unpaid order in DB using authoritative server prices
        savedOrder = await new Order({
            user: req.user._id,
            ...orderData,
            isPaid: false,
        }).save();

        // 2. Create Razorpay order in paise from the server-computed totalPrice
        const razorpayOrder = await razorpay.orders.create({
            amount: Math.round(orderData.totalPrice * 100),
            currency: 'INR',
            receipt: savedOrder._id.toString(),
            notes: {
                dbOrderId: savedOrder._id.toString(),
                userId: req.user._id.toString(),
            },
        });

        // 3. Bind razorpayOrderId to this DB order to prevent cross-order replay
        savedOrder.paymentResult = {
            status: 'PAYMENT_PENDING',
            update_time: new Date().toISOString(),
            razorpay_order_id: razorpayOrder.id,
        };
        await savedOrder.save();

        console.log('[Razorpay] Order created:', razorpayOrder.id);

        return res.status(201).json({
            success: true,
            razorpayOrderId: razorpayOrder.id,
            amount: razorpayOrder.amount,
            currency: razorpayOrder.currency,
            keyId: process.env.RAZORPAY_KEY_ID.trim(),
            dbOrderId: savedOrder._id.toString(),
        });
    } catch (error) {
        // Avoid leaving orphan unpaid orders when Razorpay order creation fails
        if (savedOrder?._id && !savedOrder.paymentResult?.razorpay_order_id) {
            Order.deleteOne({ _id: savedOrder._id }).catch(() => {});
        }
        console.error('[Razorpay] Create Order Error:', error?.error || error.message);
        res.status(error.status || 500).json({
            success: false,
            message: error?.error?.description || error.message || 'Server error creating Razorpay order',
        });
    }
});

// ─── Verify Razorpay payment signature & mark order paid ───────────────────────
// @route   POST /api/orders/razorpay/verify-payment
// @access  Private
router.post('/razorpay/verify-payment', protect, async (req, res) => {
    const {
        razorpay_order_id,
        razorpay_payment_id,
        razorpay_signature,
        dbOrderId,
    } = req.body;

    if (!razorpay_order_id || !razorpay_payment_id || !razorpay_signature || !dbOrderId) {
        return res.status(400).json({ success: false, message: 'Missing payment verification fields' });
    }

    if (!isRazorpayConfigured()) {
        return res.status(503).json({ success: false, message: 'Payment gateway not configured.' });
    }

    try {
        const order = await Order.findById(dbOrderId).populate('user', 'name email');
        if (!order) {
            return res.status(404).json({ success: false, message: 'Order not found' });
        }

        // Enforce ownership — only the buyer who created this order can verify it
        if (order.user._id.toString() !== req.user._id.toString()) {
            return res.status(403).json({ success: false, message: 'Not authorized to verify this order' });
        }

        // Bind razorpay_order_id strictly to this DB order
        const expectedOrderId = order.paymentResult?.razorpay_order_id;
        if (!expectedOrderId || expectedOrderId !== razorpay_order_id) {
            console.warn('[Razorpay] Order ID mismatch for DB order:', dbOrderId);
            return res.status(400).json({ success: false, message: 'Payment order mismatch' });
        }

        // Constant-time HMAC-SHA256 verification
        const body = `${razorpay_order_id}|${razorpay_payment_id}`;
        const expectedSignature = crypto
            .createHmac('sha256', process.env.RAZORPAY_KEY_SECRET.trim())
            .update(body)
            .digest('hex');

        if (!safeCompareHex(expectedSignature, razorpay_signature)) {
            console.warn('[Razorpay] Signature mismatch — payment verification failed');
            return res.status(400).json({ success: false, message: 'Payment verification failed — invalid signature' });
        }

        const newlyPaid = await markOrderPaid({
            order,
            razorpayPaymentId: razorpay_payment_id,
            razorpayOrderId: razorpay_order_id,
        });

        return res.json({
            success: true,
            orderId: order._id,
            alreadyPaid: !newlyPaid,
        });
    } catch (error) {
        console.error('[Razorpay] Verify Payment Error:', error.message);
        res.status(500).json({ success: false, message: 'Server error verifying payment' });
    }
});

export default router;
