"use client";
import React, { useEffect, useState } from "react";
import { AiOutlineClose, AiOutlineEye, AiOutlineEyeInvisible } from "react-icons/ai";
import { useRouter } from "next/navigation";
import Link from "next/link";
import { useAuth } from "../../../context/AuthContext";
import { ROUTES } from "@/lib/routes";

const Login = () => {
    const { loginWithOtp, sendOtp, resendOtp, login: loginWithPassword } = useAuth();
    const router = useRouter();

    // Login Method state
    const [loginMethod, setLoginMethod] = useState("otp"); // 'otp' or 'password'

    // Email OTP State
    const [email, setEmail] = useState("");
    const [otp, setOtp] = useState("");
    const [otpSent, setOtpSent] = useState(false);
    const [resendCooldown, setResendCooldown] = useState(0);

    // Password State
    const [passwordForm, setPasswordForm] = useState({
        identifier: "",
        password: "",
    });
    const [showPassword, setShowPassword] = useState(false);

    // Common State
    const [loading, setLoading] = useState(false);
    const [resending, setResending] = useState(false);
    const [error, setError] = useState("");
    const [otpSuccessMsg, setOtpSuccessMsg] = useState("");

    useEffect(() => {
        if (resendCooldown <= 0) return;
        const timer = setInterval(() => {
            setResendCooldown((prev) => (prev > 0 ? prev - 1 : 0));
        }, 1000);
        return () => clearInterval(timer);
    }, [resendCooldown]);

    const isValidEmail = (val) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(val.trim());

    // ── Email OTP Handlers ──────────────────────────────────────────────────────
    const handleGetOTP = async (e) => {
        if (e) e.preventDefault();

        const cleanEmail = email.trim().toLowerCase();
        if (!isValidEmail(cleanEmail)) {
            setError("Enter a valid email address");
            return;
        }

        setLoading(true);
        setError("");
        setOtpSuccessMsg("");
        try {
            const res = await sendOtp(cleanEmail, { purpose: "login" });
            if (res.success) {
                setEmail(cleanEmail);
                setOtpSent(true);
                setOtp("");
                setResendCooldown(res.resendCooldownSeconds || 30);
                setOtpSuccessMsg(`Verification code sent to ${cleanEmail}. Check your inbox (and spam folder).`);
            } else {
                setError(res.message || "Failed to send verification code");
            }
        } catch (err) {
            setError(err.message || "Failed to send verification code");
        } finally {
            setLoading(false);
        }
    };

    const handleResendOTP = async () => {
        if (resending || resendCooldown > 0) return;
        setResending(true);
        setError("");
        setOtpSuccessMsg("");
        try {
            const res = await resendOtp(email.trim().toLowerCase(), { purpose: "login" });
            if (res.success) {
                setOtp("");
                setResendCooldown(res.resendCooldownSeconds || 30);
                setOtpSuccessMsg(`A new verification code was sent to ${email}.`);
            } else {
                setError(res.message || "Failed to resend verification code");
            }
        } catch (err) {
            setError(err.message || "Failed to resend verification code");
        } finally {
            setResending(false);
        }
    };

    const handleVerifyOTP = async (e) => {
        if (e) e.preventDefault();

        const cleanOtp = otp.trim();
        if (!/^\d{6}$/.test(cleanOtp)) {
            setError("Enter the 6-digit verification code from your email");
            return;
        }

        setLoading(true);
        setError("");
        try {
            const res = await loginWithOtp(email.trim().toLowerCase(), cleanOtp);
            if (res.success) {
                router.push(ROUTES.HOME);
            } else {
                setError(res.message);
            }
        } catch (err) {
            setError(err.message || "Verification failed");
        } finally {
            setLoading(false);
        }
    };

    // ── Password Handlers ───────────────────────────────────────────────────────
    const handlePasswordChange = (e) => {
        setPasswordForm({ ...passwordForm, [e.target.name]: e.target.value });
        setError("");
    };

    const handlePasswordSubmit = async (e) => {
        e.preventDefault();
        if (!passwordForm.identifier.trim() || !passwordForm.password) {
            setError("Please fill in all fields");
            return;
        }

        setLoading(true);
        setError("");
        try {
            const res = await loginWithPassword(passwordForm.identifier.trim(), passwordForm.password);
            if (res.success) {
                router.push(ROUTES.HOME);
            } else {
                setError(res.message);
            }
        } catch (err) {
            setError(err.response?.data?.message || "Invalid credentials");
        } finally {
            setLoading(false);
        }
    };

    // ── Form submit dispatcher for OTP form ─────────────────────────────────────
    const handleOtpFormSubmit = (e) => {
        e.preventDefault();
        if (!otpSent) {
            handleGetOTP();
        } else {
            handleVerifyOTP();
        }
    };

    return (
        <div className="fixed inset-0 flex items-center justify-center z-50 p-3 sm:p-4 overflow-y-auto">
            {/* Backdrop — no click-away; use ✕ button to close */}
            <div className="fixed inset-0 bg-black/60 backdrop-blur-sm transition-opacity" />

            {/* Modal Content */}
            <div className="bg-white rounded-2xl shadow-2xl w-full max-w-md max-h-[90vh] overflow-y-auto relative z-10 flex flex-col transform transition-all scale-100 my-auto">

                {/* Close Button */}
                <button
                    type="button"
                    className="absolute top-4 right-4 z-20 p-2 bg-gray-100/50 hover:bg-gray-100 text-gray-500 hover:text-gray-900 rounded-full transition-colors"
                    onClick={() => router.push(ROUTES.HOME)}
                    aria-label="Close login"
                >
                    <AiOutlineClose size={20} />
                </button>

                {/* Header */}
                <div className="bg-gradient-to-r from-primary/10 to-accent/10 p-6 md:p-8 text-center">
                    <h2 className="text-2xl font-bold text-gray-900">Welcome Back</h2>
                    <p className="text-gray-500 text-sm mt-1">
                        {loginMethod === "otp"
                            ? "Sign in with a one-time code sent to your email"
                            : "Sign in with your email and password"}
                    </p>
                </div>

                <div className="p-6 md:p-8 pt-6">
                    {/* Toggle Switch */}
                    <div className="flex p-1 bg-gray-100 rounded-xl mb-8 relative">
                        <div
                            className={`absolute inset-y-1 w-1/2 bg-white rounded-lg shadow-sm transition-all duration-300 ease-out transform ${loginMethod === "password" ? "translate-x-full left-auto right-1" : "left-1"}`}
                        />
                        <button
                            type="button"
                            className={`flex-1 relative z-10 py-2.5 text-sm font-medium transition-colors duration-300 ${loginMethod === "otp" ? "text-gray-900" : "text-gray-500"}`}
                            onClick={() => { setLoginMethod("otp"); setError(""); }}
                        >
                            Email OTP
                        </button>
                        <button
                            type="button"
                            className={`flex-1 relative z-10 py-2.5 text-sm font-medium transition-colors duration-300 ${loginMethod === "password" ? "text-gray-900" : "text-gray-500"}`}
                            onClick={() => { setLoginMethod("password"); setError(""); }}
                        >
                            Password
                        </button>
                    </div>

                    {loginMethod === "otp" ? (
                        /* ── Email OTP Login Form ───────────────────────────── */
                        <form onSubmit={handleOtpFormSubmit} className="space-y-5 animate-fadeIn">
                            {!otpSent ? (
                                <>
                                    <div className="space-y-2">
                                        <label className="text-xs font-semibold text-gray-500 uppercase tracking-wider">Email Address</label>
                                        <input
                                            type="email"
                                            placeholder="you@example.com"
                                            autoComplete="email"
                                            className="w-full px-4 py-3 bg-gray-50 border border-gray-200 rounded-xl outline-none focus:bg-white focus:ring-2 focus:ring-primary/20 focus:border-primary transition-all text-gray-900 font-medium placeholder:text-gray-400"
                                            value={email}
                                            onChange={(e) => { setEmail(e.target.value); setError(""); }}
                                        />
                                    </div>
                                    {error && <p className="text-red-500 text-sm bg-red-50 p-3 rounded-lg">{error}</p>}
                                    <button
                                        type="submit"
                                        disabled={loading}
                                        className={`w-full bg-gray-900 text-white py-3.5 rounded-xl font-bold shadow-lg hover:bg-gray-800 hover:-translate-y-0.5 transition-all duration-300 ${loading ? "opacity-70 cursor-not-allowed" : ""}`}
                                    >
                                        {loading ? "Sending Code..." : "Send Verification Code"}
                                    </button>
                                </>
                            ) : (
                                <>
                                    <div className="text-center mb-2">
                                        <p className="text-sm text-gray-600">Enter the 6-digit code sent to</p>
                                        <p className="font-bold text-gray-900 text-base break-all">{email}</p>
                                    </div>
                                    {otpSuccessMsg && (
                                        <p className="text-green-700 bg-green-50 border border-green-200 text-xs p-3 rounded-lg text-center">
                                            {otpSuccessMsg}
                                        </p>
                                    )}
                                    <input
                                        type="text"
                                        inputMode="numeric"
                                        autoComplete="one-time-code"
                                        placeholder="• • • • • •"
                                        className="w-full text-center text-3xl tracking-widest py-4 border-b-2 border-gray-200 focus:border-primary outline-none focus:ring-0 transition-colors bg-transparent"
                                        value={otp}
                                        onChange={(e) => {
                                            const digits = e.target.value.replace(/\D/g, "").slice(0, 6);
                                            setOtp(digits);
                                            setError("");
                                        }}
                                        maxLength="6"
                                    />
                                    {error && <p className="text-red-500 text-sm mt-2 text-center bg-red-50 p-3 rounded-lg">{error}</p>}
                                    <button
                                        type="submit"
                                        disabled={loading}
                                        className={`w-full bg-primary text-white py-3.5 rounded-xl font-bold shadow-lg shadow-primary/25 hover:bg-primary/90 hover:-translate-y-0.5 transition-all duration-300 mt-4 ${loading ? "opacity-70 cursor-not-allowed" : ""}`}
                                    >
                                        {loading ? "Verifying..." : "Verify & Login"}
                                    </button>
                                    <div className="flex items-center justify-between text-sm mt-3">
                                        <button
                                            type="button"
                                            onClick={() => {
                                                setOtpSent(false);
                                                setOtp("");
                                                setError("");
                                                setOtpSuccessMsg("");
                                                setResendCooldown(0);
                                            }}
                                            className="text-gray-500 hover:text-gray-800 transition-colors"
                                        >
                                            Change Email
                                        </button>
                                        <button
                                            type="button"
                                            onClick={handleResendOTP}
                                            disabled={resending || resendCooldown > 0}
                                            className={`font-medium transition-colors ${resending || resendCooldown > 0 ? "text-gray-400 cursor-not-allowed" : "text-primary hover:underline"}`}
                                        >
                                            {resending
                                                ? "Resending..."
                                                : resendCooldown > 0
                                                    ? `Resend in ${resendCooldown}s`
                                                    : "Resend Code"}
                                        </button>
                                    </div>
                                </>
                            )}
                        </form>
                    ) : (
                        /* ── Password Login Form ────────────────────────────── */
                        <form onSubmit={handlePasswordSubmit} className="space-y-5 animate-fadeIn">
                            <div className="space-y-1">
                                <label className="text-xs font-semibold text-gray-500 uppercase tracking-wider">Email or Mobile</label>
                                <input
                                    type="text"
                                    name="identifier"
                                    autoComplete="username"
                                    placeholder="Enter your email or mobile"
                                    className="w-full px-4 py-3 bg-gray-50 border border-gray-200 rounded-xl outline-none focus:bg-white focus:ring-2 focus:ring-primary/20 focus:border-primary transition-all"
                                    value={passwordForm.identifier}
                                    onChange={handlePasswordChange}
                                />
                            </div>

                            <div className="space-y-1">
                                <label className="text-xs font-semibold text-gray-500 uppercase tracking-wider">Password</label>
                                <div className="relative">
                                    <input
                                        type={showPassword ? "text" : "password"}
                                        name="password"
                                        autoComplete="current-password"
                                        placeholder="••••••••"
                                        className="w-full px-4 py-3 bg-gray-50 border border-gray-200 rounded-xl outline-none focus:bg-white focus:ring-2 focus:ring-primary/20 focus:border-primary transition-all pr-10"
                                        value={passwordForm.password}
                                        onChange={handlePasswordChange}
                                    />
                                    <button
                                        type="button"
                                        className="absolute right-3 top-3.5 text-gray-400 hover:text-gray-600 transition-colors"
                                        onClick={() => setShowPassword(!showPassword)}
                                        aria-label={showPassword ? "Hide password" : "Show password"}
                                    >
                                        {showPassword ? <AiOutlineEyeInvisible size={20} /> : <AiOutlineEye size={20} />}
                                    </button>
                                </div>
                            </div>

                            {error && <p className="text-red-500 text-sm bg-red-50 p-3 rounded-lg">{error}</p>}

                            <button
                                type="submit"
                                disabled={loading}
                                className={`w-full bg-gray-900 text-white py-3.5 rounded-xl font-bold shadow-lg hover:bg-gray-800 hover:-translate-y-0.5 transition-all duration-300 ${loading ? "opacity-70 cursor-not-allowed" : ""}`}
                            >
                                {loading ? "Logging in..." : "Login Securely"}
                            </button>
                        </form>
                    )}

                    <div className="text-center mt-8 pt-6 border-t border-gray-100">
                        <p className="text-gray-500 text-sm">
                            Don&apos;t have an account?{" "}
                            <Link href={ROUTES.REGISTER} className="text-primary font-bold hover:underline">
                                Create Account
                            </Link>
                        </p>
                    </div>
                </div>
            </div>

            <style jsx>{`
                @keyframes fadeIn {
                    from { opacity: 0; transform: translateY(10px); }
                    to { opacity: 1; transform: translateY(0); }
                }
                .animate-fadeIn {
                    animation: fadeIn 0.3s ease-out forwards;
                }
            `}</style>
        </div>
    );
};

export default Login;
