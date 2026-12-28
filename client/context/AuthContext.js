"use client";
import React, { createContext, useContext, useState, useEffect } from "react";
import axios from "axios";
import { useRouter } from "next/navigation";
import { ROUTES } from "@/lib/routes";

const AuthContext = createContext();
const API_URL = "";

export const AuthProvider = ({ children }) => {
    const [user, setUser]       = useState(null);
    const [loading, setLoading] = useState(true);
    const router = useRouter();

    useEffect(() => {
        checkUserLoggedIn();
    }, []);

    // ── Check if user is already logged in (via HTTP-only JWT cookie) ──────────
    const checkUserLoggedIn = async () => {
        try {
            const res = await axios.get(`${API_URL}/api/users/check-auth`, {
                withCredentials: true
            });
            setUser(res.data.user);
        } catch {
            setUser(null);
        } finally {
            setLoading(false);
        }
    };

    // ── Password Login ─────────────────────────────────────────────────────────
    const loginWithPassword = async (identifier, password) => {
        try {
            const res = await axios.post(
                `${API_URL}/api/users/login`,
                { email: identifier, password },
                { withCredentials: true }
            );
            setUser(res.data.user);
            return { success: true };
        } catch (error) {
            return {
                success: false,
                message: error.response?.data?.message || "Login failed"
            };
        }
    };

    // ── Send Email OTP (login or signup) ───────────────────────────────────────
    const sendOtp = async (email, options = {}) => {
        try {
            const payload = {
                email,
                purpose: options.purpose || "login",
                ...(options.name ? { name: options.name } : {}),
                ...(options.mobile ? { mobile: options.mobile } : {}),
            };
            const res = await axios.post(`${API_URL}/api/users/send-otp`, payload);
            return {
                success: true,
                message: res.data.message || "Verification code sent to your email.",
                resendCooldownSeconds: res.data.resendCooldownSeconds || 30,
            };
        } catch (error) {
            return {
                success: false,
                message: error.response?.data?.message || error.message || "Failed to send verification code.",
            };
        }
    };

    // ── Resend Email OTP ───────────────────────────────────────────────────────
    const resendOtp = async (email, options = {}) => {
        try {
            const payload = {
                email,
                purpose: options.purpose || "login",
                ...(options.name ? { name: options.name } : {}),
                ...(options.mobile ? { mobile: options.mobile } : {}),
            };
            const res = await axios.post(`${API_URL}/api/users/resend-otp`, payload);
            return {
                success: true,
                message: res.data.message || "New verification code sent to your email.",
                resendCooldownSeconds: res.data.resendCooldownSeconds || 30,
            };
        } catch (error) {
            return {
                success: false,
                message: error.response?.data?.message || error.message || "Failed to resend verification code.",
            };
        }
    };

    // ── Verify Email OTP + Login ───────────────────────────────────────────────
    const loginWithOtp = async (email, otp) => {
        try {
            const res = await axios.post(
                `${API_URL}/api/users/verify-otp`,
                { email, otp },
                { withCredentials: true }
            );
            setUser(res.data.user);
            return { success: true };
        } catch (error) {
            return {
                success: false,
                message: error.response?.data?.message || error.message || "Verification failed.",
            };
        }
    };

    // ── Signup: Send Email OTP ─────────────────────────────────────────────────
    const sendSignupOtp = async ({ email, name, mobile }) => {
        return sendOtp(email, { purpose: "signup", name, mobile });
    };

    // ── Signup: Verify Email OTP + Create Account + Sign In ────────────────────
    const signup = async (userData) => {
        try {
            const res = await axios.post(
                `${API_URL}/api/users/signup`,
                userData,
                { withCredentials: true }
            );
            if (res.data.user) {
                setUser(res.data.user);
            }
            return { success: true, message: res.data.message };
        } catch (error) {
            return {
                success: false,
                message: error.response?.data?.message || error.message || "Signup failed.",
            };
        }
    };

    // ── Logout ─────────────────────────────────────────────────────────────────
    const logout = async () => {
        try {
            await axios.get(`${API_URL}/api/users/logout`, { withCredentials: true });
            setUser(null);
            router.push(ROUTES.HOME);
        } catch (error) {
            console.error("Logout failed:", error);
        }
    };

    return (
        <AuthContext.Provider
            value={{
                user,
                updateUser: setUser,
                login: loginWithPassword,
                loginWithOtp,
                sendOtp,
                resendOtp,
                sendSignupOtp,
                signup,
                logout,
                loading,
            }}
        >
            {children}
        </AuthContext.Provider>
    );
};

export const useAuth = () => useContext(AuthContext);
