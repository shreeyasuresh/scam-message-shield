"""Scam Message Shield - Streamlit app. Run with: streamlit run app.py"""
import csv
import html
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

import pandas as pd
import streamlit as st

from shield import calls
from shield.classifier import MODEL_PATH
from shield.database import (
    get_all_admin_data,
    get_supabase_client,
    get_user_dashboard_data,
    log_activity,
    log_scan,
)
from shield.explainer import explain
from shield.scoring import VERDICT_LABEL, analyze

st.set_page_config(page_title="Scam Message Shield", page_icon="🛡️", layout="centered")

st.session_state.setdefault("current_user", None)
st.session_state.setdefault("user_role", None)
st.session_state.setdefault("auth_step", "auth")
st.session_state.setdefault("pending_email", "")
st.session_state.setdefault("pending_phone", "")
st.session_state.setdefault("pending_name", "")
st.session_state.setdefault("session_disclaimer", False)
st.session_state.setdefault("debug_output", False)
st.session_state.setdefault("last-analysis", None)


def _secret(name, default=None):
    try:
        value = st.secrets.get(name)
    except Exception:
        value = None
    return value or os.getenv(name, default)


def _value(obj, name, default=None):
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _user_from_auth(user, session=None):
    metadata = _value(user, "user_metadata", {}) or {}
    return {
        "id": _value(user, "id"),
        "email": _value(user, "email", ""),
        "name": metadata.get("full_name") or metadata.get("name") or "",
        "phone": metadata.get("phone") or "",
        "is_verified": bool(
            _value(user, "email_confirmed_at") or _value(user, "confirmed_at")
        ),
        "user_metadata": metadata,
        "access_token": _value(session, "access_token"),
        "refresh_token": _value(session, "refresh_token"),
    }


def _set_authenticated_user(user, role, access_token=None, refresh_token=None):
    user = dict(user)
    access_token = access_token or user.pop("access_token", None)
    refresh_token = refresh_token or user.pop("refresh_token", None)
    st.session_state["current_user"] = user
    st.session_state["user_role"] = role
    st.session_state["supabase_access_token"] = access_token
    st.session_state["supabase_refresh_token"] = refresh_token


def _authenticated_supabase_client():
    client = get_supabase_client()
    access_token = st.session_state.get("supabase_access_token")
    refresh_token = st.session_state.get("supabase_refresh_token")
    if access_token and refresh_token:
        client.auth.set_session(access_token, refresh_token)
    return client


def _render_footer():
    st.markdown(
        """
        <footer class="custom-footer">
          <span class="footer-brand">Scam Shield • REVA University • 2026-27</span>
          <span class="footer-icons">
            <a class="footer-icon-link" href="mailto:ugcet2502536@reva.edu.in" title="Contact Us" aria-label="Contact Us">
              <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                <rect x="3" y="5" width="18" height="14" rx="2"></rect>
                <path d="m4 7 8 6 8-6"></path>
              </svg>
            </a>
            <a class="footer-icon-link" href="https://github.com/shreeyasuresh/scam-message-shield.git" target="_blank" rel="noopener noreferrer" title="GitHub Repository" aria-label="GitHub Repository">
              <svg viewBox="0 0 24 24" width="20" height="20" fill="currentColor" aria-hidden="true">
                <path d="M12 .5C5.65.5.5 5.65.5 12c0 5.08 3.29 9.39 7.86 10.91.57.1.78-.25.78-.55v-2.1c-3.19.69-3.86-1.35-3.86-1.35-.52-1.32-1.28-1.67-1.28-1.67-1.04-.71.08-.7.08-.7 1.15.08 1.75 1.18 1.75 1.18 1.02 1.74 2.67 1.24 3.32.95.1-.74.4-1.24.73-1.53-2.55-.29-5.23-1.28-5.23-5.68 0-1.25.45-2.28 1.18-3.09-.12-.29-.51-1.46.11-3.04 0 0 .96-.31 3.15 1.18a10.94 10.94 0 0 1 5.72 0c2.19-1.49 3.15-1.18 3.15-1.18.62 1.58.23 2.75.11 3.04.73.81 1.17 1.84 1.17 3.09 0 4.41-2.68 5.39-5.24 5.67.41.36.77 1.05.77 2.12v3.14c0 .3.21.66.79.55A11.51 11.51 0 0 0 23.5 12C23.5 5.65 18.35.5 12 .5Z"></path>
              </svg>
            </a>
          </span>
        </footer>
        """,
        unsafe_allow_html=True,
    )


def _render_password_autocomplete():
    st.html(
        """
        <div style="height:0;overflow:hidden" aria-hidden="true"></div>
        <script>
        (() => {
          const applyAutocomplete = () => {
            document.querySelectorAll('input').forEach((input) => {
              const label = input.getAttribute('aria-label') || '';
              if (/email/i.test(label)) {
                input.name = 'email';
                input.autocomplete = 'username';
                input.setAttribute('autocomplete', 'username');
              }
            });
            const passwordInputs = Array.from(
              document.querySelectorAll('input[type="password"]')
            );
            passwordInputs.forEach((input) => {
              input.name = 'password';
              const wrapper = input.closest('[class*="st-key-"]');
              const isSignup = wrapper && wrapper.className.includes('signup-password');
              const value = isSignup ? 'new-password' : 'current-password';
              input.autocomplete = value;
              input.setAttribute('autocomplete', value);
            });
          };
          applyAutocomplete();
          const observer = new MutationObserver(applyAutocomplete);
          observer.observe(document.body, { childList: true, subtree: true });
          window.setTimeout(() => observer.disconnect(), 2000);
        })();
        </script>
        """,
        unsafe_allow_javascript=True,
    )


def _render_auth_landing():
    left, right = st.columns([1.1, 1], gap="large")
    with left:
        st.markdown(
            """
            <section class="login-hero">
              <svg class="hero-sticker" viewBox="0 0 120 120" role="img" aria-label="Scam Message Shield">
                <defs><linearGradient id="landing-shield" x1="0" x2="1" y1="0" y2="1">
                  <stop offset="0" stop-color="#38BDF8"/><stop offset=".55" stop-color="#A78BFA"/>
                  <stop offset="1" stop-color="#F472B6"/>
                </linearGradient></defs>
                <path d="M60 7 103 23v31c0 27-18 48-43 60C35 102 17 81 17 54V23z"
                  fill="url(#landing-shield)" stroke="#E0F2FE" stroke-opacity=".8" stroke-width="4" stroke-linejoin="round"/>
                <path d="m39 59 14 14 29-31" fill="none" stroke="#fff" stroke-width="9"
                  stroke-linecap="round" stroke-linejoin="round"/>
                <circle cx="90" cy="30" r="8" fill="#FF4B6E"/>
              </svg>
              <h1 class="hero-title">Scam Message Shield</h1>
              <p class="hero-tagline">Paste. Check. Stay Safe.</p>
              <div class="feature-pills">
                <span class="feature-pill">🛡️ AI SMS, Link &amp; Call Fraud Detection</span>
                <span class="feature-pill">🌐 English • हिन्दी • ಕನ್ನಡ</span>
                <span class="feature-pill">🔒 Verified Access &amp; Cloud Audit Log</span>
              </div>
            </section>
            """,
            unsafe_allow_html=True,
        )

    with right:
        with st.container(border=True, key="auth-card"):
            if st.session_state.get("auth_step") == "verify":
                st.subheader("📩 Verify Your Email ID")
                st.write(
                    f"A verification code was sent to **{st.session_state['pending_email']}**. "
                    "Enter the code from your inbox to continue."
                )
                with st.form("verify-email-form", clear_on_submit=False):
                    otp = st.text_input("Verification code", max_chars=8, key="verification-otp")
                    verify_submitted = st.form_submit_button("✅ Verify Email ID", type="primary")
                if verify_submitted:
                    try:
                        client = get_supabase_client()
                        response = client.auth.verify_otp(
                            {
                                "email": st.session_state["pending_email"],
                                "token": otp.strip(),
                                "type": "email",
                            }
                        )
                        user = _value(response, "user")
                        auth_session = _value(response, "session")
                        if not user or not auth_session:
                            st.error("The code was rejected or email verification is not complete.")
                        else:
                            user_data = _user_from_auth(user, auth_session)
                            user_data["phone"] = st.session_state.get("pending_phone", "")
                            user_data["name"] = (
                                st.session_state.get("pending_name") or user_data["name"]
                            )
                            log_activity(user_data["email"], "email_verified")
                            _set_authenticated_user(user_data, "user")
                            st.session_state["auth_step"] = "auth"
                            st.rerun()
                    except Exception as error:
                        st.error(f"Email verification failed: {error}")
                if st.button("🔄 Resend Verification Code", key="resend-signup-otp"):
                    try:
                        get_supabase_client().auth.resend(
                            {
                                "type": "signup",
                                "email": st.session_state["pending_email"],
                            }
                        )
                        st.success("A new verification code was sent.")
                    except Exception as error:
                        st.error(f"Could not resend the verification code: {error}")
            else:
                login_tab, signup_tab, developer_tab = st.tabs(
                    ["🔑 User Log In", "✨ Create Account", "🛠️ Developer"]
                )
                with login_tab:
                    with st.form("user-login-form", clear_on_submit=False):
                        email = st.text_input("Email ID", key="login-email")
                        password = st.text_input(
                            "Password",
                            type="password",
                            key="login-password",
                        )
                        login_submitted = st.form_submit_button("🔑 User Log In", type="primary")
                    if login_submitted:
                        normalized_email = email.strip().lower()
                        try:
                            response = get_supabase_client().auth.sign_in_with_password(
                                {"email": normalized_email, "password": password}
                            )
                            user = _value(response, "user")
                            auth_session = _value(response, "session")
                            if not user or not auth_session:
                                log_activity(normalized_email, "login_failed")
                                st.error("Email ID or password is incorrect.")
                            elif not (
                                _value(user, "email_confirmed_at")
                                or _value(user, "confirmed_at")
                            ):
                                log_activity(normalized_email, "login_failed", "Email not verified")
                                st.warning("Verify your email address before logging in.")
                            else:
                                user_data = _user_from_auth(user, auth_session)
                                prior_session_id = (
                                    user_data["user_metadata"].get("active_session_id")
                                )
                                new_session_id = uuid.uuid4().hex
                                if prior_session_id:
                                    log_activity(
                                        normalized_email,
                                        "multi_session_disclaimer",
                                        "A new login superseded the previous active session.",
                                    )
                                    st.session_state["session_disclaimer"] = True
                                metadata = dict(user_data["user_metadata"])
                                metadata["active_session_id"] = new_session_id
                                client = get_supabase_client()
                                client.auth.set_session(
                                    user_data["access_token"],
                                    user_data["refresh_token"],
                                )
                                client.auth.update_user({"data": metadata})
                                log_activity(normalized_email, "login_success")
                                _set_authenticated_user(user_data, "user")
                                st.rerun()
                        except Exception as error:
                            log_activity(normalized_email, "login_failed", str(error)[:200])
                            st.error(f"Could not log in: {error}")

                with signup_tab:
                    with st.form("create-account-form", clear_on_submit=False):
                        full_name = st.text_input("Full Name", key="signup-name")
                        signup_email = st.text_input("Email ID", key="signup-email")
                        phone = st.text_input("Mobile Number", key="signup-phone")
                        signup_password = st.text_input(
                            "Password (minimum 6 characters)",
                            type="password",
                            key="signup-password",
                        )
                        signup_submitted = st.form_submit_button(
                            "✨ Create Account",
                            type="primary",
                        )
                    if signup_submitted:
                        normalized_email = signup_email.strip().lower()
                        log_activity(normalized_email, "signup_attempt")
                        if (
                            not full_name.strip()
                            or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", normalized_email)
                            or len(signup_password) < 6
                        ):
                            st.error("Enter your name, a valid email address, and a password of at least 6 characters.")
                        else:
                            try:
                                response = get_supabase_client().auth.sign_up(
                                    {
                                        "email": normalized_email,
                                        "password": signup_password,
                                        "options": {
                                            "data": {
                                                "full_name": full_name.strip(),
                                                "phone": phone.strip(),
                                            }
                                        },
                                    }
                                )
                                user = _value(response, "user")
                                identities = _value(user, "identities")
                                if user and identities is not None and len(identities) == 0:
                                    log_activity(
                                        normalized_email,
                                        "duplicate_account_disclaimer",
                                        phone.strip(),
                                    )
                                    st.error(
                                        "⚠️ Duplicate Account Disclaimer: This Email ID is already registered "
                                        "(even with a different mobile number). Please use User Log In."
                                    )
                                elif not user:
                                    st.error("Account creation did not return a user. Please try again.")
                                else:
                                    log_activity(normalized_email, "signup_success")
                                    st.session_state["auth_step"] = "verify"
                                    st.session_state["pending_email"] = normalized_email
                                    st.session_state["pending_phone"] = phone.strip()
                                    st.session_state["pending_name"] = full_name.strip()
                                    st.rerun()
                            except Exception as error:
                                error_text = str(error)
                                if any(
                                    marker in error_text.lower()
                                    for marker in ("already registered", "already exists", "duplicate")
                                ):
                                    log_activity(
                                        normalized_email,
                                        "duplicate_account_disclaimer",
                                        phone.strip(),
                                    )
                                    st.error(
                                        "⚠️ Duplicate Account Disclaimer: This Email ID is already registered "
                                        "(even with a different mobile number). Please use User Log In."
                                    )
                                else:
                                    st.error(f"Could not create account: {error}")

                with developer_tab:
                    with st.form("developer-login-form", clear_on_submit=False):
                        developer_email = st.text_input("Developer Email", key="developer-email")
                        developer_password = st.text_input(
                            "Developer Password",
                            type="password",
                            key="developer-password",
                        )
                        developer_submitted = st.form_submit_button(
                            "🛠️ Developer Log In",
                            type="primary",
                        )
                    if developer_submitted:
                        expected_email = _secret("DEV_EMAIL", "admin@scamshield.dev")
                        expected_password = _secret("DEV_PASSWORD", "DevShield@2026")
                        if (
                            secrets.compare_digest(
                                developer_email.strip().lower(),
                                str(expected_email).strip().lower(),
                            )
                            and secrets.compare_digest(developer_password, str(expected_password))
                        ):
                            log_activity(developer_email.strip().lower(), "developer_login")
                            _set_authenticated_user(
                                {
                                    "id": "developer",
                                    "email": developer_email.strip().lower(),
                                    "name": "Developer",
                                    "phone": "",
                                    "is_verified": True,
                                    "user_metadata": {},
                                },
                                "developer",
                            )
                            st.rerun()
                        else:
                            log_activity(
                                developer_email.strip().lower(),
                                "login_failed",
                                "Developer login rejected",
                            )
                            st.error("Developer email or password is incorrect.")

                st.caption(
                    "Your account is protected by email verification. Scam detections are informational "
                    "and can be wrong; verify important requests through official channels."
                )
                _render_password_autocomplete()

    _render_footer()
    st.stop()

if not MODEL_PATH.exists():
    with st.spinner("Preparing the message checker..."):
        import subprocess
        subprocess.run([sys.executable, "train.py"], check=True)

LANGS = {"English": "en", "हिन्दी": "hi", "ಕನ್ನಡ": "kn"}
UI = {
    "en": {
        "tagline": "Paste. Check. Stay Safe.",
        "steps": ["📋 1. Paste", "🔍 2. Check", "🛡️ 3. Stay Safe"],
        "sample": "Pick an example",
        "paste": "Your message",
        "placeholder": "Paste a text message here",
        "check": "🔍 Check Now",
        "empty": "Paste a message first.",
        "message_tab": "💬 Check Message / Link",
        "call_tab": "📞 Check Call",
        "why": "Why?",
        "actions": "What to do",
        "no_flags": "No warning signs found",
        "call_prompt": "Paste what the caller said",
        "recording": "Add a call recording (optional)",
        "transcribe": "🎙️ Transcribe",
        "call_sample": "☎️ Load call example",
        "call_hint": "Paste a call transcript or add a recording.",
        "big_text": "🔎 Big Text Mode",
        "listen": "🔊 Listen",
        "stop": "⏹️ Stop",
        "warn_family": "📲 Warn Family",
        "copied": "Copied! Ready to share.",
        "copy_failed": "Copy was blocked. Select the warning below to copy it.",
        "safe_word": "SAFE",
        "careful_word": "BE CAREFUL",
        "scam_word": "SCAM! DO NOT TRUST",
        "under_hood": "⚙️ Under the Hood (For Judges)",
        "ai_toggle": "Use AI explanation (sends message text to Anthropic)",
        "ai_missing": "AI is unavailable; the built-in offline explanation is used.",
        "metrics_missing": "Model metrics file is unavailable.",
        "metrics": "Model test metrics",
        "score_details": "Score details",
        "ml_score": "Message pattern",
        "rule_score": "Red-flag rules",
        "link_score": "Link checks",
    },
    "hi": {
        "tagline": "एक टैप में संदेश जाँचें",
        "steps": ["📋 1. डालें", "🔍 2. जाँचें", "🛡️ 3. सुरक्षित रहें"],
        "sample": "उदाहरण चुनें",
        "paste": "आपका संदेश",
        "placeholder": "यहाँ संदेश चिपकाएँ",
        "check": "🔍 अभी जाँचें",
        "empty": "पहले संदेश डालें।",
        "message_tab": "💬 संदेश / लिंक जाँचें",
        "call_tab": "📞 कॉल जाँचें",
        "why": "क्यों?",
        "actions": "क्या करें",
        "no_flags": "कोई खतरे का संकेत नहीं मिला",
        "call_prompt": "कॉलर ने जो कहा, यहाँ लिखें",
        "recording": "कॉल रिकॉर्डिंग जोड़ें (वैकल्पिक)",
        "transcribe": "🎙️ लिखित रूप में बदलें",
        "call_sample": "☎️ कॉल का उदाहरण",
        "call_hint": "कॉल की बात लिखें या रिकॉर्डिंग जोड़ें।",
        "big_text": "🔎 बड़ा टेक्स्ट मोड",
        "listen": "🔊 सुनें",
        "stop": "⏹️ रोकें",
        "warn_family": "📲 परिवार को चेताएँ",
        "copied": "कॉपी हो गया! भेजने के लिए तैयार।",
        "copy_failed": "कॉपी नहीं हुआ। नीचे दिए संदेश को चुनकर कॉपी करें।",
        "safe_word": "सुरक्षित",
        "careful_word": "सावधान रहें",
        "scam_word": "ठगी! भरोसा न करें",
        "under_hood": "⚙️ तकनीकी जानकारी (जजों के लिए)",
        "ai_toggle": "AI से समझाएँ (संदेश Anthropic को भेजा जाएगा)",
        "ai_missing": "AI उपलब्ध नहीं है; ऑफ़लाइन नियम इस्तेमाल होंगे।",
        "metrics_missing": "मॉडल मेट्रिक्स फ़ाइल उपलब्ध नहीं है।",
        "metrics": "मॉडल जाँच के नतीजे",
        "score_details": "स्कोर की जानकारी",
        "ml_score": "संदेश का पैटर्न",
        "rule_score": "खतरे के संकेत",
        "link_score": "लिंक की जाँच",
    },
    "kn": {
        "tagline": "ಒಂದು ಟ್ಯಾಪ್‌ನಲ್ಲಿ ಸಂದೇಶ ಪರಿಶೀಲಿಸಿ",
        "steps": ["📋 1. ಅಂಟಿಸಿ", "🔍 2. ಪರಿಶೀಲಿಸಿ", "🛡️ 3. ಸುರಕ್ಷಿತವಾಗಿರಿ"],
        "sample": "ಉದಾಹರಣೆ ಆಯ್ಕೆಮಾಡಿ",
        "paste": "ನಿಮ್ಮ ಸಂದೇಶ",
        "placeholder": "ಸಂದೇಶವನ್ನು ಇಲ್ಲಿ ಅಂಟಿಸಿ",
        "check": "🔍 ಈಗ ಪರಿಶೀಲಿಸಿ",
        "empty": "ಮೊದಲು ಸಂದೇಶ ಅಂಟಿಸಿ.",
        "message_tab": "💬 ಸಂದೇಶ / ಲಿಂಕ್ ಪರಿಶೀಲಿಸಿ",
        "call_tab": "📞 ಕರೆ ಪರಿಶೀಲಿಸಿ",
        "why": "ಏಕೆ?",
        "actions": "ಏನು ಮಾಡಬೇಕು",
        "no_flags": "ಎಚ್ಚರಿಕೆಯ ಲಕ್ಷಣಗಳು ಕಂಡುಬಂದಿಲ್ಲ",
        "call_prompt": "ಕರೆ ಮಾಡಿದವರು ಹೇಳಿದ್ದನ್ನು ಇಲ್ಲಿ ಹಾಕಿ",
        "recording": "ಕರೆ ರೆಕಾರ್ಡಿಂಗ್ ಸೇರಿಸಿ (ಐಚ್ಛಿಕ)",
        "transcribe": "🎙️ ಪಠ್ಯಕ್ಕೆ ಬದಲಿಸಿ",
        "call_sample": "☎️ ಕರೆ ಉದಾಹರಣೆ",
        "call_hint": "ಕರೆ ಪಠ್ಯ ಹಾಕಿ ಅಥವಾ ರೆಕಾರ್ಡಿಂಗ್ ಸೇರಿಸಿ.",
        "big_text": "🔎 ದೊಡ್ಡ ಅಕ್ಷರ ಮೋಡ್",
        "listen": "🔊 ಕೇಳಿ",
        "stop": "⏹️ ನಿಲ್ಲಿಸಿ",
        "warn_family": "📲 ಕುಟುಂಬಕ್ಕೆ ಎಚ್ಚರಿಸಿ",
        "copied": "ನಕಲಿಸಲಾಗಿದೆ! ಹಂಚಲು ಸಿದ್ಧ.",
        "copy_failed": "ನಕಲು ಆಗಲಿಲ್ಲ. ಕೆಳಗಿನ ಸಂದೇಶವನ್ನು ಆಯ್ಕೆ ಮಾಡಿ ನಕಲಿಸಿ.",
        "safe_word": "ಸುರಕ್ಷಿತ",
        "careful_word": "ಎಚ್ಚರಿಕೆಯಿಂದಿರಿ",
        "scam_word": "ವಂಚನೆ! ನಂಬಬೇಡಿ",
        "under_hood": "⚙️ ತಾಂತ್ರಿಕ ಮಾಹಿತಿ (ನಿರ್ಣಾಯಕರಿಗೆ)",
        "ai_toggle": "AI ವಿವರಣೆ ಬಳಸಿ (ಸಂದೇಶ Anthropic ಗೆ ಹೋಗುತ್ತದೆ)",
        "ai_missing": "AI ಲಭ್ಯವಿಲ್ಲ; ಆಫ್‌ಲೈನ್ ನಿಯಮಗಳನ್ನು ಬಳಸಲಾಗುತ್ತದೆ.",
        "metrics_missing": "ಮಾದರಿ ಮೆಟ್ರಿಕ್ಸ್ ಫೈಲ್ ಲಭ್ಯವಿಲ್ಲ.",
        "metrics": "ಮಾದರಿ ಪರೀಕ್ಷಾ ಫಲಿತಾಂಶಗಳು",
        "score_details": "ಅಂಕದ ವಿವರಗಳು",
        "ml_score": "ಸಂದೇಶ ಮಾದರಿ",
        "rule_score": "ಎಚ್ಚರಿಕೆ ಲಕ್ಷಣಗಳು",
        "link_score": "ಲಿಂಕ್ ಪರಿಶೀಲನೆ",
    },
}

RULE_SUMMARIES = {
    "urgency": {
        "en": "They are rushing you to act quickly.",
        "hi": "वे आपको जल्दी कदम उठाने का दबाव देते हैं।",
        "kn": "ಅವರು ಬೇಗ ಕ್ರಮ ಕೈಗೊಳ್ಳಲು ಒತ್ತಡ ಹಾಕುತ್ತಾರೆ.",
    },
    "account_threat": {
        "en": "They threaten to block your account.",
        "hi": "वे खाता बंद करने की धमकी देते हैं।",
        "kn": "ಖಾತೆ ಬ್ಲಾಕ್ ಮಾಡುವ ಬೆದರಿಕೆ ಹಾಕುತ್ತಾರೆ.",
    },
    "kyc": {
        "en": "They use a KYC update request.",
        "hi": "वे KYC अपडेट का बहाना बनाते हैं।",
        "kn": "ಅವರು KYC ಅಪ್‌ಡೇಟ್ ನೆಪ ಬಳಸುತ್ತಾರೆ.",
    },
    "credential_request": {
        "en": "They ask for your secret OTP or PIN.",
        "hi": "वे आपका गुप्त OTP या PIN माँगते हैं।",
        "kn": "ನಿಮ್ಮ ರಹಸ್ಯ OTP ಅಥವಾ PIN ಕೇಳುತ್ತಾರೆ.",
    },
    "fee_demand": {
        "en": "They ask for money before delivering a promise.",
        "hi": "वे वादे से पहले पैसे माँगते हैं।",
        "kn": "ಭರವಸೆ ಈಡೇರಿಸುವ ಮೊದಲು ಹಣ ಕೇಳುತ್ತಾರೆ.",
    },
    "prize": {
        "en": "They promise a prize you did not enter.",
        "hi": "वे ऐसे इनाम का वादा करते हैं जिसमें आपने भाग नहीं लिया।",
        "kn": "ನೀವು ಸೇರದ ಬಹುಮಾನದ ಭರವಸೆ ನೀಡುತ್ತಾರೆ.",
    },
    "loan_offer": {
        "en": "A fast, easy loan offer may be bait.",
        "hi": "तुरंत आसान लोन का वादा लालच हो सकता है।",
        "kn": "ತಕ್ಷಣದ ಸುಲಭ ಸಾಲದ ಆಮಿಷ ಇರಬಹುದು.",
    },
    "legal_threat": {
        "en": "They use a police or arrest threat.",
        "hi": "वे पुलिस या गिरफ़्तारी की धमकी देते हैं।",
        "kn": "ಪೊಲೀಸ್ ಅಥವಾ ಬಂಧನದ ಬೆದರಿಕೆ ಹಾಕುತ್ತಾರೆ.",
    },
    "remote_access": {
        "en": "They ask you to install a remote-control app.",
        "hi": "वे रिमोट कंट्रोल ऐप इंस्टॉल करने को कहते हैं।",
        "kn": "ರಿಮೋಟ್ ನಿಯಂತ್ರಣ ಆ್ಯಪ್ ಇನ್‌ಸ್ಟಾಲ್ ಮಾಡಲು ಕೇಳುತ್ತಾರೆ.",
    },
    "contact_unknown": {
        "en": "They push you to an unknown phone or chat.",
        "hi": "वे अनजान नंबर या चैट पर बुलाते हैं।",
        "kn": "ಅಪರಿಚಿತ ಫೋನ್ ಅಥವಾ ಚಾಟ್‌ಗೆ ಕರೆಯುತ್ತಾರೆ.",
    },
    "task_job": {
        "en": "They promise easy money for simple online work.",
        "hi": "वे आसान ऑनलाइन काम से कमाई का वादा करते हैं।",
        "kn": "ಸರಳ ಆನ್‌ಲೈನ್ ಕೆಲಸಕ್ಕೆ ಸುಲಭ ಹಣದ ಭರವಸೆ ನೀಡುತ್ತಾರೆ.",
    },
    "refund_mistake": {
        "en": "They use a refund or mistaken-payment story.",
        "hi": "वे रिफंड या गलती से पैसे आने की कहानी बताते हैं।",
        "kn": "ರಿಫಂಡ್ ಅಥವಾ ತಪ್ಪಾಗಿ ಬಂದ ಹಣದ ಕಥೆ ಹೇಳುತ್ತಾರೆ.",
    },
    "family_emergency": {
        "en": "They say a relative urgently needs money.",
        "hi": "वे कहते हैं कि रिश्तेदार को तुरंत पैसे चाहिए।",
        "kn": "ಸಂಬಂಧಿಗೆ ತುರ್ತಾಗಿ ಹಣ ಬೇಕೆಂದು ಹೇಳುತ್ತಾರೆ.",
    },
    "impersonation": {
        "en": "They may be pretending to be an official.",
        "hi": "वे किसी अधिकारी होने का नाटक कर सकते हैं।",
        "kn": "ಅಧಿಕಾರಿ ಎಂದು ನಟಿಸುತ್ತಿರಬಹುದು.",
    },
}

LINK_SUMMARIES = {
    "shortener": ("Shortened link hides its real destination.", "छोटा लिंक असली पता छिपाता है।", "ಚಿಕ್ಕ ಲಿಂಕ್ ನಿಜವಾದ ವಿಳಾಸ ಮರೆಮಾಡುತ್ತದೆ."),
    "ip": ("This link uses a number address.", "इस लिंक में नंबर वाला पता है।", "ಈ ಲಿಂಕ್ ಸಂಖ್ಯೆಯ ವಿಳಾಸ ಬಳಸುತ್ತದೆ."),
    "lookalike": ("This address imitates a trusted name.", "यह पता भरोसेमंद नाम की नकल करता है।", "ಈ ವಿಳಾಸ ನಂಬಿಕೆಯ ಹೆಸರನ್ನು ಹೋಲುತ್ತದೆ."),
    "typosquat": ("This address looks like a copycat.", "यह पता नकली साइट जैसा दिखता है।", "ಈ ವಿಳಾಸ ನಕಲಿ ತಾಣದಂತೆ ಕಾಣುತ್ತದೆ."),
    "tld": ("This website ending is often abused.", "वेबसाइट का यह अंत अक्सर गलत कामों में आता है।", "ಈ ವೆಬ್‌ಸೈಟ್ ಅಂತ್ಯವನ್ನು ದುರುಪಯೋಗ ಮಾಡಬಹುದು."),
    "keywords": ("The address uses bait words.", "पते में लालच देने वाले शब्द हैं।", "ವಿಳಾಸದಲ್ಲಿ ಆಮಿಷದ ಪದಗಳಿವೆ."),
    "hyphens": ("The address has many hyphens.", "पते में कई हाइफ़न हैं।", "ವಿಳಾಸದಲ್ಲಿ ಹಲವು ಹೈಫನ್‌ಗಳಿವೆ."),
    "http": ("This link is not using HTTPS.", "यह लिंक HTTPS का उपयोग नहीं करता।", "ಈ ಲಿಂಕ್ HTTPS ಬಳಸುತ್ತಿಲ್ಲ."),
    "punycode": ("Special letters disguise this address.", "खास अक्षर इस पते को छिपाते हैं।", "ವಿಶೇಷ ಅಕ್ಷರಗಳು ಈ ವಿಳಾಸವನ್ನು ಮರೆಮಾಡುತ್ತವೆ."),
    "at_sign": ("An @ sign can disguise a fake site.", "@ चिन्ह नकली साइट को छिपा सकता है।", "@ ಚಿಹ್ನೆ ನಕಲಿ ತಾಣವನ್ನು ಮರೆಮಾಡಬಹುದು."),
}

ACTION_TILES = {
    "no_click": {
        "icon": "🚫",
        "label": {"en": "Don't Click", "hi": "लिंक न खोलें", "kn": "ಲಿಂಕ್ ಒತ್ತಬೇಡಿ"},
        "short": {"en": "Avoid links in this message.", "hi": "इस संदेश के लिंक न खोलें।", "kn": "ಈ ಸಂದೇಶದ ಲಿಂಕ್ ತೆರೆಯಬೇಡಿ."},
    },
    "no_share": {
        "icon": "🔒",
        "label": {"en": "No OTP", "hi": "OTP न बताएँ", "kn": "OTP ಹಂಚಬೇಡಿ"},
        "short": {"en": "Keep OTPs and PINs private.", "hi": "OTP और PIN गोपनीय रखें।", "kn": "OTP ಮತ್ತು PIN ರಹಸ್ಯವಾಗಿಡಿ."},
    },
    "no_pay": {
        "icon": "💸",
        "label": {"en": "Don't Pay", "hi": "पैसे न भेजें", "kn": "ಹಣ ಕಳುಹಿಸಬೇಡಿ"},
        "short": {"en": "Don't pay fees to claim money.", "hi": "पैसे पाने के लिए फ़ीस न दें।", "kn": "ಹಣ ಪಡೆಯಲು ಶುಲ್ಕ ಕೊಡಬೇಡಿ."},
    },
    "no_install": {
        "icon": "📵",
        "label": {"en": "Don't Install", "hi": "ऐप न डालें", "kn": "ಆ್ಯಪ್ ಹಾಕಬೇಡಿ"},
        "short": {"en": "Avoid apps requested by a sender.", "hi": "भेजने वाले के कहने पर ऐप न डालें।", "kn": "ಕಳುಹಿಸಿದವರು ಹೇಳಿದ ಆ್ಯಪ್ ಹಾಕಬೇಡಿ."},
    },
    "hang_up": {
        "icon": "📞",
        "label": {"en": "Hang Up", "hi": "कॉल काटें", "kn": "ಕರೆ ಕಟ್ ಮಾಡಿ"},
        "short": {"en": "End the call and tell family.", "hi": "कॉल काटें और घरवालों को बताएँ।", "kn": "ಕರೆ ಕಟ್ ಮಾಡಿ ಮನೆಯವರಿಗೆ ತಿಳಿಸಿ."},
    },
    "call_bank": {
        "icon": "🏦",
        "label": {"en": "Call Your Bank", "hi": "बैंक को कॉल करें", "kn": "ಬ್ಯಾಂಕ್‌ಗೆ ಕರೆ ಮಾಡಿ"},
        "short": {"en": "Use the number on your card.", "hi": "कार्ड पर दिया नंबर इस्तेमाल करें।", "kn": "ಕಾರ್ಡ್‌ನಲ್ಲಿರುವ ಸಂಖ್ಯೆಗೆ ಕರೆ ಮಾಡಿ."},
    },
    "report": {
        "icon": "🆘",
        "label": {"en": "Call 1930", "hi": "1930 पर कॉल करें", "kn": "1930ಕ್ಕೆ ಕರೆ ಮಾಡಿ"},
        "short": {"en": "Report scams to cybercrime helpline 1930.", "hi": "ठगी की शिकायत 1930 पर करें।", "kn": "ವಂಚನೆಯನ್ನು 1930ಕ್ಕೆ ವರದಿ ಮಾಡಿ."},
    },
    "verify": {
        "icon": "🔎",
        "label": {"en": "Verify First", "hi": "पहले जाँचें", "kn": "ಮೊದಲು ಪರಿಶೀಲಿಸಿ"},
        "short": {"en": "Use the official app or number.", "hi": "आधिकारिक ऐप या नंबर से जाँचें।", "kn": "ಅಧಿಕೃತ ಆ್ಯಪ್ ಅಥವಾ ಸಂಖ್ಯೆಯಿಂದ ಪರಿಶೀಲಿಸಿ."},
    },
    "stay_alert": {
        "icon": "🛡️",
        "label": {"en": "Stay Alert", "hi": "सतर्क रहें", "kn": "ಎಚ್ಚರದಿಂದಿರಿ"},
        "short": {"en": "Keep your OTPs and PINs private.", "hi": "OTP और PIN गोपनीय रखें।", "kn": "OTP ಮತ್ತು PIN ರಹಸ್ಯವಾಗಿಡಿ."},
    },
}

FLAG_ICONS = {
    "urgency": "⏱️", "account_threat": "🔒", "kyc": "🪪", "credential_request": "🔑",
    "fee_demand": "💸", "prize": "🎁", "loan_offer": "💰", "legal_threat": "⚖️",
    "remote_access": "📵", "contact_unknown": "📲", "task_job": "💼", "refund_mistake": "↩️",
    "family_emergency": "🆘", "impersonation": "🎭",
}

CALL_SAMPLE = (
    "Hello sir, I am calling from the cyber crime department. Your Aadhaar is linked to a money laundering case. "
    "Do not disconnect the call. To verify, install AnyDesk and transfer the money to an RBI safe account immediately."
)


@st.cache_data
def load_samples():
    path = Path("tests/demo_messages.csv")
    if not path.exists():
        return []
    with path.open(encoding="utf-8", newline="") as sample_file:
        return [(row["text"], row["expected"]) for row in csv.DictReader(sample_file)]


def _sample_containing(samples, expected, phrase):
    return next(
        (text for text, label in samples if label == expected and phrase.lower() in text.lower()),
        "",
    )


def _highlight_message(text: str, result) -> str:
    candidates = []
    for flag in result.flags:
        evidence = flag.get("evidence", "")
        if evidence:
            candidates.append((evidence, 2 if flag.get("critical") else 1))
    for link in result.links:
        if link.get("url") and any(flag["id"] != "official" for flag in link["flags"]):
            candidates.append((link["url"], 1))

    spans = []
    for phrase, priority in candidates:
        for match in re.finditer(re.escape(phrase), text, flags=re.IGNORECASE):
            spans.append((match.start(), match.end(), priority))
    spans.sort(key=lambda span: (span[0], -span[2], -(span[1] - span[0])))

    parts = []
    cursor = 0
    for start, end, priority in spans:
        if start < cursor:
            continue
        color = "red" if priority == 2 else "amber"
        parts.append(html.escape(text[cursor:start]))
        parts.append(f'<mark class="trigger-{color}">{html.escape(text[start:end])}</mark>')
        cursor = end
    parts.append(html.escape(text[cursor:]))
    return "".join(parts)


def _findings(result, lang):
    findings = []
    for flag in result.flags:
        findings.append({
            "icon": FLAG_ICONS.get(flag["id"], "⚠️"),
            "title": flag["title"][lang],
            "summary": RULE_SUMMARIES.get(flag["id"], {}).get(lang, flag["title"][lang]),
            "evidence": flag.get("evidence", ""),
            "critical": flag.get("critical", False),
        })
    for link in result.links:
        for flag in link["flags"]:
            if flag["id"] == "official":
                continue
            summaries = {
                "en": LINK_SUMMARIES.get(flag["id"], ("Check this web address.", "", ""))[0],
                "hi": LINK_SUMMARIES.get(flag["id"], ("", "इस वेब पते की जाँच करें।", ""))[1],
                "kn": LINK_SUMMARIES.get(flag["id"], ("", "", "ಈ ವೆಬ್ ವಿಳಾಸ ಪರಿಶೀಲಿಸಿ."))[2],
            }
            findings.append({
                "icon": "🔗",
                "title": link["domain"],
                "summary": summaries[lang],
                "evidence": link["url"],
                "critical": link["score"] >= 60,
            })
    return findings


def _warning_text(result, lang):
    if result.verdict == "safe":
        return {
            "en": "✅ Checked: no clear scam signs. Verify unexpected messages using an official number.",
            "hi": "✅ जाँच में ठगी के स्पष्ट संकेत नहीं मिले। अनपेक्षित संदेश आधिकारिक नंबर से जाँचें।",
            "kn": "✅ ವಂಚನೆಯ ಸ್ಪಷ್ಟ ಲಕ್ಷಣ ಕಂಡಿಲ್ಲ. ನಿರೀಕ್ಷೆಯಿಲ್ಲದ ಸಂದೇಶವನ್ನು ಅಧಿಕೃತ ಸಂಖ್ಯೆಯಿಂದ ಪರಿಶೀಲಿಸಿ.",
        }[lang]
    findings = _findings(result, lang)
    reason = findings[0]["evidence"] or findings[0]["title"] if findings else VERDICT_LABEL[result.verdict][lang]
    return {
        "en": f"⚠️ {VERDICT_LABEL[result.verdict]['en']}: “{reason}”. Don't click links or share OTPs. Verify officially.",
        "hi": f"⚠️ {VERDICT_LABEL[result.verdict]['hi']}: “{reason}”。 लिंक न खोलें, OTP न बताएँ। आधिकारिक रूप से जाँचें।",
        "kn": f"⚠️ {VERDICT_LABEL[result.verdict]['kn']}: “{reason}”. ಲಿಂಕ್ ಒತ್ತಬೇಡಿ, OTP ಹಂಚಬೇಡಿ. ಅಧಿಕೃತವಾಗಿ ಪರಿಶೀಲಿಸಿ.",
    }[lang]


def _legacy_action_component(speech_text, warning_text, lang, t):
    voice_lang = {"en": "en-IN", "hi": "hi-IN", "kn": "kn-IN"}[lang]
    payload = json.dumps(speech_text, ensure_ascii=False)
    payload = payload.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    warning_payload = json.dumps(warning_text, ensure_ascii=False)
    warning_payload = warning_payload.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    listen = html.escape(t["listen"])
    warn = html.escape(t["warn_family"])
    copied = json.dumps(t["copied"], ensure_ascii=False)
    failed = json.dumps(t["copy_failed"], ensure_ascii=False)
    warning_preview = html.escape(warning_text)

    st.iframe(
        f"""
        <div class="actions">
          <button id="listen-button" class="listen" type="button" onclick="readAdvice()" aria-label="{listen}">{listen}</button>
          <button class="share" type="button" onclick="copyWarning()" aria-label="{warn}">{warn}</button>
        </div>
        <div id="status" role="status" aria-live="polite"></div>
        <div class="preview">{warning_preview}</div>
        <script>
          const adviceText = {payload};
          const warningText = {warning_payload};
          const language = {json.dumps(voice_lang)};
          const languagePrefix = language.split("-")[0].toLowerCase();
          const listenLabel = {json.dumps(t["listen"], ensure_ascii=False)};
          const stopLabel = {json.dumps(t["stop"], ensure_ascii=False)};
          const speech = window.speechSynthesis;
          const listenButton = document.getElementById("listen-button");
          let availableVoices = speech ? speech.getVoices() : [];
          let voiceWaiters = [];
          let playbackRequested = false;
          let playbackToken = 0;
          function refreshVoices() {{
            if (!speech) return;
            availableVoices = speech.getVoices();
            if (availableVoices.length) {{
              const waiters = voiceWaiters;
              voiceWaiters = [];
              waiters.forEach(resolve => resolve(availableVoices));
            }}
          }}
          if (speech) {{
            window.speechSynthesis.onvoiceschanged = refreshVoices;
            refreshVoices();
          }}
          function loadVoices() {{
            if (!speech) return Promise.resolve([]);
            refreshVoices();
            if (availableVoices.length) return Promise.resolve(availableVoices);
            return new Promise(resolve => {{
              let timeout;
              const finish = voices => {{
                if (timeout) window.clearTimeout(timeout);
                voiceWaiters = voiceWaiters.filter(waiter => waiter !== finish);
                resolve(voices);
              }};
              voiceWaiters.push(finish);
              timeout = window.setTimeout(() => {{
                refreshVoices();
                finish(availableVoices);
              }}, 1200);
            }});
          }}
          function setListenButton(active) {{
            playbackRequested = active;
            listenButton.textContent = active ? stopLabel : listenLabel;
            listenButton.setAttribute("aria-label", active ? stopLabel : listenLabel);
          }}
          async function copyWarning() {{
            const status = document.getElementById("status");
            try {{
              await navigator.clipboard.writeText(warningText);
              status.textContent = {copied};
            }} catch (error) {{
              status.textContent = {failed};
            }}
          }}
          function readAdvice() {{
            const status = document.getElementById("status");
            if (!speech || typeof SpeechSynthesisUtterance === "undefined") {{
              status.textContent = "Speech playback is unavailable in this browser.";
              return;
            }}
            if (playbackRequested || speech.speaking) {{
              playbackToken += 1;
              speech.cancel();
              setListenButton(false);
              return;
            }}
            speech.cancel();
            status.textContent = "";
            const requestToken = ++playbackToken;
            setListenButton(true);
            loadVoices().then(voices => {{
              if (!playbackRequested || requestToken !== playbackToken) return;
              const voice = voices.find(item =>
                (item.lang || "").toLowerCase().startsWith(languagePrefix)
              ) || voices.find(item => {{
                const voiceLanguage = (item.lang || "").toLowerCase();
                return voiceLanguage.startsWith("en-in") || voiceLanguage.startsWith("en-us");
              }}) || voices[0];
              const utterance = new SpeechSynthesisUtterance(adviceText);
              if (voice) utterance.voice = voice;
              utterance.lang = language;
              utterance.onend = () => {{
                if (requestToken === playbackToken) setListenButton(false);
              }};
              utterance.onerror = () => {{
                if (requestToken === playbackToken) setListenButton(false);
              }};
              speech.speak(utterance);
            }});
          }}
        </script>
        <style>
          body {{ margin: 0; color: #F1F5F9; font: 400 14px Poppins, sans-serif; background: transparent; }}
          .actions {{ display: flex; flex-wrap: wrap; gap: 10px; }}
          button {{ padding: 12px 18px; border: 1px solid #FF7890; border-radius: 999px; color: #fff;
                    background: linear-gradient(100deg, #FF4B6E, #D946EF);
                    font: 700 15px Poppins, sans-serif; cursor: pointer; transition: transform .16s ease, box-shadow .16s ease; }}
          button:hover {{ transform: translateY(-2px); box-shadow: 0 7px 18px #FF4B6E55; }}
          button:focus-visible {{ outline: 3px solid #38BDF8; outline-offset: 3px; }}
          .listen {{ background: linear-gradient(100deg, #38BDF8, #6366F1); border-color: #7DD3FC; }}
          .share {{ background: linear-gradient(100deg, #10B981, #059669); border-color: #6EE7B7; }}
          #status {{ min-height: 18px; margin-top: 6px; color: #A7B3C5; font-size: 13px; }}
          .preview {{ padding: 10px 12px; border: 1px solid rgba(148, 163, 184, .18); border-radius: 14px;
                      background: rgba(19, 26, 42, .88); color: #CBD5E1; font-size: 12px; line-height: 1.45; }}
        </style>
        """,
        height=160,
        alt="Listen to safety steps or copy a warning for family",
    )


def _action_component(speech_text, warning_text, lang, t):
    current_user = st.session_state.get("current_user") or {}
    email = current_user.get("email", "")
    action_key = str(abs(hash(warning_text)))
    listen_column, warn_column = st.columns(2)
    if listen_column.button(t["listen"], key=f"listen-{action_key}"):
        log_activity(email, "listen_clicked")
        speech_payload = json.dumps(speech_text, ensure_ascii=False)
        speech_payload = (
            speech_payload.replace("<", "\\u003c")
            .replace(">", "\\u003e")
            .replace("&", "\\u0026")
        )
        voice_lang = {"en": "en-IN", "hi": "hi-IN", "kn": "kn-IN"}[lang]
        st.html(
            f"""
            <script>
            (() => {{
              const synth = window.speechSynthesis;
              if (!synth || typeof SpeechSynthesisUtterance === "undefined") return;
              const text = {speech_payload};
              const language = {json.dumps(voice_lang)};
              let spoken = false;
              const speak = () => {{
                if (spoken) return;
                spoken = true;
                const voices = synth.getVoices();
                const prefix = language.split("-")[0].toLowerCase();
                const voice = voices.find(item =>
                  (item.lang || "").toLowerCase().startsWith(prefix)
                ) || voices.find(item => {{
                  const locale = (item.lang || "").toLowerCase();
                  return locale.startsWith("en-in") || locale.startsWith("en-us");
                }}) || voices[0];
                const utterance = new SpeechSynthesisUtterance(text);
                if (voice) utterance.voice = voice;
                utterance.lang = language;
                synth.cancel();
                synth.speak(utterance);
              }};
              if (synth.getVoices().length) {{
                speak();
              }} else {{
                const onVoicesChanged = () => {{
                  synth.removeEventListener("voiceschanged", onVoicesChanged);
                  speak();
                }};
                synth.addEventListener("voiceschanged", onVoicesChanged);
                window.setTimeout(speak, 1200);
              }}
            }})();
            </script>
            """,
            unsafe_allow_javascript=True,
        )
    if warn_column.button(t["warn_family"], key=f"warn-family-{action_key}"):
        log_activity(email, "warn_family_clicked")
        st.info("The warning for your family is ready in the code block below.")
    st.code(warning_text, language=None)


def _render_result(text, result, lang, t):
    verdict_words = {
        "safe": t["safe_word"],
        "suspicious": t["careful_word"],
        "scam": t["scam_word"],
    }
    sticker_svg = {
        "safe": """<svg viewBox="0 0 120 120" aria-hidden="true"><path d="M60 7 101 23v31c0 26-17 46-41 59C36 100 19 80 19 54V23z" fill="#22C55E" stroke="#15803D" stroke-width="5"/><path d="m39 60 14 14 29-31" fill="none" stroke="#fff" stroke-linecap="round" stroke-linejoin="round" stroke-width="10"/></svg>""",
        "suspicious": """<svg viewBox="0 0 120 120" aria-hidden="true"><path d="M60 10 111 101H9z" fill="#FBBF24" stroke="#B45309" stroke-linejoin="round" stroke-width="6"/><path d="M60 39v29" stroke="#78350F" stroke-linecap="round" stroke-width="10"/><circle cx="60" cy="84" r="6" fill="#78350F"/></svg>""",
        "scam": """<svg viewBox="0 0 120 120" aria-hidden="true"><circle cx="60" cy="60" r="51" fill="#EF4444" stroke="#B91C1C" stroke-width="6"/><path d="M60 29v39" stroke="#fff" stroke-linecap="round" stroke-width="11"/><circle cx="60" cy="84" r="7" fill="#fff"/><path d="M22 98 98 22" stroke="#B91C1C" stroke-linecap="round" stroke-width="8"/></svg>""",
    }[result.verdict]
    st.markdown(
        f"""
        <section class="verdict-banner verdict-{result.verdict}">
          <div class="verdict-sticker">{sticker_svg}</div>
          <div><div class="verdict-word">{html.escape(verdict_words[result.verdict])}</div>
          <div class="verdict-translation">{html.escape(VERDICT_LABEL[result.verdict][lang])}</div></div>
        </section>
        """,
        unsafe_allow_html=True,
    )

    gauge_color = {"safe": "#10B981", "suspicious": "#F59E0B", "scam": "#EF4444"}[result.verdict]
    st.markdown(
        f"""
        <div class="gauge-card gauge-{result.verdict}" aria-label="{result.risk} out of 100">
          <div class="gauge-track"><div class="gauge-fill" style="width:{result.risk}%"></div></div>
          <span class="gauge-score" style="background:{gauge_color}">{result.risk}<small>/100</small></span>
        </div>
        """,
        unsafe_allow_html=True,
    )

    findings = _findings(result, lang)
    st.markdown(f'<h3 class="section-title">{html.escape(t["why"])}</h3>', unsafe_allow_html=True)
    if not findings:
        st.markdown(f'<div class="all-clear">🌟 {html.escape(t["no_flags"])}</div>', unsafe_allow_html=True)
    else:
        for start in range(0, len(findings), 2):
            columns = st.columns(2, gap="small")
            for column, finding in zip(columns, findings[start:start + 2]):
                mark_class = "trigger-red" if finding["critical"] else "trigger-amber"
                finding_class = "critical" if finding["critical"] else "caution"
                marked = (
                    f'<mark class="{mark_class}">{html.escape(finding["evidence"])}</mark>'
                    if finding["evidence"] else ""
                )
                with column:
                    st.markdown(
                        f"""
                        <article class="finding-chip {finding_class}">
                          <div class="finding-heading"><span>{finding["icon"]}</span>
                            <strong>{html.escape(finding["title"])}</strong></div>
                          <div class="finding-summary">{html.escape(finding["summary"])}</div>
                          {f'<div class="finding-evidence">{marked}</div>' if marked else ""}
                        </article>
                        """,
                        unsafe_allow_html=True,
                    )

    st.markdown(f'<h3 class="section-title">{html.escape(t["actions"])}</h3>', unsafe_allow_html=True)
    action_keys = list(dict.fromkeys(result.advice_keys))
    if result.verdict == "scam" and "report" in action_keys:
        action_keys = action_keys[:2] + ["report"]
    else:
        action_keys = action_keys[:3]
    fallback_actions = ["verify", "stay_alert", "no_share"]
    action_keys.extend(key for key in fallback_actions if key not in action_keys)
    action_keys = action_keys[:3]
    spoken_actions = []
    action_tiles = []
    for key in action_keys:
        tile = ACTION_TILES[key]
        label = tile["label"][lang]
        short = tile["short"][lang]
        spoken_actions.append(label + ". " + short)
        action_tiles.append(
            f'<article class="action-tile"><span class="action-icon">{tile["icon"]}</span>'
            f'<strong>{html.escape(label)}</strong><span>{html.escape(short)}</span></article>'
        )
    st.markdown(f'<div class="action-grid">{"".join(action_tiles)}</div>', unsafe_allow_html=True)

    speech_text = " ".join([verdict_words[result.verdict], *spoken_actions])
    _action_component(speech_text, _warning_text(result, lang), lang, t)

    with st.expander("🧩 View message highlights"):
        st.markdown(f'<div class="message-xray">{_highlight_message(text, result)}</div>', unsafe_allow_html=True)


has_key = bool(os.environ.get("ANTHROPIC_API_KEY"))
language_name = "English"
use_llm = False
big_text_mode = False
if st.session_state.get("current_user"):
    with st.sidebar:
        language_name = st.radio("Language", list(LANGS), key="language")
        use_llm = st.toggle(
            UI[LANGS[language_name]]["ai_toggle"],
            disabled=not has_key,
            key="use-llm",
        )
        if not has_key:
            st.caption(UI[LANGS[language_name]]["ai_missing"])
        big_text_mode = st.toggle(
            UI[LANGS[language_name]]["big_text"],
            key="big_text_mode",
        )
lang = LANGS[language_name]
t = UI[lang]

st.markdown(
    f"""
    <link href="https://fonts.googleapis.com/css2?family=Baloo+2:wght@400;500;600;700;800&family=Baloo+Tamma+2:wght@400;500;600;700&family=Playfair+Display:ital,wght@1,800&family=Poppins:wght@400;500;600;700;800&display=swap" rel="stylesheet">
    <style>
      :root {{
        --ink: #F1F5F9;
        --muted: #A7B3C5;
        --surface: #131A2A;
        --line: rgba(148, 163, 184, .18);
        --coral: #FF4B6E;
      }}
      .block-container {{ padding-top: 4.2rem !important; max-width: 1100px !important; }}
      a.header-anchor {{ display: none !important; }}
      body, .stApp, button, input, textarea, select, [role="combobox"], [role="option"] {{
        font-family: 'Poppins', 'Baloo 2', 'Baloo Tamma 2', sans-serif !important;
      }}
      .stApp {{ color: var(--ink); background: radial-gradient(ellipse at 50% 0%, #17213A 0%, #0B0F19 58%); }}
      section[data-testid="stSidebar"] {{
        background: #101726; border-right: 1px solid var(--line);
      }}
      p, label, li, textarea, input, [role="combobox"], [role="option"],
      [data-testid="stWidgetLabel"], [data-testid="stMarkdownContainer"] {{
        font-family: 'Poppins', 'Baloo 2', 'Baloo Tamma 2', sans-serif !important;
        font-weight: 400 !important; text-decoration: none !important;
      }}
      h1, h2, h3, h4, .hero-title, .section-title {{
        font-family: 'Playfair Display', 'Baloo 2', 'Baloo Tamma 2', serif !important;
        font-weight: 800 !important; font-style: italic !important;
        background: linear-gradient(90deg, #38BDF8, #A78BFA, #F472B6);
        -webkit-background-clip: text; background-clip: text;
        -webkit-text-fill-color: transparent; color: transparent;
      }}
      code, pre {{ font-family: 'Poppins', 'Baloo 2', 'Baloo Tamma 2', sans-serif !important; }}
      .hero {{ text-align: center; padding: 0 0 14px; }}
      .hero-sticker {{ display: block; width: 82px; height: 82px; margin: 0 auto 4px; filter: drop-shadow(0 0 18px #38BDF877); }}
      .hero-title {{ margin: 0; font-size: clamp(2.1rem, 6vw, 3rem) !important; line-height: 1.1; }}
      .hero-tagline {{ margin: 8px 0 16px; color: #B5C1D3; font-size: 1rem; }}
      .steps-row {{ display: flex; align-items: center; justify-content: center; gap: 10px; flex-wrap: wrap; margin: 8px 0 22px; }}
      .step-pill {{ padding: 8px 15px; border: 1px solid; border-radius: 999px; font-size: .9rem; font-weight: 700; white-space: nowrap; }}
      .step-one {{ color: #7DD3FC; border-color: #38BDF866; background: #38BDF814; box-shadow: 0 0 16px #38BDF822; }}
      .step-two {{ color: #C4B5FD; border-color: #A78BFA66; background: #A78BFA14; box-shadow: 0 0 16px #A78BFA22; }}
      .step-three {{ color: #6EE7B7; border-color: #10B98166; background: #10B98114; box-shadow: 0 0 16px #10B98122; }}
      .st-key-auth-card {{
        margin: 0 auto 24px; padding: 32px 28px; border: 1px solid rgba(167, 139, 250, .35);
        border-radius: 24px; background: rgba(19, 26, 42, .92);
        box-shadow: 0 16px 48px rgba(0, 0, 0, .6), 0 0 28px #38BDF822;
      }}
      .login-hero {{ padding: 32px 12px; text-align: center; }}
      .login-hero .hero-sticker {{ width: 120px; height: 120px; }}
      .feature-pills {{ display: flex; flex-direction: column; align-items: center; gap: 12px; margin-top: 26px; }}
      .feature-pill {{ padding: 10px 16px; border: 1px solid #A78BFA66; border-radius: 999px;
        background: linear-gradient(110deg, #38BDF814, #A78BFA18, #F472B614);
        color: #DCE7F5; box-shadow: 0 0 18px #A78BFA18; }}
      .developer-badge {{ display: inline-block; padding: 8px 14px; border: 1px solid #38BDF899;
        border-radius: 999px; background: linear-gradient(100deg, #38BDF822, #A78BFA22, #F472B622);
        color: #BAE6FD; box-shadow: 0 0 20px #38BDF833; font-weight: 700; }}
      .profile-avatar {{ display: inline-flex; width: 48px; height: 48px; align-items: center;
        justify-content: center; border: 1px solid #7DD3FC; border-radius: 50%;
        background: linear-gradient(135deg, #38BDF8, #8B5CF6, #EC4899);
        color: #fff; box-shadow: 0 0 20px #8B5CF688; font-size: 1.25rem; font-weight: 800; }}
      .verify-success-banner {{
        margin: 10px 0 18px; padding: 14px 18px; border: 1px solid #10B98188; border-left: 5px solid #10B981;
        border-radius: 16px; background: #10B98118; color: #6EE7B7; text-align: center;
        box-shadow: 0 0 26px #10B98133; font-weight: 600;
      }}
      .st-key-message-card, .st-key-call-card {{
        padding: 20px 22px; border: 1px solid rgba(148, 163, 184, .18); border-radius: 20px;
        background: rgba(19, 26, 42, .85); box-shadow: 0 18px 48px #02061766, inset 0 1px #ffffff08;
      }}
      .st-key-message-card label, .st-key-call-card label {{ color: #D7E0ED !important; }}
      .st-key-message-card textarea, .st-key-call-card textarea {{
        border-radius: 14px !important; border-color: #3A465C !important; background: #0B0F19 !important;
        color: #F1F5F9 !important; caret-color: #FF4B6E;
      }}
      .st-key-message-card [data-baseweb="select"] > div {{
        border-radius: 14px !important; border-color: #3A465C !important; background: #0B0F19 !important;
        color: #F1F5F9 !important;
      }}
      div.stButton > button {{
        border: 1px solid #FF7890; border-radius: 999px; background: linear-gradient(100deg, #FF4B6E, #D946EF);
        color: #fff; font-weight: 700 !important; min-height: 46px;
        transition: transform .16s ease, box-shadow .16s ease, filter .16s ease;
      }}
      div.stButton > button:hover {{ filter: brightness(1.12); transform: translateY(-2px); box-shadow: 0 8px 24px #FF4B6E55; }}
      div.stButton > button:focus-visible {{ outline: 3px solid #38BDF8; outline-offset: 3px; }}
      .st-key-message-card div.stButton > button {{ min-height: 58px; font-size: 1.12rem; }}
      .verdict-banner {{
        --verdict-color: #10B981;
        display: flex; align-items: center; justify-content: center; gap: 16px; margin: 18px 0 12px;
        padding: 16px 18px; border: 1px solid color-mix(in srgb, var(--verdict-color), transparent 55%);
        border-left: 5px solid var(--verdict-color); border-radius: 18px;
        background: color-mix(in srgb, var(--verdict-color), transparent 91%);
        box-shadow: 0 0 28px color-mix(in srgb, var(--verdict-color), transparent 86%);
      }}
      .verdict-suspicious {{ --verdict-color: #F59E0B; }}
      .verdict-scam {{ --verdict-color: #EF4444; }}
      .verdict-sticker svg {{ display: block; width: 92px; height: 92px; }}
      .verdict-word {{ color: var(--verdict-color); font: italic 800 clamp(1.3rem, 4vw, 2rem)/1.1 'Playfair Display','Baloo 2','Baloo Tamma 2',serif; }}
      .verdict-translation {{ margin-top: 5px; color: #CBD5E1; font-weight: 500; }}
      .gauge-card {{ display: flex; align-items: center; gap: 12px; margin: 12px 0 22px; padding: 8px 10px;
        border-radius: 999px; background: #131A2A; border: 1px solid var(--line); }}
      .gauge-track {{ flex: 1; height: 16px; overflow: hidden; border-radius: 999px; background: #273248; }}
      .gauge-fill {{ height: 100%; border-radius: inherit; box-shadow: 0 0 18px currentColor; }}
      .gauge-safe .gauge-fill {{ background: linear-gradient(90deg, #34D399, #10B981, #059669) !important; }}
      .gauge-suspicious .gauge-fill {{ background: linear-gradient(90deg, #FDE047, #F59E0B, #D97706) !important; }}
      .gauge-scam .gauge-fill {{ background: linear-gradient(90deg, #FB7185, #EF4444, #B91C1C) !important; }}
      .gauge-score {{ min-width: 58px; padding: 7px 10px; border-radius: 999px; color: #fff; text-align: center; font-weight: 700; }}
      .gauge-score small {{ margin-left: 2px; font-size: .68rem; }}
      .section-title {{ margin: 20px 0 10px; font-size: 1.28rem; }}
      .finding-chip {{ height: 100%; margin-bottom: 10px; padding: 12px 14px; border: 1px solid #EF44444D;
        border-radius: 16px; background: linear-gradient(135deg, #EF444412, #131A2A 72%); }}
      .finding-chip.caution {{ border-color: #F59E0B55; background: linear-gradient(135deg, #F59E0B12, #131A2A 72%); }}
      .finding-heading {{ display: flex; align-items: center; gap: 8px; color: #F1F5F9; }}
      .finding-heading strong {{ overflow-wrap: anywhere; }}
      .finding-summary {{ margin: 5px 0 0 28px; color: #B9C5D6; font-size: .88rem; line-height: 1.35; }}
      .finding-evidence {{ margin: 8px 0 0 28px; }}
      mark.trigger-red, mark.trigger-amber {{ padding: 3px 8px; border-radius: 999px; color: #FFE4E6; font-weight: 600; }}
      mark.trigger-red {{ background: #EF444433; border: 1px solid #EF444477; }}
      mark.trigger-amber {{ background: #F59E0B26; border: 1px solid #F59E0B77; color: #FDE68A; }}
      .all-clear {{ margin: 12px 0; padding: 16px; border: 1px solid #10B98166; border-radius: 18px;
        background: #10B98114; color: #6EE7B7; text-align: center; font-weight: 600; }}
      .action-tile {{ display: flex; height: 100%; min-height: 135px; flex-direction: column; align-items: center; justify-content: center;
        gap: 6px; padding: 12px 9px; border: 1px solid #38BDF844; border-radius: 18px;
        background: linear-gradient(150deg, #38BDF814, #131A2A 80%); text-align: center; }}
      .action-grid {{ display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 10px; }}
      .action-tile:nth-child(2) {{ border-color: #A78BFA55; background: linear-gradient(150deg, #A78BFA18, #131A2A 80%); }}
      .action-tile:nth-child(3) {{ border-color: #10B98155; background: linear-gradient(150deg, #10B98118, #131A2A 80%); }}
      .action-icon {{ font-size: 1.9rem; }} .action-tile strong {{ color: #E2E8F0; }}
      .action-tile span:last-child {{ color: #A7B3C5; font-size: .8rem; line-height: 1.25; }}
      .message-xray {{ max-height: 180px; overflow-y: auto; padding: 14px; border: 1px solid var(--line);
        border-radius: 16px; background: #0B0F19; color: #D8E1EE; white-space: pre-wrap; overflow-wrap: anywhere; line-height: 1.6; }}
      .custom-footer {{ display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 9px;
        margin-top: 26px; padding: 14px 18px; border: 1px solid var(--line); border-radius: 16px;
        background: rgba(19, 26, 42, .72); color: #A7B3C5; text-align: center; font-size: .84rem; font-weight: 500; }}
      .footer-brand {{ color: #CBD5E1; }}
      .footer-icons {{ display: flex; align-items: center; justify-content: center; gap: 16px; }}
      .footer-icon-link {{ display: inline-flex; align-items: center; justify-content: center; padding: 4px;
        border-radius: 8px; text-decoration: none !important; }}
      .footer-icon-link svg {{ width: 20px; height: 20px; color: #38BDF8; transition: transform 0.2s ease, color 0.2s ease; }}
      .footer-icon-link:hover svg {{ transform: scale(1.12); color: #7DD3FC; filter: drop-shadow(0 0 8px #38BDF899); }}
      .footer-icon-link:focus-visible {{ outline: 2px solid #38BDF8; outline-offset: 3px; }}
      footer:not(.custom-footer) {{ visibility: hidden; }}
      @media (max-width: 640px) {{
        .hero-sticker {{ width: 76px; height: 76px; }}
        .st-key-message-card, .st-key-call-card {{ padding: 14px; }}
        .custom-footer {{ gap: 7px 9px; padding: 13px 10px; }}
        .verdict-sticker svg {{ width: 74px; height: 74px; }}
        .action-tile {{ min-height: 150px; }}
      }}
    </style>
    """,
    unsafe_allow_html=True,
)

if big_text_mode:
    st.markdown(
        """
        <style>
          html { font-size: 1.25rem !important; }
          [data-testid="stAppViewContainer"] p, [data-testid="stAppViewContainer"] label,
          [data-testid="stAppViewContainer"] li, [data-testid="stAppViewContainer"] textarea {
            font-size: 1.25rem !important; line-height: 1.55 !important;
          }
          [data-baseweb="select"] [role="combobox"], [data-testid="stTextInput"] input {
            font-size: 1.25rem !important;
          }
          div.stButton > button { min-height: 56px !important; font-size: 1.25rem !important; }
          .finding-chip, .action-tile { padding: 18px !important; }
        </style>
        """,
        unsafe_allow_html=True,
    )

if (
    not st.session_state.get("current_user")
    or st.session_state.get("user_role") not in {"user", "developer"}
):
    st.markdown(
        '<style>[data-testid="stSidebar"] { display: none !important; }</style>',
        unsafe_allow_html=True,
    )
    st.session_state["current_user"] = None
    st.session_state["user_role"] = None
    _render_auth_landing()
    _render_footer()
    st.stop()

current_user = st.session_state.get("current_user")
if current_user:
    with st.container(horizontal=True, horizontal_alignment="right"):
        with st.popover(f"👤 {current_user['name']}"):
            st.markdown(
                f'<span class="profile-avatar">{html.escape(str(current_user.get("name") or "U")[:1].upper())}</span>',
                unsafe_allow_html=True,
            )
            st.subheader(current_user.get("name") or "Scam Shield User")
            st.caption(current_user.get("email", ""))
            st.caption(f"Phone: {current_user.get('phone') or 'Not provided'}")
            role = st.session_state.get("user_role")
            st.success("🛠️ Developer" if role == "developer" else "✅ Verified")

            dashboard = get_user_dashboard_data(current_user.get("email", ""))
            scans = dashboard["scans"]
            activities = dashboard["activities"]
            if dashboard["error"]:
                st.warning(f"Cloud profile stats are unavailable: {dashboard['error']}")
            stat_columns = st.columns(3)
            stat_columns[0].metric("Total Scans", dashboard["total_scans"])
            stat_columns[1].metric("Scams Flagged", dashboard["scams_flagged"])
            stat_columns[2].metric("Total Logins", dashboard["total_logins"])

            st.caption("Recent scans and activity")
            recent_items = sorted(
                [
                    {"created_at": row.get("created_at", ""), "description": (
                        f"Scan · {row.get('verdict', 'Unknown')} "
                        f"({row.get('risk_score', 0)}/100)"
                    )}
                    for row in scans[:5]
                ] + [
                    {"created_at": row.get("created_at", ""), "description": row.get("event_type", "Activity")}
                    for row in activities[:5]
                ],
                key=lambda row: row["created_at"],
                reverse=True,
            )[:5]
            for item in recent_items:
                st.write(f"{item['created_at']} · {item['description']}")
            if not recent_items:
                st.caption("No account activity yet.")

            if role == "developer":
                st.caption("Developer identity is managed by the deployment secrets.")
            else:
                with st.form("profile-edit-form", clear_on_submit=False):
                    display_name = st.text_input(
                        "Edit display name",
                        value=current_user.get("name", ""),
                        key="profile-display-name",
                    )
                    profile_submitted = st.form_submit_button("Save profile")
                if profile_submitted:
                    try:
                        client = _authenticated_supabase_client()
                        response = client.auth.update_user(
                            {"data": {"full_name": display_name.strip()}}
                        )
                        updated_user = _value(response, "user")
                        if updated_user:
                            updated_data = _user_from_auth(updated_user)
                            updated_data["access_token"] = st.session_state.get("supabase_access_token")
                            updated_data["refresh_token"] = st.session_state.get("supabase_refresh_token")
                            _set_authenticated_user(updated_data, role)
                        log_activity(current_user["email"], "profile_updated")
                        st.success("Display name updated.")
                        st.rerun()
                    except Exception as error:
                        st.error(f"Could not update your profile: {error}")
                if st.button("Send Password Reset Email", key="password-reset"):
                    try:
                        get_supabase_client().auth.reset_password_for_email(
                            current_user["email"]
                        )
                        st.success("Password reset email sent.")
                    except Exception as error:
                        st.error(f"Could not send password reset email: {error}")
            if st.button("🚪 Log Out", key="logout"):
                log_activity(current_user.get("email"), "logout")
                st.session_state["current_user"] = None
                st.session_state["user_role"] = None
                st.session_state["supabase_access_token"] = None
                st.session_state["supabase_refresh_token"] = None
                st.session_state["auth_step"] = "auth"
                st.session_state["pending_email"] = ""
                st.rerun()
    if st.session_state.get("user_role") == "developer":
        st.markdown(
            '<div class="developer-badge">🛠️ DEVELOPER MODE</div>',
            unsafe_allow_html=True,
        )
    if st.session_state.get("session_disclaimer"):
        st.warning(
            "⚠️ Security Disclaimer: Another active login session for this Email ID was detected and superseded."
        )
        st.session_state["session_disclaimer"] = False

st.markdown(
    f"""
    <header class="hero">
      <svg class="hero-sticker" viewBox="0 0 120 120" role="img" aria-label="Friendly shield">
        <defs><linearGradient id="shield-fill" x1="0" x2="1" y1="0" y2="1">
          <stop offset="0" stop-color="#38BDF8"/><stop offset="1" stop-color="#A78BFA"/>
        </linearGradient></defs>
        <path d="M60 7 103 23v31c0 27-18 48-43 60C35 102 17 81 17 54V23z"
          fill="url(#shield-fill)" stroke="#E0F2FE" stroke-opacity=".8" stroke-width="4" stroke-linejoin="round"/>
        <path d="m39 59 14 14 29-31" fill="none" stroke="#fff" stroke-width="9"
          stroke-linecap="round" stroke-linejoin="round"/>
        <circle cx="90" cy="30" r="8" fill="#FF4B6E"/>
      </svg>
      <h1 class="hero-title">Scam Message Shield</h1>
      <p class="hero-tagline">{html.escape(UI[lang]["tagline"])}</p>
    </header>
    """,
    unsafe_allow_html=True,
)

step_classes = ["step-one", "step-two", "step-three"]
step_pills = "".join(
    f'<span class="step-pill {css_class}">{html.escape(step)}</span>'
    for step, css_class in zip(t["steps"], step_classes)
)
st.markdown(f'<div class="steps-row">{step_pills}</div>', unsafe_allow_html=True)

is_developer = st.session_state.get("user_role") == "developer"
if is_developer:
    tab_message, tab_call, tab_developer = st.tabs(
        [t["message_tab"], t["call_tab"], "🛠️ Developer Console"]
    )
else:
    tab_message, tab_call = st.tabs([t["message_tab"], t["call_tab"]])
samples = load_samples()

example_options = [
    ("🏦 Fake Bank KYC", _sample_containing(samples, "scam", "KYC within")),
    ("💰 Fake Loan", _sample_containing(samples, "scam", "processing fee")),
    ("🎁 Lottery Trap", _sample_containing(samples, "scam", "WhatsApp Lottery")),
    ("📦 Fake India Post", _sample_containing(samples, "scam", "India Post: Your parcel")),
    ("⚡ Fake Electricity Disconnect", _sample_containing(samples, "scam", "electricity power will be disconnected")),
    ("💼 Fake YouTube WFH Job", _sample_containing(samples, "scam", "Earn Rs 3,000 to Rs 8,000 daily")),
    ("💳 HDFC Points Expiring", _sample_containing(samples, "scam", "14,850 Reward Points")),
    ("🪪 Fake PAN/Aadhaar KYC", _sample_containing(samples, "scam", "PAN Card will be deactivated")),
    ("👮 Fake Mumbai Customs/Police", _sample_containing(samples, "scam", "Mumbai Narcotics Dept")),
    ("🏥 PM Health Scheme", _sample_containing(samples, "scam", "PM Jan Arogya Yojana")),
    ("📲 WhatsApp AnyDesk", _sample_containing(samples, "scam", "QuickSupport / AnyDesk app")),
    ("✅ Real UPI Credit", _sample_containing(samples, "safe", "Rs 1,250.00 credited to your A/c")),
    ("🚆 Real IRCTC PNR", _sample_containing(samples, "safe", "PNR 2345678901")),
]

with tab_message:
    with st.container(border=True, key="message-card"):
        choice = st.selectbox(t["sample"], ["—"] + [label for label, _ in example_options], key="message-example")
        selected_text = next((text for label, text in example_options if label == choice), "")
        message = st.text_area(
            t["paste"],
            value=selected_text,
            placeholder=t["placeholder"],
            height=150,
            key=f"message-input-{choice}",
        )
        if st.button(t["check"], key="check-message", type="primary", width="stretch"):
            if message.strip():
                result = analyze(message)
                st.session_state["message-analysis"] = {"text": message, "result": result}
                st.session_state["last-analysis"] = {"text": message, "result": result}
                current_user = st.session_state.get("current_user")
                log_scan(
                    current_user["email"],
                    "SMS/Link",
                    message,
                    result.verdict,
                    result.risk,
                    ["risk_warning"] if result.verdict != "safe" else [],
                    lang,
                )
            else:
                st.caption(t["empty"])
    saved = st.session_state.get("message-analysis")
    if saved:
        _render_result(saved["text"], saved["result"], lang, t)

with tab_call:
    with st.container(border=True, key="call-card"):
        if st.button(t["call_sample"], key="load-call-example"):
            st.session_state["call-transcript"] = CALL_SAMPLE
        audio = st.file_uploader(t["recording"], type=["wav", "mp3", "m4a"], key="call-recording")
        if audio is not None and calls.whisper_available():
            if st.button(t["transcribe"], key="transcribe-call"):
                with st.spinner("…"):
                    with tempfile.NamedTemporaryFile(delete=False, suffix=Path(audio.name).suffix) as tmp:
                        tmp.write(audio.read())
                    st.session_state["call-transcript"] = calls.transcribe(tmp.name)
        elif audio is not None:
            st.caption("Whisper is not installed.")
        transcript = st.text_area(
            t["call_prompt"],
            height=150,
            placeholder=t["call_hint"],
            key="call-transcript",
        )
        if st.button(t["check"], key="check-call", type="primary", width="stretch"):
            if transcript.strip():
                result = analyze(transcript)
                st.session_state["call-analysis"] = {"text": transcript, "result": result}
                st.session_state["last-analysis"] = {"text": transcript, "result": result}
                current_user = st.session_state.get("current_user")
                log_scan(
                    current_user["email"],
                    "Call",
                    transcript,
                    result.verdict,
                    result.risk,
                    ["risk_warning"] if result.verdict != "safe" else [],
                    lang,
                )
            else:
                st.caption(t["empty"])
    saved_call = st.session_state.get("call-analysis")
    if saved_call:
        _render_result(saved_call["text"], saved_call["result"], lang, t)

if is_developer:
    with tab_developer:
        st.subheader("Live Supabase Database Inspector")
        admin_data = get_all_admin_data()
        if admin_data["error"]:
            st.error(f"Could not load global Supabase data: {admin_data['error']}")
        for title, key in (
            ("Scan history", "scans"),
            ("User activity logs", "activities"),
        ):
            st.markdown(f"#### {title}")
            frame = pd.DataFrame(admin_data[key])
            if frame.empty:
                st.caption("No rows are available.")
                continue
            query = st.text_input(
                f"Filter {title.lower()}",
                key=f"admin-filter-{key}",
            ).strip().lower()
            filtered = frame
            if query:
                matched_rows = frame.astype(str).apply(
                    lambda row: row.str.lower().str.contains(query, regex=False).any(),
                    axis=1,
                )
                filtered = frame[matched_rows]
            st.dataframe(filtered, width="stretch")
            st.download_button(
                f"Download {title} CSV",
                filtered.to_csv(index=False).encode("utf-8"),
                file_name=f"{key}.csv",
                mime="text/csv",
                key=f"download-{key}",
            )

        st.divider()
        st.subheader("Live Scam Example Manager")
        examples_path = Path(__file__).resolve().parent / "tests" / "demo_messages.csv"
        with examples_path.open(encoding="utf-8", newline="") as examples_file:
            example_rows = list(csv.DictReader(examples_file))
        editable_examples = pd.DataFrame(
            example_rows,
            columns=["text", "expected", "note"],
        )
        changed_examples = st.data_editor(
            editable_examples,
            num_rows="dynamic",
            width="stretch",
            key="developer-examples-editor",
        )
        if st.button("Save message examples", key="save-examples"):
            required_columns = {"text", "expected", "note"}
            if not required_columns.issubset(changed_examples.columns):
                st.error("Message examples must include text, expected, and note columns.")
            else:
                invalid_labels = [
                    row for row in changed_examples.fillna("").to_dict("records")
                    if row["expected"] not in {"scam", "suspicious", "safe"}
                ]
                if invalid_labels:
                    st.error("Expected labels must be scam, suspicious, or safe.")
                else:
                    with examples_path.open("w", encoding="utf-8", newline="") as examples_file:
                        writer = csv.DictWriter(
                            examples_file,
                            fieldnames=["text", "expected", "note"],
                        )
                        writer.writeheader()
                        writer.writerows(changed_examples.fillna("").to_dict("records"))
                    load_samples.clear()
                    st.success("Demo messages saved.")

        with st.form("add-scam-example", clear_on_submit=True):
            new_example_text = st.text_area("New message example")
            new_example_verdict = st.selectbox(
                "Expected verdict",
                ["scam", "suspicious", "safe"],
            )
            new_example_note = st.text_input("Notes")
            add_example = st.form_submit_button("Add example")
        if add_example:
            if not new_example_text.strip():
                st.error("Enter a message before adding an example.")
            else:
                with examples_path.open("a", encoding="utf-8", newline="") as examples_file:
                    csv.writer(examples_file).writerow(
                        [new_example_text.strip(), new_example_verdict, new_example_note.strip()]
                    )
                load_samples.clear()
                st.success("Example added to tests/demo_messages.csv.")

        st.divider()
        st.subheader("Model & Rule Debugger")
        metrics_path = Path(__file__).resolve().parent / "models" / "metrics.json"
        if metrics_path.exists():
            with metrics_path.open(encoding="utf-8") as metrics_file:
                st.json(json.load(metrics_file))
        else:
            st.warning("Model metrics file is unavailable.")
        last_analysis = st.session_state.get("last-analysis")
        if last_analysis:
            from shield import classifier, links, rules

            last_text = last_analysis["text"]
            last_result = last_analysis["result"]
            st.write(
                {
                    "raw_ml_probability": classifier.predict_proba(last_text),
                    "rule_analysis": rules.analyze_rules(last_text),
                    "url_heuristics": links.analyze_links(last_text),
                    "verdict": last_result.verdict,
                    "risk_score": last_result.risk,
                }
            )
            explanation, source = explain(last_text, last_result, lang, use_llm)
            st.caption("Claude AI" if source == "claude" else "Offline rules")
            st.write(explanation)
        else:
            st.caption("Run a scan to inspect its model and rule details.")

        st.divider()
        st.subheader("System Controls")
        st.toggle("Show detailed debug output", key="debug_output")
        st.caption(
            f"Classifier model: {'available' if MODEL_PATH.exists() else 'missing'}"
        )
        if st.button("Reload model status", key="reload-model-status"):
            try:
                from shield.classifier import load_model

                load_model()
                st.success("Classifier loaded successfully.")
            except Exception as error:
                st.error(f"Classifier could not be loaded: {error}")
        if st.button("Retrain classifier", key="retrain-classifier"):
            try:
                with st.spinner("Training the classifier…"):
                    subprocess.run(
                        [
                            sys.executable,
                            str(Path(__file__).resolve().parent / "train.py"),
                        ],
                        check=True,
                        cwd=Path(__file__).resolve().parent,
                    )
                    from shield import classifier

                    classifier._model = None
                    classifier.load_model()
                st.success("Classifier retrained successfully.")
            except subprocess.CalledProcessError as error:
                st.error(f"Classifier training failed with exit code {error.returncode}.")

        if st.session_state.get("debug_output"):
            st.json(
                {
                    "role": st.session_state.get("user_role"),
                    "last_scan": (
                        st.session_state.get("last-analysis", {}).get("result").__dict__
                        if st.session_state.get("last-analysis")
                        else None
                    ),
                    "supabase_configured": bool(
                        _secret("SUPABASE_URL") and _secret("SUPABASE_KEY")
                    ),
                }
            )

st.markdown(
    """
    <footer class="custom-footer">
      <span class="footer-brand">Scam Shield • REVA University • 2026-27</span>
      <span class="footer-icons">
        <a class="footer-icon-link" href="mailto:ugcet2502536@reva.edu.in" title="Contact Us" aria-label="Contact Us">
          <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <rect x="3" y="5" width="18" height="14" rx="2"></rect>
            <path d="m4 7 8 6 8-6"></path>
          </svg>
        </a>
        <a class="footer-icon-link" href="https://github.com/shreeyasuresh/scam-message-shield.git" target="_blank" rel="noopener noreferrer" title="GitHub Repository" aria-label="GitHub Repository">
          <svg viewBox="0 0 24 24" width="20" height="20" fill="currentColor" aria-hidden="true">
            <path d="M12 .5C5.65.5.5 5.65.5 12c0 5.08 3.29 9.39 7.86 10.91.57.1.78-.25.78-.55v-2.1c-3.19.69-3.86-1.35-3.86-1.35-.52-1.32-1.28-1.67-1.28-1.67-1.04-.71.08-.7.08-.7 1.15.08 1.75 1.18 1.75 1.18 1.02 1.74 2.67 1.24 3.32.95.1-.74.4-1.24.73-1.53-2.55-.29-5.23-1.28-5.23-5.68 0-1.25.45-2.28 1.18-3.09-.12-.29-.51-1.46.11-3.04 0 0 .96-.31 3.15 1.18a10.94 10.94 0 0 1 5.72 0c2.19-1.49 3.15-1.18 3.15-1.18.62 1.58.23 2.75.11 3.04.73.81 1.17 1.84 1.17 3.09 0 4.41-2.68 5.39-5.24 5.67.41.36.77 1.05.77 2.12v3.14c0 .3.21.66.79.55A11.51 11.51 0 0 0 23.5 12C23.5 5.65 18.35.5 12 .5Z"></path>
          </svg>
        </a>
      </span>
    </footer>
    """,
    unsafe_allow_html=True,
)
