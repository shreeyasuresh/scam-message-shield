"""Supabase access helpers for authentication, audit logs, and scan history."""

import logging
import os
from datetime import datetime, timezone

import streamlit as st


LOGGER = logging.getLogger(__name__)


def _setting(name):
    try:
        value = st.secrets.get(name)
    except Exception:
        value = None
    return value or os.getenv(name)


def get_supabase_client():
    """Create a server-side client without caching user auth state between sessions."""
    url = _setting("SUPABASE_URL")
    key = _setting("SUPABASE_KEY")
    if not url or not key:
        raise RuntimeError("Supabase is not configured. Set SUPABASE_URL and SUPABASE_KEY.")

    from supabase import create_client

    return create_client(url, key)


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _fetch_all_rows(client, table_name):
    rows = []
    offset = 0
    page_size = 1000
    while True:
        page = (
            client.table(table_name)
            .select("*")
            .order("created_at", desc=True)
            .range(offset, offset + page_size - 1)
            .execute()
            .data
            or []
        )
        rows.extend(page)
        if len(page) < page_size:
            return rows
        offset += page_size


def log_activity(user_email, event_type, details=""):
    try:
        get_supabase_client().table("user_activity_logs").insert(
            {
                "user_email": user_email or "unknown",
                "event_type": event_type,
                "details": details,
                "created_at": _now(),
            }
        ).execute()
        return True
    except Exception:
        LOGGER.exception("Unable to write the %s activity log to Supabase", event_type)
        return False


def log_scan(
    user_email,
    channel,
    input_text,
    verdict,
    risk_score,
    disclaimers_shown,
    language,
):
    # Message bodies can contain OTPs, phone numbers, and financial details.
    # Keep only a length marker in the cloud audit table.
    safe_input_marker = f"[redacted; {len(input_text or '')} characters]"
    try:
        get_supabase_client().table("scan_history").insert(
            {
                "user_email": user_email or "unknown",
                "channel": channel,
                "input_text": safe_input_marker,
                "verdict": verdict,
                "risk_score": int(risk_score),
                "disclaimers_shown": disclaimers_shown,
                "language": language,
                "created_at": _now(),
            }
        ).execute()
    except Exception:
        LOGGER.exception("Unable to write scan history to Supabase")
        return False

    log_activity(
        user_email,
        "scan_checked",
        f"{channel} | {verdict} ({int(risk_score)}/100)",
    )
    return True


def get_user_dashboard_data(user_email):
    try:
        client = get_supabase_client()
        total_scans = (
            client.table("scan_history")
            .select("id", count="exact", head=True)
            .eq("user_email", user_email)
            .execute()
            .count
            or 0
        )
        scams_flagged = (
            client.table("scan_history")
            .select("id", count="exact", head=True)
            .eq("user_email", user_email)
            .eq("verdict", "scam")
            .execute()
            .count
            or 0
        )
        total_logins = (
            client.table("user_activity_logs")
            .select("id", count="exact", head=True)
            .eq("user_email", user_email)
            .in_("event_type", ["login_success", "developer_login"])
            .execute()
            .count
            or 0
        )
        scans = (
            client.table("scan_history")
            .select("*")
            .eq("user_email", user_email)
            .order("created_at", desc=True)
            .limit(5)
            .execute()
            .data
        )
        activities = (
            client.table("user_activity_logs")
            .select("*")
            .eq("user_email", user_email)
            .order("created_at", desc=True)
            .limit(5)
            .execute()
            .data
        )
        return {
            "scans": scans or [],
            "activities": activities or [],
            "total_scans": total_scans,
            "scams_flagged": scams_flagged,
            "total_logins": total_logins,
            "error": None,
        }
    except Exception as error:
        LOGGER.exception("Unable to load the user dashboard from Supabase")
        return {
            "scans": [],
            "activities": [],
            "total_scans": 0,
            "scams_flagged": 0,
            "total_logins": 0,
            "error": str(error),
        }


def get_all_admin_data():
    try:
        client = get_supabase_client()
        scans = _fetch_all_rows(client, "scan_history")
        activities = _fetch_all_rows(client, "user_activity_logs")
        return {"scans": scans, "activities": activities, "error": None}
    except Exception as error:
        LOGGER.exception("Unable to load administrator data from Supabase")
        return {"scans": [], "activities": [], "error": str(error)}
