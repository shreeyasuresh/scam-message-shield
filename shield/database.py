"""CSV-backed local storage for user accounts, scans, and activity logs."""

import csv
import hashlib
import hmac
import os
import re
import threading
from datetime import datetime, timezone


DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")
USERS_PATH = os.path.join(DATA_DIR, "users.csv")
SCAN_HISTORY_PATH = os.path.join(DATA_DIR, "scan_history.csv")
ACTIVITY_LOGS_PATH = os.path.join(DATA_DIR, "activity_logs.csv")

USER_FIELDS = ("name", "email", "phone", "password_hash", "created_at")
SCAN_FIELDS = (
    "timestamp",
    "user_email",
    "channel",
    "input_text",
    "verdict",
    "risk_score",
    "disclaimers_shown",
    "language",
)
ACTIVITY_FIELDS = ("timestamp", "user_email", "event_type", "details")

DUPLICATE_USER_MESSAGE = (
    "This Email ID or Mobile Number is already registered. "
    "Duplicate accounts are not allowed."
)
_CSV_LOCK = threading.RLock()


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def init_db():
    """Create the local data directory and initialize CSV headers."""
    with _CSV_LOCK:
        os.makedirs(DATA_DIR, exist_ok=True)
        for path, fields in (
            (USERS_PATH, USER_FIELDS),
            (SCAN_HISTORY_PATH, SCAN_FIELDS),
            (ACTIVITY_LOGS_PATH, ACTIVITY_FIELDS),
        ):
            if not os.path.exists(path) or os.path.getsize(path) == 0:
                with open(path, "w", encoding="utf-8", newline="") as csv_file:
                    csv.DictWriter(csv_file, fieldnames=fields).writeheader()


def _read_rows(path):
    with _CSV_LOCK:
        init_db()
        with open(path, "r", encoding="utf-8", newline="") as csv_file:
            return list(csv.DictReader(csv_file))


def _append_row(path, fields, row):
    with _CSV_LOCK:
        init_db()
        with open(path, "a", encoding="utf-8", newline="") as csv_file:
            csv.DictWriter(csv_file, fieldnames=fields).writerow(row)


def _public_user(row):
    return {
        "name": row["name"],
        "email": row["email"],
        "phone": row["phone"],
        "created_at": row["created_at"],
        "is_verified": True,
    }


def _password_hash(password, salt=None):
    if salt is None:
        salt = os.urandom(16).hex()
    digest = hashlib.sha256((salt + password).encode("utf-8")).hexdigest()
    return f"{salt}${digest}"


def register_user(name, email, phone, password):
    email = (email or "").strip().lower()
    phone = re.sub(r"\D", "", phone or "")[-10:]
    name = (name or "").strip()
    password = password or ""

    if not name or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        return False, "Enter your full name and a valid Email ID."
    if len(phone) != 10:
        return False, "Enter a valid 10-digit mobile number."
    if len(password) < 6:
        return False, "Password must be at least 6 characters long."

    row = {
        "name": name,
        "email": email,
        "phone": phone,
        "password_hash": _password_hash(password),
        "created_at": _now(),
    }
    with _CSV_LOCK:
        for existing in _read_rows(USERS_PATH):
            if (
                existing.get("email", "").strip().lower() == email
                or existing.get("phone", "") == phone
            ):
                log_activity(email, "duplicate_account_blocked", DUPLICATE_USER_MESSAGE)
                return False, DUPLICATE_USER_MESSAGE
        _append_row(USERS_PATH, USER_FIELDS, row)
    return True, _public_user(row)


def authenticate_user(email, password):
    email = (email or "").strip().lower()
    for row in _read_rows(USERS_PATH):
        if row.get("email", "").strip().lower() == email:
            stored_hash = row.get("password_hash", "")
            salt, separator, expected_digest = stored_hash.partition("$")
            actual_digest = _password_hash(password or "", salt).partition("$")[2]
            if separator and hmac.compare_digest(actual_digest, expected_digest):
                return True, _public_user(row)
    return False, "Invalid Email ID or Password."


def user_exists(email):
    normalized_email = (email or "").strip().lower()
    return any(
        row.get("email", "").strip().lower() == normalized_email
        for row in _read_rows(USERS_PATH)
    )


def update_user_name(email, new_name):
    email = (email or "").strip().lower()
    new_name = (new_name or "").strip()
    if not new_name:
        return False

    with _CSV_LOCK:
        rows = _read_rows(USERS_PATH)
        for row in rows:
            if row.get("email", "").strip().lower() == email:
                row["name"] = new_name
                with open(USERS_PATH, "w", encoding="utf-8", newline="") as csv_file:
                    writer = csv.DictWriter(csv_file, fieldnames=USER_FIELDS)
                    writer.writeheader()
                    writer.writerows(rows)
                return True
    return False


def log_activity(user_email, event_type, details=""):
    _append_row(
        ACTIVITY_LOGS_PATH,
        ACTIVITY_FIELDS,
        {
            "timestamp": _now(),
            "user_email": user_email or "unknown",
            "event_type": event_type,
            "details": details,
        },
    )
    return True


def log_scan(
    user_email,
    channel,
    input_text,
    verdict,
    risk_score,
    disclaimers_shown,
    language,
):
    if isinstance(disclaimers_shown, (list, tuple, set)):
        disclaimers_shown = "; ".join(str(item) for item in disclaimers_shown)
    _append_row(
        SCAN_HISTORY_PATH,
        SCAN_FIELDS,
        {
            "timestamp": _now(),
            "user_email": user_email or "unknown",
            "channel": channel,
            "input_text": input_text or "",
            "verdict": verdict,
            "risk_score": int(risk_score),
            "disclaimers_shown": disclaimers_shown or "",
            "language": language,
        },
    )
    log_activity(
        user_email,
        "scan_checked",
        f"{channel} | {verdict} ({int(risk_score)}/100)",
    )
    return True


def get_user_stats(email):
    normalized_email = (email or "").strip().lower()
    scans = [
        row
        for row in _read_rows(SCAN_HISTORY_PATH)
        if row.get("user_email", "").strip().lower() == normalized_email
    ]
    recent_scans = sorted(
        scans,
        key=lambda row: row.get("timestamp", ""),
        reverse=True,
    )[:3]
    return {
        "total_scans": len(scans),
        "scams_flagged": sum(
            row.get("verdict", "").strip().lower() == "scam" for row in scans
        ),
        "scans": recent_scans,
    }


def get_all_csv_data():
    return {
        "users": _read_rows(USERS_PATH),
        "scans": _read_rows(SCAN_HISTORY_PATH),
        "activities": _read_rows(ACTIVITY_LOGS_PATH),
    }
