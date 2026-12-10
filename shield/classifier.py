"""Layer 1 - Text classifier (machine learning).

TF-IDF turns a message into numbers (which words / word-pairs it uses);
logistic regression learns which of those numbers mean "scam".
Output: probability (0.0 - 1.0) that the message is a scam.
"""
import re
from pathlib import Path
import joblib

MODEL_PATH = Path(__file__).resolve().parent.parent / "models" / "classifier.joblib"

_URL = re.compile(r"(https?://\S+|www\.\S+|\b[\w-]+(\.[\w-]+)*\.(com|in|xyz|top|club|online|icu|site|cfd|ly|me)\S*)", re.I)
_MONEY = re.compile(r"(rs\.?|inr|₹)\s?[\d,\.]+(\s?(lakh|lac|crore|cr))?", re.I)
_PHONE = re.compile(r"(\+91[\s-]?)?\b[6-9]\d{9}\b")
_NUM = re.compile(r"\d{3,}")


def normalize(text: str) -> str:
    """Replace specifics (links, money, phone numbers) with generic tokens so
    the model learns patterns ("a link + money") not exact values."""
    t = text.lower()
    t = _URL.sub(" urltoken ", t)
    t = _MONEY.sub(" moneytoken ", t)
    t = _PHONE.sub(" phonetoken ", t)
    t = _NUM.sub(" numtoken ", t)
    return t


_model = None


def load_model():
    global _model
    if _model is None:
        if not MODEL_PATH.exists():
            raise FileNotFoundError("Model not found. Run:  python train.py")
        _model = joblib.load(MODEL_PATH)
    return _model


def predict_proba(text: str) -> float:
    """Probability (0-1) that `text` is a scam."""
    return float(load_model().predict_proba([text])[0][1])
