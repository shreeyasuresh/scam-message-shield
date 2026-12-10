"""Train the text classifier.   Usage:  python train.py

Data (both acknowledged in README):
  * data/sms_spam.tsv         - SMS Spam Collection (Almeida & Hidalgo, UCI), 5,574 SMS
  * data/indian_messages.csv  - 84 hand-written Indian-style scam / genuine messages
Indian examples get a higher weight because they are few but closest to our use case.
"""
import json
import pandas as pd
import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from shield.classifier import normalize, MODEL_PATH

INDIAN_WEIGHT = 5.0


def make_pipeline():
    return Pipeline([
        ("tfidf", TfidfVectorizer(preprocessor=normalize, ngram_range=(1, 2),
                                  sublinear_tf=True, min_df=1)),
        ("clf", LogisticRegression(C=5, class_weight="balanced", max_iter=2000)),
    ])


def load_data():
    uci = pd.read_csv("data/sms_spam.tsv", sep="\t", header=None, names=["label", "text"])
    uci["label"] = (uci["label"] == "spam").astype(int)
    uci["source"], uci["w"] = "uci", 1.0
    ind = pd.read_csv("data/indian_messages.csv")
    ind["source"], ind["w"] = "indian", INDIAN_WEIGHT
    return pd.concat([uci[["text", "label", "source", "w"]],
                      ind[["text", "label", "source", "w"]]], ignore_index=True)


if __name__ == "__main__":
    df = load_data()
    tr, te = train_test_split(df, test_size=0.2, stratify=df["label"].astype(str) + df["source"], random_state=42)

    p = make_pipeline()
    p.fit(tr["text"], tr["label"], clf__sample_weight=tr["w"])
    pred = p.predict(te["text"])
    print("=== Hold-out evaluation (20% unseen messages) ===")
    print(classification_report(te["label"], pred, target_names=["genuine", "scam"], digits=3))
    print("Confusion matrix [[TN FP],[FN TP]]:\n", confusion_matrix(te["label"], pred))
    metrics = {"overall_accuracy": float((pred == te["label"]).mean())}
    for src in ("uci", "indian"):
        m = te["source"] == src
        metrics[f"{src}_accuracy"] = float((pred[m.values] == te.loc[m, "label"]).mean())
        metrics[f"{src}_n_test"] = int(m.sum())
    print(metrics)

    # Final model: retrain on ALL data, then save.
    p.fit(df["text"], df["label"], clf__sample_weight=df["w"])
    MODEL_PATH.parent.mkdir(exist_ok=True)
    joblib.dump(p, MODEL_PATH)
    json.dump(metrics, open("models/metrics.json", "w"), indent=2)
    print("Saved", MODEL_PATH)
