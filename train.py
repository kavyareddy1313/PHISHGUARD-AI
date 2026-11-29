# train.py
"""Training script for PhishGuard AI

This script demonstrates a minimal end‑to‑end pipeline using:
- scikit‑learn
- TF‑IDF vectorisation of the email body
- Logistic Regression (default) – can be swapped for Naive Bayes, Random Forest or SVM
- Evaluation of accuracy, precision, recall, F1 and the full confusion matrix

Place your dataset CSV (see `sample_dataset.csv` in the repo) in the `data/` folder.
"""

import argparse
import pathlib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.naive_bayes import MultinomialNB
from sklearn.ensemble import RandomForestClassifier
from sklearn.svm import LinearSVC
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
)
from sklearn.model_selection import train_test_split
import joblib

ALGOS = {
    "logreg": LogisticRegression(max_iter=1000, random_state=42),
    "nb": MultinomialNB(),
    "rf": RandomForestClassifier(n_estimators=200, random_state=42),
    "svm": LinearSVC(random_state=42),
}

def load_data(csv_path: pathlib.Path) -> pd.DataFrame:
    df = pd.read_csv(csv_path)
    # Expected columns: 'email_id', 'subject', 'body', 'label' (phish=1, legit=0)
    if "label" not in df.columns:
        raise ValueError("CSV must contain a 'label' column (1 for phishing, 0 for legitimate)")
    return df

def main(args):
    df = load_data(pathlib.Path(args.dataset))
    X_text = df["subject"].fillna("") + " " + df["body"].fillna("")
    y = df["label"]

    X_train, X_test, y_train, y_test = train_test_split(
        X_text, y, test_size=args.test_size, random_state=42, stratify=y
    )

    vectorizer = TfidfVectorizer(
        stop_words="english", max_features=args.max_features
    )
    X_train_tfidf = vectorizer.fit_transform(X_train)
    X_test_tfidf = vectorizer.transform(X_test)

    model = ALGOS[args.algorithm]
    model.fit(X_train_tfidf, y_train)

    # Predictions
    y_pred = model.predict(X_test_tfidf)

    # Metrics
    acc = accuracy_score(y_test, y_pred)
    prec = precision_score(y_test, y_pred, zero_division=0)
    rec = recall_score(y_test, y_pred, zero_division=0)
    f1 = f1_score(y_test, y_pred, zero_division=0)
    cm = confusion_matrix(y_test, y_pred)

    print("=== Evaluation ===")
    print(f"Accuracy : {acc:.4f}")
    print(f"Precision: {prec:.4f}")
    print(f"Recall   : {rec:.4f}")
    print(f"F1‑Score : {f1:.4f}")
    print("Confusion Matrix:")
    print(cm)

    # Persist model & vectorizer
    pathlib.Path(args.output_dir).mkdir(parents=True, exist_ok=True)
    joblib.dump(model, pathlib.Path(args.output_dir) / "model.joblib")
    joblib.dump(vectorizer, pathlib.Path(args.output_dir) / "vectorizer.joblib")
    print(f"Model & vectorizer saved to {args.output_dir}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train PhishGuard AI classifier")
    parser.add_argument("--dataset", type=str, required=True, help="Path to CSV dataset")
    parser.add_argument(
        "--algorithm",
        type=str,
        default="logreg",
        choices=ALGOS.keys(),
        help="Algorithm to use (logreg, nb, rf, svm)",
    )
    parser.add_argument(
        "--test-size",
        type=float,
        default=0.2,
        help="Proportion of data used for testing",
    )
    parser.add_argument(
        "--max-features",
        type=int,
        default=5000,
        help="Maximum TF‑IDF features",
    )
    parser.add_argument(
        "--output-dir",
        type=str,
        default="model_output",
        help="Directory to store trained model",
    )
    args = parser.parse_args()
    main(args)

