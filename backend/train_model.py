"""Train on data/malicious_phish.csv -> backend/model.joblib and print full evaluation."""
import os, re, json, joblib
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import SGDClassifier
from sklearn.pipeline import Pipeline
from sklearn.model_selection import train_test_split
from sklearn.metrics import (accuracy_score, precision_recall_fscore_support,
                             confusion_matrix, classification_report)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "backend", "reports")
os.makedirs(OUT, exist_ok=True)

df = pd.read_csv(os.path.join(ROOT, "data", "malicious_phish.csv")).dropna().drop_duplicates()
norm = lambda u: re.sub(r"^www\.", "", re.sub(r"^[a-zA-Z]+://", "", str(u).strip().lower()))
df["x"] = df["url"].map(norm)
Xtr, Xte, ytr, yte = train_test_split(df["x"], df["type"], test_size=0.2, stratify=df["type"], random_state=42)

pipe = Pipeline([
    ("tfidf", TfidfVectorizer(analyzer="char", ngram_range=(3, 5), max_features=400_000, sublinear_tf=True, dtype="float32")),
    ("clf", SGDClassifier(loss="log_loss", alpha=1e-6, max_iter=30, class_weight="balanced", random_state=42, n_jobs=-1)),
])
print("Training on", len(Xtr), "URLs, testing on", len(Xte), "URLs ...")
pipe.fit(Xtr, ytr)
joblib.dump(pipe, os.path.join(ROOT, "backend", "model.joblib"), compress=3)

# ---------- Evaluation ----------
y_pred = pipe.predict(Xte)
labels = list(pipe.classes_)
acc = accuracy_score(yte, y_pred)
p, r, f, sup = precision_recall_fscore_support(yte, y_pred, labels=labels, zero_division=0)
cm = confusion_matrix(yte, y_pred, labels=labels)

print("\n" + "=" * 60)
print(f"ACCURACY : {acc * 100:.2f}%")
print("=" * 60)
print(classification_report(yte, y_pred, digits=4))
print("CONFUSION MATRIX (rows = actual, columns = predicted)")
print(pd.DataFrame(cm, index=labels, columns=labels))

mp, mr, mf, _ = precision_recall_fscore_support(yte, y_pred, average="macro", zero_division=0)
print(f"\nMacro Precision: {mp:.4f} | Macro Recall: {mr:.4f} | Macro F1: {mf:.4f}")

# Save metrics as JSON
metrics = {"accuracy": acc, "macro_precision": mp, "macro_recall": mr, "macro_f1": mf,
           "per_class": {l: {"precision": float(p[i]), "recall": float(r[i]), "f1": float(f[i]), "support": int(sup[i])}
                         for i, l in enumerate(labels)},
           "confusion_matrix": {"labels": labels, "matrix": cm.tolist()}}
with open(os.path.join(OUT, "metrics.json"), "w") as fh:
    json.dump(metrics, fh, indent=2)

# Save confusion matrix image
fig, ax = plt.subplots(figsize=(6.5, 5.5))
im = ax.imshow(cm, cmap="Blues")
ax.set_xticks(range(len(labels))); ax.set_xticklabels(labels, rotation=30, ha="right")
ax.set_yticks(range(len(labels))); ax.set_yticklabels(labels)
ax.set_xlabel("Predicted"); ax.set_ylabel("Actual"); ax.set_title(f"Confusion Matrix (Accuracy {acc*100:.2f}%)")
for i in range(len(labels)):
    for j in range(len(labels)):
        ax.text(j, i, f"{cm[i, j]:,}", ha="center", va="center",
                color="white" if cm[i, j] > cm.max() / 2 else "black")
fig.colorbar(im); fig.tight_layout()
fig.savefig(os.path.join(OUT, "confusion_matrix.png"), dpi=150)
print(f"\nSaved: backend/model.joblib, backend/reports/metrics.json, backend/reports/confusion_matrix.png")