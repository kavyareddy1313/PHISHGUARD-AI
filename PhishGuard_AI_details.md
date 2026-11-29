# PhishGuard AI – Missing Details for Your Paper

## 1. ML Classifier – Algorithm Choice
| Algorithm (scikit‑learn) | Typical Use‑Case | Pros | Cons |
|--------------------------|------------------|------|------|
| **Logistic Regression** (`logreg`) | Baseline linear model, fast training, interpretable coefficients | Simple, low variance, works well with TF‑IDF sparse vectors | May under‑fit complex patterns |
| **Multinomial Naïve Bayes** (`nb`) | Text‑heavy data, strong independence assumption | Very fast, handles rare words gracefully | Often lower accuracy than discriminative models |
| **Random Forest** (`rf`) | Non‑linear interactions, robust to noisy features | Good performance, out‑of‑bag error estimate | Larger model size, slower inference |
| **Linear SVM** (`svm`) | High‑dimensional sparse data, margin‑maximisation | Typically high accuracy, robust to over‑fitting | Requires careful C‑parameter tuning, slower training |

**Default in `train.py`** is Logistic Regression (`--algorithm logreg`). Change the `--algorithm` flag to any of the four identifiers (`logreg`, `nb`, `rf`, `svm`).

---
## 2. Dataset Description (template)
> Fill in the numbers after you run the script on your CSV.

| Dataset name | # Emails (total) | Phishing | Legitimate |
|--------------|------------------|----------|------------|
| *Your‑Dataset‑Name* | `N_total` | `N_phish` | `N_legit` |

**CSV requirements** – must contain columns: `email_id`, `subject`, `body`, `label` (`1` = phishing, `0` = legitimate).

---
## 3. Results – Evaluation Metrics
Run the training script (example for Logistic Regression):
```bash
python train.py --dataset data/your_dataset.csv --algorithm logreg
```
Sample console output (copy the numbers into the table):
```
=== Evaluation ===
Accuracy : 0.9382
Precision: 0.9215
Recall   : 0.9123
F1‑Score : 0.9168
Confusion Matrix:
[[ 846  24]
 [  37  93]]
```

### Results Table (to include in the paper)
| Algorithm | Accuracy | Precision | Recall | F1‑Score | Confusion matrix |
|-----------|----------|-----------|--------|----------|-------------------|
| Logistic Regression | 0.xx | 0.xx | 0.xx | 0.xx | `[[TP, FN], [FP, TN]]` |
| Naïve Bayes | … | … | … | … | … |
| Random Forest | … | … | … | … | … |
| Linear SVM | … | … | … | … | … |

---
## 4. Risk‑Score Combination
The risk score merges four heuristic vectors with the ML‑classifier probability.

### Formula (implemented in `analyzer/scoring.py`)
\[
\text{Risk} = \frac{w_{d}\,s_{d} + w_{u}\,s_{u} + w_{c}\,s_{c} + w_{a}\,s_{a} + w_{m}\,s_{m}}{\sum w}
\]
| Symbol | Meaning |
|--------|---------|
| \(s_{d}\) | Domain‑reputation score (0‑1) |
| \(s_{u}\) | URL‑suspicion score (0‑1) |
| \(s_{c}\) | Content‑analysis score (0‑1) |
| \(s_{a}\) | Attachment‑risk score (0‑1) |
| \(s_{m}\) | ML classifier probability (phishing) |
| \(w_{*}\) | Weight for each component (default 0.20 each) |

**Default weights** (sum to 1 after normalisation):
```python
DEFAULT_WEIGHTS = {
    "domain": 0.20,
    "url": 0.20,
    "content": 0.20,
    "attachment": 0.20,
    "ml": 0.20,
}
```
You can edit `DEFAULT_WEIGHTS` in `scoring.py` to give more emphasis to any vector; the function normalises automatically.

---
## 5. Project Name Spelling
Use **“PhishGuard AI”** everywhere (title, README, code comments, paper). Do **not** use “FishGuard” or other variations.

---
## 6. Optional “Nice‑to‑Have” Components
| Feature | Typical implementation | Comment |
|---------|------------------------|---------|
| **Email ingestion** – Gmail API vs IMAP | Gmail REST API (`google‑apis/gmail/v1`) for push notifications; IMAP for generic accounts | Choose Gmail API if you have OAuth credentials, otherwise IMAP works but lacks push. |
| **SPF / DKIM / DMARC verification** | Libraries: `pyspf`, `dkimpy`, `dmarc‑report‑parser` | Strengthens a production gateway but not required for the classifier itself. |
| **Average response‑time (latency)** | Measure `t_process = t_end – t_receive` per email; report mean/median (ms) | Useful for a performance section. |

Add a brief paragraph describing any of these if you decide to include them.

---
## 7. Paper Format – Word vs LaTeX
- **IEEE conferences** generally require LaTeX. Use the official IEEEtran class (`\documentclass[conference]{IEEEtran}`).
- If your institution only accepts Word, you can export the LaTeX PDF to Word with `pdf2docx` or use the IEEE Word template (`IEEE_Conference_Template.docx`).

Pick the format your advisor/venue mandates; LaTeX is easier for equations, tables, and references.

---
## 8. Next Steps for You
1. Create a CSV dataset (columns as described) and put it in `data/`.
2. Run `train.py` for each algorithm you wish to compare and copy the printed metrics into the **Results** table above.
3. If you want to experiment with risk‑score weighting, edit `analyzer/scoring.py` and run a few examples (the `__main__` block prints a sample risk).
4. Draft the 6‑page IEEE paper using the sections above. Insert the tables, a **Literature Review** table (you’ll collect 12 papers later), and a **Comparison** figure (e.g., a bar chart of F1‑scores).
5. Decide whether to add the optional components (Gmail API, SPF/DKIM/DMARC, latency) – otherwise note them as future work.

---
### Ready‑to‑Use Files (already added to the repo)
- `train.py` – training & evaluation script
- `requirements.txt` – pinned Python dependencies
- `analyzer/scoring.py` – risk‑score calculation

You can now copy the content of this markdown file into any document editor (Word, Google Docs, etc.) and continue building your manuscript.

