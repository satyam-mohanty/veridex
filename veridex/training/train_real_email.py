import hashlib
import html
import io
import json
import pickle
import re
import tarfile
from collections import Counter
from email import policy
from email.parser import BytesParser
from pathlib import Path

import requests
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

ROOT = Path(__file__).resolve().parents[1]
SOURCES = ["20030228_easy_ham.tar.bz2", "20030228_easy_ham_2.tar.bz2", "20030228_hard_ham.tar.bz2", "20030228_spam.tar.bz2", "20050311_spam_2.tar.bz2"]


def purpose(text):
    if re.search(r"\b(bank statement|account statement|credited|debited|available balance|credit card statement|account balance|bank transfer)\b", text, re.I):
        return "banking"
    if re.search(r"\b(order confirmation|order confirmed|your order|payment received|payment successful|receipt|invoice|tracking number|has shipped|booking confirmation)\b", text, re.I):
        return "transactional"
    if re.search(r"\b(unsubscribe|special offer|discount|shop now|sale|coupon|save \d+|% off|limited.time offer)\b", text, re.I):
        return "promotional"
    return "general"


def main():
    texts, labels, categories, seen, sources = [], [], [], set(), []
    for filename in SOURCES:
        url = "https://spamassassin.apache.org/old/publiccorpus/" + filename
        response = requests.get(url, timeout=90)
        response.raise_for_status()
        sources.append({"url": url, "sha256": hashlib.sha256(response.content).hexdigest()})
        with tarfile.open(fileobj=io.BytesIO(response.content), mode="r:bz2") as archive:
            for member in archive:
                if not member.isfile() or member.size > 500000 or "cmds" in member.name:
                    continue
                message = BytesParser(policy=policy.default).parsebytes(archive.extractfile(member).read())
                parts = [str(message.get("Subject", ""))]
                for part in message.walk():
                    if part.get_content_type() in {"text/plain", "text/html"} and part.get_content_disposition() != "attachment":
                        try:
                            value = part.get_content()
                            if isinstance(value, str):
                                parts.append(re.sub(r"<[^>]+>", " ", html.unescape(value)))
                        except (LookupError, UnicodeError):
                            pass
                text = re.sub(r"\s+", " ", " ".join(parts)).strip()[:20000]
                digest = hashlib.sha256(text.lower().encode()).hexdigest()
                if len(text) < 30 or digest in seen:
                    continue
                seen.add(digest)
                texts.append(text)
                labels.append("spam" if "spam" in filename else "legitimate")
                categories.append(purpose(text))
        print(filename, "unique messages:", len(texts), flush=True)
    train, test = train_test_split(list(range(len(texts))), test_size=.2, stratify=labels, random_state=42)
    def fit(target):
        model = Pipeline([("tfidf", TfidfVectorizer(max_features=30000, ngram_range=(1, 2), min_df=2, sublinear_tf=True)), ("classifier", LogisticRegression(max_iter=500, class_weight="balanced", random_state=42))])
        model.fit([texts[i] for i in train], [target[i] for i in train])
        report = classification_report([target[i] for i in test], model.predict([texts[i] for i in test]), output_dict=True, zero_division=0)
        return model, report
    spam, spam_report = fit(labels)
    topic, topic_report = fit(categories)
    with (ROOT / "models/email_real.pkl").open("wb") as output:
        pickle.dump({"spam": spam, "purpose": topic}, output)
    report = {"sources": sources, "unique_messages": len(texts), "train_messages": len(train), "test_messages": len(test), "spam_labels": dict(Counter(labels)), "purpose_labels": dict(Counter(categories)), "spam_evaluation": spam_report, "purpose_rule_agreement": topic_report, "limitations": ["Real historical English emails, not modern Indian brand-specific mail.", "Purpose labels are assigned by explicit rules, not independent human annotation. Purpose scores measure rule agreement, not verified real-world category accuracy.", "Spam is not synonymous with phishing. Sender and link evidence must be evaluated separately.", "Exact duplicate texts are removed before a stratified split; related campaign templates may remain across splits.", "Raw messages are not redistributed in this repository."]}
    (ROOT / "training/email_real_report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"messages": len(texts), "labels": dict(Counter(categories)), "spam_macro_f1": spam_report["macro avg"]["f1-score"]}), flush=True)


if __name__ == "__main__":
    main()
