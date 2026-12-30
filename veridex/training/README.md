# Real-email training

`train_real_email.py` downloads and parses five archives from the Apache SpamAssassin public corpus, deduplicates extracted message text, and trains two compact TF-IDF/logistic-regression pipelines. It does not generate synthetic messages or redistribute raw email text. Run with the backend environment and network access:

```
OPENBLAS_NUM_THREADS=1 .venv/bin/python veridex/training/train_real_email.py
```

`email_real_report.json` records the exact source URLs, SHA-256 hashes, row counts, class distributions and held-out results. The trained runtime artifact is `models/email_real.pkl` (about 3.4 MB).

This run used 5,906 distinct historical messages: 4,110 legitimate and 1,796 spam. A stratified 80/20 split gave spam/legitimate macro F1 of about 0.976. This score does not measure phishing detection, modern Indian commercial email, sender authentication, or threat-link detection. Exact deduplication does not eliminate related campaign templates.

Purpose labels are weak labels assigned by documented phrase rules to real message text. Their evaluation measures agreement with those rules, not independent human judgments. There are 837 promotional, 128 transactional, only 9 banking and 4,932 general messages. Banking coverage is insufficient to claim a reliable learned banking classifier. The runtime uses explicit banking/transaction/offer cues and does not claim the sender is authenticated. Better category training requires a separately annotated modern corpus of consented/redacted messages; no private inbox was accessed for training.

Spam and phishing are separate. A high spam score alone produces an unwanted-mail label, not a high-risk phishing verdict. Category labels describe content and do not prove legitimacy. Requests for secrets, lookalike destinations and strong URL warning signs take priority over promotional or transactional wording. A recognized display name or sender address is not SPF/DKIM/DMARC verification. The content script reads the visible sender address; it does not have access to authenticated transport headers.

The source corpus authors retain copyright in message texts. Their public corpus is supplied for spam-filter development and must not be sent into live mail systems. Only the trained model, reports and training code are committed. Source notice: https://spamassassin.apache.org/old/publiccorpus/readme.html

Recognized brand-domain sources:

- Zomato: https://www.zomato.com/policies/privacy/
- Swiggy: https://www.swiggy.com/terms-and-conditions and https://www.swiggy.com/corporate/wp-content/uploads/2025/07/NoticeofAGM_Newspaper-Publication.pdf
- HDFC: https://www.hdfc.bank.in/h-security and https://www.hdfc.bank.in/contact-us
- ICICI: https://www.icici.bank.in/privacy and https://leads.icicibank.com/NewSalesWeb/loadNliGdpr.htm
- SBI: https://sbi.bank.in/ and https://sbi.co.in/

Known domains are matched on domain-label boundaries. A name such as `swiggy.com.attacker.net` is not recognized. Recognizing the sender does not bypass suspicious-link or secret-request checks.
