# Third-party materials and model provenance

The MIT license covers original Veridex source code and documentation. It does not grant rights that third-party authors have not provided. Dependencies retain their upstream licenses. Review their distributions and notices when building or redistributing the application.

The repository uses FastAPI, Uvicorn, Pydantic, scikit-learn, NumPy, joblib, LIME, tldextract, requests, urllib3 and libsql-client for inference, plus the frontend dependencies listed in veridex/frontend/package.json. This is an inventory, not a substitute for their license texts. tldextract includes a Public Suffix List snapshot with its own upstream notices.

## Bundled models and datasets

Saved estimators/vectorizers are in veridex/models. The inference compatibility pin is scikit-learn 1.8.0. Training scripts are present, but a complete independently verified provenance record, dataset permissions, reproducible training manifest and held-out evaluation report are not yet available for every bundled model.

The URL training script refers to data/malicious_url.csv, which is not bundled, and maps non-benign dataset types into one phishing label. It also contains a synthetic URL generator. This alone does not establish the origin of the committed model or the rights to its training data. SMS/review CSVs are bundled without a complete upstream license manifest. Review those rights before redistribution or commercial deployment; the repository's MIT license does not override any upstream restrictions.

Contributors must supply source links, licenses, training configuration and evaluation results with new or replaced datasets/models. Model confidence is not calibrated, and the code's regression examples are not an accuracy benchmark.

## IANA reference exception

The exact HTTPS hosts iana.org and www.iana.org are recognized only when the URL has zero heuristic risk. This is a reviewed reference-host exception for a reproduced false positive, not a change to the learned model. Lookalikes, arbitrary subdomains, suspicious paths and external redirects do not inherit the exception. Source: https://www.iana.org/help/example-domains. Do not rely on IANA's example-domain HTTP service for automated monitoring; regression tests operate locally without contacting IANA.
