import json
import re
import zipfile
from pathlib import Path
from urllib.parse import urlsplit

root = Path(__file__).resolve().parent
match = re.search(r'export const API_BASE_URL = "([^"]+)";', (root / "config.js").read_text())
if not match:
    raise SystemExit("API_BASE_URL must be a quoted HTTPS URL in config.js")
url = urlsplit(match.group(1))
if url.scheme != "https" or not url.hostname or url.username or url.password or url.query or url.fragment or url.path not in {"", "/"} or url.port not in {None, 443}:
    raise SystemExit("API_BASE_URL must be an HTTPS origin without credentials, query or path")
if url.hostname in {"localhost", "127.0.0.1", "::1"}:
    raise SystemExit("Use your deployed public API host")
origin = f"https://{url.netloc}"
manifest_path = root / "manifest.json"
manifest = json.loads(manifest_path.read_text())
manifest["host_permissions"] = [origin + "/*"]
manifest["content_security_policy"] = {"extension_pages": f"script-src 'self'; object-src 'none'; style-src 'self'; connect-src {origin}"}
manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
files = ["manifest.json", "config.js", "background.js", "content.js", "content.css", "popup/popup.html", "popup/popup.css", "popup/popup.js", "icons/icon16.png", "icons/icon48.png", "icons/icon128.png", "warning/warning.html", "warning/warning.css", "warning/warning.js"]
for name in files:
    if not (root / name).is_file():
        raise SystemExit(f"Missing required file: {name}")
target = root.parent / "veridex-extension.zip"
with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
    for name in files:
        archive.write(root / name, name)
print(f"Packaged {target} using {origin}")
