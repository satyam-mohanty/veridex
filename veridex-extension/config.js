export const API_BASE_URL = "https://phishshield-api.onrender.com";
export const REQUEST_TIMEOUT_MS = 25000;
export const REQUEST_ATTEMPTS = 2;

export function normalizeUrl(value) {
  const url = new URL(value);
  if (!["http:", "https:"].includes(url.protocol) || url.username || url.password) {
    throw new Error("Enter a public HTTP or HTTPS URL without credentials.");
  }
  url.hash = "";
  return url.href;
}

export function safeDomain(value) {
  try {
    return new URL(value.includes("://") ? value : `https://${value}`).hostname.toLowerCase().replace(/\.$/, "");
  } catch {
    return "";
  }
}
