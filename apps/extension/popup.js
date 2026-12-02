"use strict";
function origin(value) {
  if (typeof value !== "string" || value.length > 2048 || /[\s\\]/u.test(value)) return null;
  try {
    const u = new URL(value);
    return u.protocol === "https:" && !u.username && !u.password && u.hostname ? u.origin : null;
  } catch { return null; }
}
document.querySelector("#check").addEventListener("click", async () => {
  const result = document.querySelector("#result");
  try {
    const [tab] = await chrome.tabs.query({active:true,currentWindow:true});
    const expected = origin(document.querySelector("#expected").value);
    const current = origin(tab?.url);
    result.textContent = !expected || !current ? "Cannot compare valid HTTPS origins." :
      expected === current ? "Exact origin matches. Continue to verify the request independently." :
      "Origin mismatch. Do not enter your credentials.";
  } catch { result.textContent = "Current page unavailable."; }
});
