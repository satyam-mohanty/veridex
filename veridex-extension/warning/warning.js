const id = new URL(location.href).searchParams.get("id");
const back = document.getElementById("back");
const proceed = document.getElementById("proceed");
back.addEventListener("click", async () => {
  if (history.length > 1) history.back();
  else {
    const tab = await chrome.tabs.getCurrent();
    if (tab?.id) await chrome.tabs.remove(tab.id);
  }
});
try {
  const record = await chrome.runtime.sendMessage({ type: "GET_LINK_WARNING", id });
  if (!record?.url) throw new Error();
  document.getElementById("destination").textContent = record.result.final_url || record.url;
  for (const url of record.result.redirect_chain || [record.url]) {
    const row = document.createElement("li");
    row.textContent = url;
    document.getElementById("chain").appendChild(row);
  }
  for (const reason of record.result.reasons?.length ? record.result.reasons : ["This link was flagged in a message with strong warning signs."]) {
    const row = document.createElement("li");
    row.textContent = reason;
    document.getElementById("reasons").appendChild(row);
  }
  proceed.disabled = false;
  proceed.addEventListener("click", async () => {
    proceed.disabled = true;
    const response = await chrome.runtime.sendMessage({ type: "CONTINUE_LINK_WARNING", id });
    if (response?.url && /^https?:\/\//i.test(response.url)) location.replace(response.url);
  });
} catch {
  document.getElementById("destination").textContent = "Link details are no longer available.";
  const error = document.getElementById("error");
  error.hidden = false;
  error.textContent = "Return to your email and check the link again.";
}
