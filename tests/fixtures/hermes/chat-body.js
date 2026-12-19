const API = "https://api.learnsite.in";
async function sendChat(message, opts) {
  const r = await fetch(`${API}/api/tutor/chat`, { ...opts, headers: { "Content-Type": "application/json" }, body: JSON.stringify({ message }) });
  return r.json();
}
globalThis.app = { sendChat };
