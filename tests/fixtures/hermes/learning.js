// Shaped like an Expo Router learning app: a website link and an API base in the same
// module, screen routes next to /api routes, and a POST with a JSON body.
const SITE = "https://learnsite.in/";
const API_BASE = "https://edu.learnsite.in";
async function chat(message) {
  const r = await fetch(`${API_BASE}/api/tutor/chat`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ message }),
  });
  return r.json();
}
async function experiments() { return (await fetch(API_BASE + "/api/experiments")).json(); }
async function experiment(id) { return (await fetch(`${API_BASE}/api/experiments/${id}`)).json(); }
function SearchScreen(router, q) {
  router.push("/search");
  return fetch(`${API_BASE}/api/search?q=${encodeURIComponent(q)}`);
}
function goExperiments(router) { router.push("/experiments"); }
function about() { return SITE; }
globalThis.app = { chat, experiments, experiment, SearchScreen, goExperiments, about };
print("/.", "/expo-router/build/views/Navigator");
