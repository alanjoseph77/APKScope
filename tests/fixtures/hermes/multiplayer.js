const API_BASE = "https://game-mp.sample-studio.workers.dev";
const WS_BASE = API_BASE.replace(/^http/, "ws");
async function createRoom(name) {
  const r = await fetch(`${API_BASE}/rooms`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name }) });
  return r.json();
}
async function joinRoom(id, player) {
  const r = await fetch(`${API_BASE}/rooms/${id}/join`, { method: "POST", body: JSON.stringify({ player }) });
  return r.json();
}
async function leaderboard() { return (await fetch(API_BASE + "/leaderboard?limit=50")).json(); }
function connect(id) { return new WebSocket(`${WS_BASE}/rooms/${encodeURIComponent(id)}/ws`); }
async function health() { return fetch(`${API_BASE}/health`); }
globalThis.app = { createRoom, joinRoom, leaderboard, connect, health };
const doc = "See https://reactnative.dev/docs/network and https://docs.expo.dev/x";
print(doc);
