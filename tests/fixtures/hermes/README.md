`app.hbc` is `app.js` compiled with the `hermesc` that ships in the `react-native@0.73.6`
npm package (Hermes bytecode version 96):

    hermesc -emit-binary -out app.hbc app.js

It guards the string-table parser against the real file layout. Tests that need
secret-shaped values build synthetic Hermes files at runtime instead.

`multiplayer.hbc` is `multiplayer.js` compiled the same way with `-O`. Its fetch and
WebSocket URLs are built with template literals (`${API_BASE}/rooms/${id}/join`), which
Hermes stores as separate string pieces ("/rooms/", "/join").

`multiplayer-v98.hbc` is the same source compiled with the Hermes V1 `hermesc` from the
`hermes-compiler@250829098.0.19` npm package (bytecode version 98, used by newer
React Native / Expo builds). Its function headers are 12 bytes instead of 16.

`learning.hbc` (bytecode 96) and `learning-v98.hbc` (bytecode 98) are `learning.js`
compiled with `-O`: a website link and an API base in one module, screen routes next to
`/api` routes, and a POST whose method sits in an object literal buffer in bytecode 98.

`webview-game.hbc` and `chat-body.hbc` (bytecode 98) are compiled from the `.js` files of
the same name. The first keeps a whole HTML page with an inline script in one string (a
WebView game that sets `window.__HT_MP_URL` and opens a WebSocket); the second sends a JSON
body without a literal method.
