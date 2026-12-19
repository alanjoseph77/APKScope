`app.hbc` is `app.js` compiled with the `hermesc` that ships in the `react-native@0.73.6`
npm package (Hermes bytecode version 96):

    hermesc -emit-binary -out app.hbc app.js

It guards the string-table parser against the real file layout. Tests that need
secret-shaped values build synthetic Hermes files at runtime instead.
