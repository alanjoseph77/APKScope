var api = axios.create({baseURL: "https://rn.example-shop.io/api"});
function profile(t) { return fetch("https://rn.example-shop.io/api/v3/profile/" + t, {method: "PUT", headers: {Authorization: "Bearer " + t}}); }
function feed() { return api.get("/v3/feed"); }
var STAGING = "https://staging.example-shop.io/v2";
var label = "Caf\u00e9 \u2603 snowman";
var longStr = "https://cdn.example-shop.io/" + "x";
var veryLong = "https://cdn.example-shop.io/assets/images/very/long/path/that/goes/on/and/on/to/exceed/two/hundred/fifty/five/characters/in/length/so/it/lands/in/the/overflow/string/table/of/hermes/bytecode/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/bbbbbbbbbbbbbbbbbbbb.png";
print(veryLong, label, STAGING);
