// Runs the browser build on manifests and prints file -> outcome.
// Usage: node wasm.cjs <directory made by wasm-bindgen> <manifest.json>...
const { readFileSync } = require('node:fs');
const { resolve } = require('node:path');
const [directory, ...paths] = process.argv.slice(2);
const signmedia = require(resolve(directory, 'signmedia.js'));
const results = {};
for (const path of paths) {
    const report = signmedia.validation_report(readFileSync(path, 'utf8'));
    results[path] = report === undefined ? null : JSON.parse(report);
}
console.log(JSON.stringify(results));
