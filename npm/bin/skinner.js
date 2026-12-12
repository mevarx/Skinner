#!/usr/bin/env node
const { spawnSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const targets = {
  'linux-x64': 'linux-amd64/skinner',
  'linux-arm64': 'linux-arm64/skinner',
  'darwin-x64': 'darwin-amd64/skinner',
  'darwin-arm64': 'darwin-arm64/skinner',
  'win32-x64': 'windows-amd64/skinner.exe',
  'win32-arm64': 'windows-arm64/skinner.exe',
};

const key = `${process.platform}-${process.arch}`;
const rel = targets[key];
if (!rel) {
  console.error(`skinner: unsupported platform ${key}`);
  process.exit(1);
}

const bin = path.join(__dirname, '..', 'vendor', rel);
if (!fs.existsSync(bin)) {
  console.error(`skinner: binary not found at ${bin}. Run "npm run fetch-binaries" from the npm/ directory first.`);
  process.exit(1);
}

// The executable bit can be lost when the package is packed on a non-unix
// host; restore it so the binary launches after `npx`/`npm i -g` on Linux
// and macOS.
if (process.platform !== 'win32') {
  try {
    fs.chmodSync(bin, 0o755);
  } catch (err) {
    // Best effort: fall through and let spawnSync report a real failure.
  }
}

const res = spawnSync(bin, process.argv.slice(2), { stdio: 'inherit' });
if (res.error) {
  console.error(`skinner: failed to launch: ${res.error.message}`);
  process.exit(1);
}
process.exit(res.status === null ? 1 : res.status);
