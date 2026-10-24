#!/usr/bin/env node
/**
 * Prepare hushgard_crypto's local `file:` dependency so the following `npm install` yields a
 * working tree. Run by `npm run re-install-deps` right before its install.
 *
 * - `../hushgard_mls` (`file:../hushgard_mls/pkg`, dev + optional peer dependency of the `./mls`
 *   entry): a Rust crate compiled to WASM. Its `pkg/` is build output and never committed, so it
 *   is (re)built here with wasm-pack; the wasm32 target and wasm-pack itself are installed when
 *   missing. Rust (rustup + cargo) is a machine prerequisite: https://rustup.rs
 *
 * Once `@nickbur/hushgard-mls` is published to npm, the `file:` entry becomes an exact version and
 * this script goes away.
 */
const { execSync } = require('node:child_process');
const { existsSync } = require('node:fs');
const { relative, resolve } = require('node:path');

const root = resolve(__dirname, '..');

function run(cmd, cwd) {
    console.log(`[prepare-local-deps] ${relative(root, cwd)}$ ${cmd}`);
    execSync(cmd, { cwd, stdio: 'inherit' });
}

function has(tool) {
    try {
        execSync(`${tool} --version`, { stdio: 'ignore' });
        return true;
    } catch {
        return false;
    }
}

const mlsDir = resolve(root, '..', 'hushgard_mls');
if (!existsSync(resolve(mlsDir, 'Cargo.toml'))) {
    console.error('[prepare-local-deps] ../hushgard_mls not found — clone it next to hushgard_crypto and re-run.');
    process.exit(1);
}

if (!has('rustup') || !has('cargo')) {
    console.error(
        '[prepare-local-deps] Rust is required to build ../hushgard_mls (WASM). ' +
            'Install it from https://rustup.rs, open a new terminal and re-run.',
    );
    process.exit(1);
}

run('rustup target add wasm32-unknown-unknown', mlsDir);
if (!has('wasm-pack')) run('cargo install wasm-pack --locked', mlsDir);
run('wasm-pack build --target web --release --scope nickbur', mlsDir);
