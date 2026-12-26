#!/bin/sh
# Compila las reglas de Centinela a WebAssembly para la consola. Requiere el
# target wasm32-unknown-unknown y wasm-bindgen-cli de la misma versión que el
# crate (crates/wasm/Cargo.toml).
set -eu
cd "$(dirname "$0")/../.."
cargo build -p centinela-wasm --target wasm32-unknown-unknown --release --locked
wasm-bindgen target/wasm32-unknown-unknown/release/centinela_wasm.wasm --target web --out-dir web/src/wasm
