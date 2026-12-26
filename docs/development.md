# Desarrollo

Requisitos: Rust estable (1.88 o más reciente).

```bash
cargo test --workspace          # pruebas
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
scripts/check-links.sh          # enlaces internos de la documentación
```

Las pruebas no salen a internet: la resolución DNS y las descargas se reemplazan por dobles de prueba (`Resolver` y `Fetcher`), y los dominios son de los reservados para documentación (`example.com`, `*.test`).

## Consola

Requiere el target `wasm32-unknown-unknown` y `wasm-bindgen-cli` 0.2.130 (la misma versión que `crates/wasm`):

```bash
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.130 --locked
cd web && npm install && npm run dev
```

`npm test` compila las reglas a WebAssembly y las prueba desde TypeScript, incluido que el ejemplo sea el mismo de `docs/examples/cabeceras.txt`.
