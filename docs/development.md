# Desarrollo

Requisitos: Rust estable (1.85 o más reciente).

```bash
cargo test --workspace          # pruebas
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
scripts/check-links.sh          # enlaces internos de la documentación
```

Las pruebas no salen a internet: la resolución DNS y las descargas se reemplazan por dobles de prueba (`Resolver` y `Fetcher`), y los dominios son de los reservados para documentación (`example.com`, `*.test`).
