default:
    @just --list

fmt:
    cargo fmt --all

fmt-check:
    cargo fmt --all -- --check

lint:
    cargo clippy --all-targets --all-features --locked -- -D warnings

test:
    cargo test --all-targets --all-features --locked

# Update openapi.json and the web console's types made from it.
openapi:
    UPDATE_OPENAPI=1 cargo test -p ownlab-daemon --all-features --lib openapi_tests
    cd web && npm run types

# Check the proofs, and update the test vectors made from their model (needs
# Lean: `nix develop .#proofs`).
prove:
    cd proofs && lake build && lake env lean --run Vectors.lean

check: fmt-check lint test

build:
    cargo build --release --locked

release-check:
    dist plan
