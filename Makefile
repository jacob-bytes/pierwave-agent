.PHONY: build test check fmt clippy

build:
	cargo build --release

test:
	RUST_TEST_THREADS=$${RUST_TEST_THREADS:-4} cargo test

clippy:
	cargo clippy --all-targets -- -D warnings

fmt:
	cargo fmt --check

check: fmt clippy test
