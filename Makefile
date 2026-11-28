.PHONY: build test check fmt clippy

build:
	cargo build --release

test:
	cargo test

clippy:
	cargo clippy --all-targets -- -D warnings

fmt:
	cargo fmt --check

check: fmt clippy test
