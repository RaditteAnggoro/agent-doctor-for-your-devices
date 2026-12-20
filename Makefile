.PHONY: build test check records fmt clean
build:
	cargo build --release --locked -p ad-cli -p ad-server

test:
	cargo test --workspace --locked

check:
	cargo fmt --all --check
	cargo clippy --workspace --all-targets --locked -- -D warnings
	cargo test --workspace --locked

# The command line against its recorded answers (macOS).
records:
	cargo build --locked -p ad-cli
	cargo run --locked -p parity -- check --bin target/debug/agent-doctor

fmt:
	cargo fmt --all

clean:
	cargo clean
