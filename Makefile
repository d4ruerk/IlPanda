.PHONY: update test flatpak

update:
	./scripts/update_and_build.sh

test:
	cargo test --workspace
	cargo run --bin ilpanda -- --test-suite

flatpak:
	./scripts/build_flatpak.sh
