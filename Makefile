VERSION ?= $(shell grep '^version=' module/module.prop | cut -d= -f2)

.PHONY: all test check build clean

all: test build

test:
	cargo test

check:
	cargo check --all-targets

build:
	VERSION=$(VERSION) bash scripts/build.sh

clean:
	rm -rf dist/ target/
