VERSION ?= $(shell grep '^version=' module/module.prop | cut -d= -f2)

.PHONY: all test vet build clean

all: test build

test:
	go test -race -v ./...

vet:
	go vet ./...

build:
	VERSION=$(VERSION) bash scripts/build.sh

clean:
	rm -rf dist/
