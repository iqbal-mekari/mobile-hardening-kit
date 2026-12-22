GO ?= go
FLUTTER ?= fvm flutter

.PHONY: all build test race vet dashboard
all: build

build:
	mkdir -p bin
	$(MAKE) -C mhk-bulwark FLUTTER="$(FLUTTER)" GO="$(GO)" BINARY=../bin/mhk-bulwark build

dashboard:
	$(MAKE) -C mhk-bulwark FLUTTER="$(FLUTTER)" dashboard

test:
	$(MAKE) -C mhk-bulwark FLUTTER="$(FLUTTER)" GO="$(GO)" test

race:
	$(MAKE) -C mhk-bulwark FLUTTER="$(FLUTTER)" GO="$(GO)" race

vet:
	$(MAKE) -C mhk-bulwark FLUTTER="$(FLUTTER)" GO="$(GO)" vet