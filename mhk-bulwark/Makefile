GO ?= go
FLUTTER ?= fvm flutter
WEBUI_DIR := internal/webui
WEBUI_DIST := $(WEBUI_DIR)/dist
BINARY ?= ../bin/mhk-bulwark

.PHONY: all catalog pins dashboard build test race vet clean
all: build

catalog:
	cp ../catalog/catalog.json internal/catalog/embedded.json
	GOTOOLCHAIN=local $(GO) run ./cmd/cataloggen

pins:
	cp toolchains/pins.json internal/toolchain/embedded_pins.json

dashboard: catalog pins
	cd dashboard && $(FLUTTER) pub get
	cd dashboard && $(FLUTTER) build web --release --no-web-resources-cdn
	rm -rf $(WEBUI_DIST)
	mkdir -p $(WEBUI_DIST)
	cp -R dashboard/build/web/. $(WEBUI_DIST)/

build: dashboard
	mkdir -p $(dir $(BINARY))
	GOTOOLCHAIN=local $(GO) build -o $(BINARY) ./cmd/mhk-bulwark

test: dashboard
	GOTOOLCHAIN=local $(GO) test ./...

race: dashboard
	GOTOOLCHAIN=local $(GO) test -race ./...

vet: dashboard
	GOTOOLCHAIN=local $(GO) vet ./...

clean:
	rm -rf $(WEBUI_DIST) dashboard/build