VERSION ?= 0.1.0
LDFLAGS := -s -w -X github.com/flaneur2020/keyclave/internal/app.Version=$(VERSION)
DIST_DIR := dist

# Square PNG sizes of the app icon installed into the user's hicolor theme.
ICON_SIZES := 16 24 32 48 64 128 256 512
ICON_SIZES_CSV := 16,24,32,48,64,128,256,512
ICON_OUT := packaging/linux/icons

.PHONY: build build-all test vet clean icons appimage install-linux install-polkit bundle-macos

# Architecture of `make appimage`, the machine's unless you cross-build.
APPIMAGE_GOARCH ?= $(shell go env GOARCH)

build:
	CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/keyclave ./cmd/keyclave

build-all:
	mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=linux  GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/keyclave-linux-amd64  ./cmd/keyclave
	CGO_ENABLED=0 GOOS=linux  GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/keyclave-linux-arm64  ./cmd/keyclave
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/keyclave-darwin-arm64 ./cmd/keyclave
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/keyclave-darwin-amd64 ./cmd/keyclave

test:
	go test -race -v ./...

vet:
	CGO_ENABLED=0 GOOS=linux  GOARCH=amd64 go vet ./...
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go vet ./...

install-linux: build
	install -Dm755 $(DIST_DIR)/keyclave $(HOME)/.local/bin/keyclave
	install -Dm644 packaging/linux/keyclave.desktop $(HOME)/.local/share/applications/keyclave.desktop
	install -Dm644 packaging/linux/keyclave.service $(HOME)/.config/systemd/user/keyclave.service
	for s in $(ICON_SIZES); do \
		install -Dm644 $(ICON_OUT)/keyclave-$${s}x$${s}.png \
			$(HOME)/.local/share/icons/hicolor/$${s}x$${s}/apps/keyclave.png; \
	done
	-update-desktop-database $(HOME)/.local/share/applications >/dev/null 2>&1
	-gtk-update-icon-cache -f -t $(HOME)/.local/share/icons/hicolor >/dev/null 2>&1
	sed -i "s|/usr/local/bin/keyclave|$(HOME)/.local/bin/keyclave|g" $(HOME)/.config/systemd/user/keyclave.service
	@echo "Installed to ~/.local/bin/keyclave with desktop entry and icons. Run 'sudo make install-polkit' to enable native Polkit auth dialogs."

# Renders internal/ui/appicon.svg to the PNGs the desktop entry and packages use.
# Run this after editing the icon, and commit the results.
icons:
	go run ./tools/icon -src internal/ui/appicon.svg -out $(ICON_OUT) -sizes "$(ICON_SIZES_CSV)"

# A single-file Linux build: the binary with its desktop entry and icon inside,
# so `./keyclave_<version>_linux_<arch>.AppImage` shows the icon once desktop
# integration has installed the entry. Downloads the pinned appimagetool and
# AppImage runtime on first use. Build on macOS and the other architecture with
# `make appimage APPIMAGE_GOARCH=arm64`.
appimage:
	mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=$(APPIMAGE_GOARCH) \
		go build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/keyclave-linux-$(APPIMAGE_GOARCH) ./cmd/keyclave
	sh packaging/linux/appimage.sh $(APPIMAGE_GOARCH) $(VERSION) \
		$(DIST_DIR)/keyclave-linux-$(APPIMAGE_GOARCH) \
		$(DIST_DIR)/keyclave_$(VERSION)_linux_$(APPIMAGE_GOARCH).AppImage

install-polkit:
	install -Dm644 packaging/linux/io.keyclave.policy /usr/share/polkit-1/actions/io.keyclave.policy
	install -Dm644 packaging/linux/99-keyclave-tpm.rules /etc/udev/rules.d/99-keyclave-tpm.rules
	@echo "Installed Polkit policy and TPM udev rule."

bundle-macos:
	mkdir -p $(DIST_DIR)/Keyclave.app/Contents/MacOS
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/Keyclave.app/Contents/MacOS/keyclave ./cmd/keyclave
	cp packaging/macos/Info.plist $(DIST_DIR)/Keyclave.app/Contents/Info.plist
	@echo "Created $(DIST_DIR)/Keyclave.app. Sign with your Developer ID and packaging/macos/keyclave.entitlements for Secure Enclave."

clean:
	rm -rf $(DIST_DIR)
