VERSION ?= 0.1.0
LDFLAGS := -s -w -X github.com/flaneur2020/keyclave/internal/app.Version=$(VERSION)
DIST_DIR := dist

.PHONY: build build-all test vet clean install-linux install-polkit bundle-macos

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
	sed -i "s|/usr/local/bin/keyclave|$(HOME)/.local/bin/keyclave|g" $(HOME)/.config/systemd/user/keyclave.service
	@echo "Installed to ~/.local/bin/keyclave. Run 'sudo make install-polkit' to enable native Polkit auth dialogs."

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
