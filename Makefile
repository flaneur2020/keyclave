VERSION ?= 0.1.0
LDFLAGS := -s -w -X github.com/sshbuddy/sshbuddy/internal/app.Version=$(VERSION)
DIST_DIR := dist

.PHONY: build build-all test vet clean install-linux install-polkit bundle-macos

build:
	CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/sshbuddy ./cmd/sshbuddy

build-all:
	mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=linux  GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/sshbuddy-linux-amd64  ./cmd/sshbuddy
	CGO_ENABLED=0 GOOS=linux  GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/sshbuddy-linux-arm64  ./cmd/sshbuddy
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/sshbuddy-darwin-arm64 ./cmd/sshbuddy
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/sshbuddy-darwin-amd64 ./cmd/sshbuddy

test:
	go test -race -v ./...

vet:
	CGO_ENABLED=0 GOOS=linux  GOARCH=amd64 go vet ./...
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go vet ./...

install-linux: build
	install -Dm755 $(DIST_DIR)/sshbuddy $(HOME)/.local/bin/sshbuddy
	install -Dm644 packaging/linux/sshbuddy.desktop $(HOME)/.local/share/applications/sshbuddy.desktop
	install -Dm644 packaging/linux/sshbuddy.service $(HOME)/.config/systemd/user/sshbuddy.service
	sed -i "s|/usr/local/bin/sshbuddy|$(HOME)/.local/bin/sshbuddy|g" $(HOME)/.config/systemd/user/sshbuddy.service
	@echo "Installed to ~/.local/bin/sshbuddy. Run 'sudo make install-polkit' to enable native Polkit auth dialogs."

install-polkit:
	install -Dm644 packaging/linux/io.sshbuddy.policy /usr/share/polkit-1/actions/io.sshbuddy.policy
	install -Dm644 packaging/linux/99-sshbuddy-tpm.rules /etc/udev/rules.d/99-sshbuddy-tpm.rules
	@echo "Installed Polkit policy and TPM udev rule."

bundle-macos:
	mkdir -p $(DIST_DIR)/SSHBuddy.app/Contents/MacOS
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/SSHBuddy.app/Contents/MacOS/sshbuddy ./cmd/sshbuddy
	cp packaging/macos/Info.plist $(DIST_DIR)/SSHBuddy.app/Contents/Info.plist
	@echo "Created $(DIST_DIR)/SSHBuddy.app. Sign with your Developer ID and packaging/macos/sshbuddy.entitlements for Secure Enclave."

clean:
	rm -rf $(DIST_DIR)
