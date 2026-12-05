(() => {
  const REPO = 'flaneur2020/keyclave';
  const FALLBACK_TAG = 'v0.3.0';

  // --- Theme toggle ---
  const root = document.documentElement;
  const savedTheme = localStorage.getItem('keyclave-theme');
  const initialTheme = savedTheme || (window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark');
  applyTheme(initialTheme);

  function applyTheme(theme) {
    root.setAttribute('data-theme', theme);
    localStorage.setItem('keyclave-theme', theme);
    const sun = document.getElementById('icon-sun');
    const moon = document.getElementById('icon-moon');
    if (sun && moon) {
      sun.style.display = theme === 'dark' ? 'block' : 'none';
      moon.style.display = theme === 'light' ? 'block' : 'none';
    }
  }

  document.getElementById('theme-toggle')?.addEventListener('click', () => {
    const next = root.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
    applyTheme(next);
  });

  // --- Interactive screenshot showcase ---
  const shots = {
    keys: {
      src: 'assets/01-keys-dark.png',
      alt: 'Keyclave master-detail SSH keys vault in dark mode',
      caption: 'Master-detail vault · TPM/Enclave & local ~/.ssh keys · ssh-agent toggle'
    },
    perm: {
      src: 'assets/03-local-perm-warn-dark.png',
      alt: 'Keyclave detecting insecure 0644 private key permissions with one-click chmod 600 fix',
      caption: 'Detects insecure ~/.ssh key modes with one-click chmod 600 remediation'
    },
    config: {
      src: 'assets/04-ssh-config-dark.png',
      alt: 'Keyclave structured ~/.ssh/config host management table',
      caption: 'Structured Host table & validated raw ~/.ssh/config editor'
    },
    verify: {
      src: 'assets/06-verify-modal-dark.png',
      alt: 'Keyclave identity verification modal showing forwarded SSH agent warning',
      caption: 'Caller PID/command inspection & mandatory prompt on forwarded SSH agents'
    },
    light: {
      src: 'assets/02-keys-light.png',
      alt: 'Keyclave SSH keys vault in light mode',
      caption: 'Zinc light theme · crisp 1px borders & tabular monospace numerals'
    }
  };

  const stageImg = document.getElementById('showcase-img');
  const stageCaption = document.getElementById('showcase-caption');
  const showcaseTabs = Array.from(document.querySelectorAll('[data-shot]'));

  function selectShot(key) {
    const item = shots[key];
    if (!item || !stageImg) return;
    stageImg.src = item.src;
    stageImg.alt = item.alt;
    if (stageCaption) stageCaption.textContent = item.caption;
    showcaseTabs.forEach((btn) => {
      btn.setAttribute('aria-selected', btn.dataset.shot === key ? 'true' : 'false');
    });
  }

  showcaseTabs.forEach((btn, idx) => {
    btn.addEventListener('click', () => selectShot(btn.dataset.shot));
    btn.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
        e.preventDefault();
        const nextIdx = (idx + (e.key === 'ArrowRight' ? 1 : -1) + showcaseTabs.length) % showcaseTabs.length;
        showcaseTabs[nextIdx].focus();
        selectShot(showcaseTabs[nextIdx].dataset.shot);
      }
    });
  });

  // --- Install tabs ---
  const installSnippets = {
    linux: (ver) => `# Download & extract Linux (amd64)
curl -LO https://github.com/${REPO}/releases/download/v${ver}/keyclave_${ver}_linux_amd64.tar.gz
tar -xzf keyclave_${ver}_linux_amd64.tar.gz
cd keyclave_${ver}_linux_amd64

# Install binary, desktop entry & systemd user service
install -Dm755 keyclave ~/.local/bin/keyclave
install -Dm644 packaging/linux/keyclave.desktop ~/.local/share/applications/keyclave.desktop
install -Dm644 packaging/linux/keyclave.service ~/.config/systemd/user/keyclave.service

# Enable native Polkit auth popups & non-root /dev/tpmrm0 access
sudo install -Dm644 packaging/linux/io.keyclave.policy /usr/share/polkit-1/actions/io.keyclave.policy
sudo install -Dm644 packaging/linux/99-keyclave-tpm.rules /etc/udev/rules.d/99-keyclave-tpm.rules
sudo udevadm control --reload-rules && sudo udevadm trigger
sudo usermod -aG tss "$USER"

keyclave doctor && keyclave`,
    macos: (ver) => `# Download & extract macOS (Apple Silicon)
curl -LO https://github.com/${REPO}/releases/download/v${ver}/keyclave_${ver}_darwin_arm64.tar.gz
tar -xzf keyclave_${ver}_darwin_arm64.tar.gz
mv keyclave_${ver}_darwin_arm64/Keyclave.app /Applications/

# Optional: sign with Apple Development / Developer ID for Secure Enclave
codesign --force --sign "Developer ID Application: YOUR NAME" \\
  --entitlements keyclave_${ver}_darwin_arm64/packaging/macos/keyclave.entitlements \\
  /Applications/Keyclave.app

open /Applications/Keyclave.app`,
    source: () => `# Requires Go 1.27+ (CGO_ENABLED=0, no C compiler needed)
git clone https://github.com/${REPO}.git
cd keyclave
make build
./dist/keyclave doctor
./dist/keyclave`
  };

  let activeInstall = /Mac/i.test(navigator.platform || navigator.userAgent) ? 'macos' : 'linux';
  let latestTag = FALLBACK_TAG;

  const installPre = document.getElementById('install-code');
  const installTabs = Array.from(document.querySelectorAll('[data-install]'));

  function renderInstall() {
    const ver = latestTag.replace(/^v/, '');
    if (installPre) {
      installPre.textContent = installSnippets[activeInstall](ver);
    }
    installTabs.forEach((btn) => {
      btn.setAttribute('aria-selected', btn.dataset.install === activeInstall ? 'true' : 'false');
    });
    updateDownloadLinks(latestTag);
  }

  function updateDownloadLinks(tag) {
    const ver = tag.replace(/^v/, '');
    const base = `https://github.com/${REPO}/releases/download/${tag}`;
    document.querySelectorAll('[data-version-badge]').forEach((el) => {
      el.textContent = tag;
    });
    const map = {
      'dl-linux-amd64': `${base}/keyclave_${ver}_linux_amd64.tar.gz`,
      'dl-linux-arm64': `${base}/keyclave_${ver}_linux_arm64.tar.gz`,
      'dl-darwin-arm64': `${base}/keyclave_${ver}_darwin_arm64.tar.gz`,
      'dl-darwin-amd64': `${base}/keyclave_${ver}_darwin_amd64.tar.gz`
    };
    Object.entries(map).forEach(([id, href]) => {
      const a = document.getElementById(id);
      if (a) a.href = href;
    });
    const primaryDl = document.getElementById('hero-download');
    if (primaryDl) {
      const isMac = /Mac/i.test(navigator.platform || navigator.userAgent);
      primaryDl.href = isMac ? map['dl-darwin-arm64'] : map['dl-linux-amd64'];
      const lbl = document.getElementById('hero-download-label');
      if (lbl) lbl.textContent = isMac ? `Download for macOS (${tag})` : `Download for Linux (${tag})`;
    }
  }

  installTabs.forEach((btn) => {
    btn.addEventListener('click', () => {
      activeInstall = btn.dataset.install;
      renderInstall();
    });
  });

  renderInstall();

  // --- Copy buttons ---
  document.querySelectorAll('[data-copy-target]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const target = document.getElementById(btn.dataset.copyTarget);
      if (!target) return;
      try {
        await navigator.clipboard.writeText(target.textContent || '');
        const prev = btn.textContent;
        btn.textContent = 'Copied';
        setTimeout(() => { btn.textContent = prev; }, 1400);
      } catch {
        // Clipboard API unavailable
      }
    });
  });

  // --- Live release tag hydration (non-blocking, falls back to FALLBACK_TAG) ---
  fetch(`https://api.github.com/repos/${REPO}/releases/latest`, {
    headers: { Accept: 'application/vnd.github+json' }
  })
    .then((r) => (r.ok ? r.json() : null))
    .then((data) => {
      if (data && typeof data.tag_name === 'string' && data.tag_name.startsWith('v')) {
        latestTag = data.tag_name;
        renderInstall();
      }
    })
    .catch(() => {});
})();
