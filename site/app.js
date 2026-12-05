(() => {
  const REPO = 'flaneur2020/keyclave';
  let latestTag = 'v0.4.0';

  const root = document.documentElement;
  const screenshot = document.getElementById('app-screenshot');

  function applyTheme(theme) {
    root.setAttribute('data-theme', theme);
    const sun = document.getElementById('icon-sun');
    const moon = document.getElementById('icon-moon');
    if (sun && moon) {
      sun.style.display = theme === 'dark' ? 'block' : 'none';
      moon.style.display = theme === 'light' ? 'block' : 'none';
    }
    if (screenshot) {
      screenshot.src = theme === 'light' ? 'assets/02-keys-light.png' : 'assets/01-keys-dark.png';
    }
  }

  function updateDownloads(tag) {
    const ver = tag.replace(/^v/, '');
    const base = `https://github.com/${REPO}/releases/download/${tag}`;
    const urls = {
      'dl-mac-arm': `${base}/keyclave_${ver}_darwin_arm64.dmg`,
      'dl-mac-x64': `${base}/keyclave_${ver}_darwin_amd64.dmg`,
      'dl-lin-x64': `${base}/keyclave_${ver}_linux_amd64.tar.gz`,
      'dl-lin-arm': `${base}/keyclave_${ver}_linux_arm64.tar.gz`,
      'dl-sums': `${base}/checksums.txt`
    };
    Object.entries(urls).forEach(([id, href]) => {
      const el = document.getElementById(id);
      if (el) el.href = href;
    });

    const isMac = /Mac/i.test(navigator.platform || navigator.userAgent);
    const primary = document.getElementById('primary-download');
    const label = document.getElementById('primary-download-label');
    if (primary && label) {
      primary.href = isMac ? urls['dl-mac-arm'] : urls['dl-lin-x64'];
      label.textContent = isMac ? 'Download for macOS (.dmg)' : 'Download for Linux (.tar.gz)';
    }

    const spec = document.getElementById('version-spec');
    if (spec) {
      spec.textContent = `${tag} · ~13 MB · Local-only · Pure Go`;
    }
  }

  // Theme toggle — always defaults to dark mode unless user explicitly toggled.
  document.getElementById('theme-toggle')?.addEventListener('click', () => {
    const next = root.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
    localStorage.setItem('keyclave-theme', next);
    applyTheme(next);
  });

  const saved = localStorage.getItem('keyclave-theme');
  applyTheme(saved === 'light' ? 'light' : 'dark');

  // Download dropdown menu
  const dropdown = document.getElementById('dl-dropdown');
  const toggleBtn = document.getElementById('dl-toggle');
  const menu = document.getElementById('dl-menu');

  function setMenuOpen(open) {
    if (!menu || !toggleBtn) return;
    menu.hidden = !open;
    toggleBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
  }

  toggleBtn?.addEventListener('click', (e) => {
    e.stopPropagation();
    setMenuOpen(menu.hidden);
  });

  document.addEventListener('click', (e) => {
    if (dropdown && !dropdown.contains(e.target)) {
      setMenuOpen(false);
    }
  });

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      setMenuOpen(false);
    }
  });

  updateDownloads(latestTag);

  fetch(`https://api.github.com/repos/${REPO}/releases/latest`, {
    headers: { Accept: 'application/vnd.github+json' }
  })
    .then((r) => (r.ok ? r.json() : null))
    .then((d) => {
      if (d?.tag_name?.startsWith('v')) {
        latestTag = d.tag_name;
        updateDownloads(latestTag);
      }
    })
    .catch(() => {});
})();
