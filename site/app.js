(() => {
  const REPO = 'flaneur2020/keyclave';
  let latestTag = 'v0.5.0';

  const root = document.documentElement;
  const screenshot = document.getElementById('app-screenshot');

  // Detect current OS & architecture
  const ua = navigator.userAgent || '';
  const plat = navigator.platform || '';
  const isMac = /Mac/i.test(plat) || /Macintosh/i.test(ua);
  let isArm = /arm64|aarch64/i.test(ua) || isMac; // Apple Silicon default on macOS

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
      'dl-lin-x64': `${base}/keyclave_${ver}_linux_amd64.AppImage`,
      'dl-lin-arm': `${base}/keyclave_${ver}_linux_arm64.AppImage`,
      'dl-sums': `${base}/checksums.txt`
    };
    Object.entries(urls).forEach(([id, href]) => {
      const el = document.getElementById(id);
      if (el) el.href = href;
    });

    // Pick best default binary for current OS + architecture
    let defaultId = 'dl-lin-x64';
    let primaryText = 'Download for Linux';
    if (isMac) {
      defaultId = isArm ? 'dl-mac-arm' : 'dl-mac-x64';
      primaryText = 'Download for macOS';
    } else {
      defaultId = isArm ? 'dl-lin-arm' : 'dl-lin-x64';
      primaryText = 'Download for Linux';
    }

    const primary = document.getElementById('dl-primary');
    const primaryLabel = document.getElementById('dl-primary-label');
    if (primary && primaryLabel) {
      primary.href = urls[defaultId];
      primaryLabel.textContent = primaryText;
    }

    document.querySelectorAll('.dl-item').forEach((el) => {
      el.classList.toggle('is-recommended', el.id === defaultId);
    });

    const spec = document.getElementById('version-spec');
    if (spec) {
      spec.textContent = `${tag} · ~6 MB · Local-only · Pure Go`;
    }
  }

  // Refine CPU architecture via UA Client Hints where available (Chrome/Edge)
  if (navigator.userAgentData?.getHighEntropyValues) {
    navigator.userAgentData.getHighEntropyValues(['architecture']).then((info) => {
      if (info.architecture === 'x86') {
        isArm = false;
        updateDownloads(latestTag);
      } else if (info.architecture === 'arm') {
        isArm = true;
        updateDownloads(latestTag);
      }
    }).catch(() => {});
  }

  // Theme toggle — defaults to dark mode unless user explicitly chose light.
  document.getElementById('theme-toggle')?.addEventListener('click', () => {
    const next = root.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
    localStorage.setItem('keyclave-theme', next);
    applyTheme(next);
  });

  const saved = localStorage.getItem('keyclave-theme');
  applyTheme(saved === 'light' ? 'light' : 'dark');

  // Right-chevron dropdown menu
  const dropdown = document.getElementById('dl-dropdown');
  const trigger = document.getElementById('dl-trigger');
  const menu = document.getElementById('dl-menu');

  function setMenuOpen(open) {
    if (!dropdown || !trigger) return;
    dropdown.classList.toggle('is-open', open);
    trigger.setAttribute('aria-expanded', open ? 'true' : 'false');
  }

  trigger?.addEventListener('click', (e) => {
    e.stopPropagation();
    setMenuOpen(!dropdown.classList.contains('is-open'));
  });

  menu?.addEventListener('click', (e) => {
    if (e.target.closest('a')) {
      setMenuOpen(false);
    }
  });

  document.addEventListener('click', (e) => {
    if (dropdown && !dropdown.contains(e.target)) {
      setMenuOpen(false);
    }
  });

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && dropdown?.classList.contains('is-open')) {
      setMenuOpen(false);
      trigger?.focus();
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
