(() => {
  const REPO = 'flaneur2020/keyclave';
  let latestTag = 'v0.3.0';
  let activeShot = 'keys';
  let activeInstall = /Mac/i.test(navigator.platform || navigator.userAgent) ? 'macos' : 'linux';

  const root = document.documentElement;
  const stageImg = document.getElementById('showcase-img');
  const shotTabs = Array.from(document.querySelectorAll('[data-shot]'));
  const installTabs = Array.from(document.querySelectorAll('[data-install]'));
  const installPre = document.getElementById('install-code');

  function getTheme() {
    return root.getAttribute('data-theme') || 'dark';
  }

  function applyTheme(theme) {
    root.setAttribute('data-theme', theme);
    localStorage.setItem('keyclave-theme', theme);
    document.getElementById('icon-sun').style.display = theme === 'dark' ? 'block' : 'none';
    document.getElementById('icon-moon').style.display = theme === 'light' ? 'block' : 'none';
    renderShot();
  }

  function renderShot() {
    const map = {
      keys: getTheme() === 'light' ? 'assets/02-keys-light.png' : 'assets/01-keys-dark.png',
      config: 'assets/04-ssh-config-dark.png',
      verify: 'assets/06-verify-modal-dark.png'
    };
    if (stageImg) stageImg.src = map[activeShot] || map.keys;
    shotTabs.forEach((b) => b.setAttribute('aria-selected', b.dataset.shot === activeShot ? 'true' : 'false'));
  }

  function renderInstall() {
    const ver = latestTag.replace(/^v/, '');
    const isMac = /Mac/i.test(navigator.platform || navigator.userAgent);
    const dlBase = `https://github.com/${REPO}/releases/download/${latestTag}`;

    document.querySelectorAll('[data-version-badge]').forEach((el) => { el.textContent = latestTag; });
    const heroDl = document.getElementById('hero-download');
    const heroLbl = document.getElementById('hero-download-label');
    if (heroDl && heroLbl) {
      heroDl.href = isMac
        ? `${dlBase}/keyclave_${ver}_darwin_arm64.tar.gz`
        : `${dlBase}/keyclave_${ver}_linux_amd64.tar.gz`;
      heroLbl.textContent = isMac ? `Download for macOS (${latestTag})` : `Download for Linux (${latestTag})`;
    }

    const snippets = {
      linux: `curl -LO ${dlBase}/keyclave_${ver}_linux_amd64.tar.gz\ntar -xzf keyclave_${ver}_linux_amd64.tar.gz && cd keyclave_${ver}_linux_amd64\n./keyclave`,
      macos: `curl -LO ${dlBase}/keyclave_${ver}_darwin_arm64.tar.gz\ntar -xzf keyclave_${ver}_darwin_arm64.tar.gz\nmv keyclave_${ver}_darwin_arm64/Keyclave.app /Applications/ && open /Applications/Keyclave.app`
    };
    if (installPre) installPre.textContent = snippets[activeInstall];
    installTabs.forEach((b) => b.setAttribute('aria-selected', b.dataset.install === activeInstall ? 'true' : 'false'));
  }

  document.getElementById('theme-toggle')?.addEventListener('click', () => {
    applyTheme(getTheme() === 'dark' ? 'light' : 'dark');
  });

  shotTabs.forEach((b) => b.addEventListener('click', () => {
    activeShot = b.dataset.shot;
    renderShot();
  }));

  installTabs.forEach((b) => b.addEventListener('click', () => {
    activeInstall = b.dataset.install;
    renderInstall();
  }));

  document.getElementById('copy-install')?.addEventListener('click', async (e) => {
    try {
      await navigator.clipboard.writeText(installPre?.textContent || '');
      e.currentTarget.textContent = 'Copied';
      setTimeout(() => { e.currentTarget.textContent = 'Copy'; }, 1200);
    } catch {}
  });

  const saved = localStorage.getItem('keyclave-theme');
  applyTheme(saved || (window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark'));
  renderInstall();

  fetch(`https://api.github.com/repos/${REPO}/releases/latest`, { headers: { Accept: 'application/vnd.github+json' } })
    .then((r) => (r.ok ? r.json() : null))
    .then((d) => {
      if (d?.tag_name?.startsWith('v')) {
        latestTag = d.tag_name;
        renderInstall();
      }
    })
    .catch(() => {});
})();
