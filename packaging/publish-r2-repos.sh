#!/usr/bin/env bash
# Build and publish signed APT, RPM, and Pacman repositories to Cloudflare R2 (pkg.becklabs.dev).
# Preserves existing packages from other Beck Labs tools in the same bucket and auto-generates
# https://pkg.becklabs.dev/index.html directly from the live package list in the bucket.
#
# Required env vars:
#   R2_ENDPOINT             e.g. https://<account_id>.r2.cloudflarestorage.com
#   R2_BUCKET               e.g. becklabs-pkg
#   AWS_ACCESS_KEY_ID       R2 S3 API access key
#   AWS_SECRET_ACCESS_KEY   R2 S3 API secret key
#   PKG_GPG_PRIVATE_KEY     ASCII-armored GPG private signing key
#   PKG_DIR                 Directory containing newly built *.deb, *.rpm, *.pkg.tar.zst
# Optional env vars:
#   PKG_SLUG                Package slug being published (default: switchgear)
#   PKG_GPG_PASSPHRASE      Passphrase if the signing key is passphrase-protected
#   INSTALL_SH_PATH         Path to <slug>/install.sh to publish
#   SETUP_REPO_SH_PATH      Path to setup-repo.sh to publish (only when updating shared script)
#   INDEX_HTML_PATH         Optional manual override for index.html (default: auto-generated)
#   SKIP_INDEX_HTML         Set to 1 to skip uploading index.html

set -euo pipefail

generate_index_html() {
  local out_file="$1"
  local key_fpr="$2"
  shift 2
  local pkgs=("$@")

  if [ "${#pkgs[@]}" -eq 0 ]; then
    pkgs=("${PKG_SLUG:-switchgear}")
  fi

  local default_pkg="${pkgs[0]}"
  local all_pkgs_str="${pkgs[*]}"
  local pills_html=""
  local footer_links_html=""
  local pkg_json=""

  for p in "${pkgs[@]}"; do
    local active_cls=""
    if [ "$p" = "$default_pkg" ]; then
      active_cls=" active"
    fi
    pills_html="${pills_html}          <button type=\"button\" class=\"pkg-pill${active_cls}\" data-pkg=\"${p}\">${p}</button>"$'\n'
    footer_links_html="${footer_links_html}        <a href=\"https://github.com/beckhq/${p}\">beckhq/${p}</a> ·"$'\n'
    if [ -n "$pkg_json" ]; then
      pkg_json="${pkg_json}, \"${p}\""
    else
      pkg_json="\"${p}\""
    fi
  done

  cat > "$out_file" <<EOF
<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <meta name="color-scheme" content="dark" />
    <title>Beck Labs Package Repository · pkg.becklabs.dev</title>
    <style>
      :root {
        --bg: #0c0f14;
        --panel: #131820;
        --well: #090c10;
        --border: #232b37;
        --border-strong: #344052;
        --text: #eceae4;
        --muted: #939dab;
        --accent: #e66043;
        --emerald: #4fd18b;
      }
      * { box-sizing: border-box; }
      body {
        margin: 0;
        padding: 40px 20px 64px;
        background: var(--bg);
        color: var(--text);
        font: 15px/1.6 -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif;
      }
      main { max-width: 840px; margin: 0 auto; }
      .masthead {
        display: flex;
        align-items: center;
        gap: 14px;
        margin-bottom: 10px;
      }
      .masthead svg { flex-shrink: 0; }
      h1 { margin: 0; font-size: 28px; letter-spacing: 0.02em; line-height: 1.1; }
      .sub { color: var(--muted); margin: 0 0 22px; }
      .pkg-bar {
        display: flex;
        align-items: center;
        flex-wrap: wrap;
        gap: 8px;
        padding: 14px 16px;
        margin-bottom: 20px;
        background: var(--panel);
        border: 1px solid var(--border);
        border-radius: 10px;
      }
      .pkg-bar-label {
        font: 600 11px/1 ui-monospace, SFMono-Regular, Menlo, monospace;
        letter-spacing: 0.08em;
        text-transform: uppercase;
        color: var(--muted);
        margin-right: 6px;
      }
      .pkg-pill {
        appearance: none;
        font: 600 12.5px/1 ui-monospace, SFMono-Regular, Menlo, monospace;
        padding: 7px 11px;
        border-radius: 6px;
        border: 1px solid var(--border-strong);
        background: var(--well);
        color: var(--text);
        cursor: pointer;
        transition: border-color 140ms ease, background-color 140ms ease, color 140ms ease;
      }
      .pkg-pill:hover { border-color: var(--accent); color: var(--accent); }
      .pkg-pill.active {
        background: var(--accent);
        border-color: var(--accent);
        color: #faf8f4;
      }
      .card {
        background: var(--panel);
        border: 1px solid var(--border);
        border-radius: 10px;
        padding: 20px 22px;
        margin-bottom: 18px;
      }
      .card h2 {
        margin: 0 0 6px;
        font-size: 16px;
        display: flex;
        align-items: center;
        flex-wrap: wrap;
        gap: 10px;
      }
      .tag {
        font: 600 11px/1 ui-monospace, SFMono-Regular, Menlo, monospace;
        padding: 4px 7px;
        border-radius: 5px;
        background: rgba(230, 96, 67, 0.14);
        color: var(--accent);
        border: 1px solid rgba(230, 96, 67, 0.35);
      }
      .tag.green {
        background: rgba(79, 209, 139, 0.12);
        color: var(--emerald);
        border-color: rgba(79, 209, 139, 0.35);
      }
      p { margin: 6px 0 12px; color: var(--muted); font-size: 14px; }
      code {
        font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        font-size: 0.92em;
      }
      pre {
        margin: 0;
        padding: 13px 15px;
        background: var(--well);
        border: 1px solid var(--border);
        border-radius: 8px;
        overflow-x: auto;
        font: 12.5px/1.55 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        color: var(--text);
      }
      a { color: var(--accent); text-decoration: none; }
      a:hover { text-decoration: underline; }
      footer {
        margin-top: 32px;
        padding-top: 16px;
        border-top: 1px solid var(--border);
        color: var(--muted);
        font-size: 13px;
        display: flex;
        flex-wrap: wrap;
        gap: 6px;
      }
    </style>
  </head>
  <body>
    <main>
      <div class="masthead">
        <svg width="32" height="32" viewBox="0 0 64 64" fill="none" role="img" aria-label="Beck Labs mark">
          <path fill="#eceae4" fill-rule="evenodd" d="M13 10 H36 C44.8 10 50.2 14.8 50.2 22 C50.2 26.8 47.4 30.4 42.8 32.1 C47.8 33.6 51 37.3 51 42.6 V44.8 H43.4 V42.4 C43.4 38.2 40.4 35.8 35.2 35.8 H20.6 V36.8 H13 V10 Z M20.6 17.2 V28.8 H35.2 C39.8 28.8 42.4 26.6 42.4 23 C42.4 19.4 39.8 17.2 35.2 17.2 H20.6 Z"/>
          <path fill="#e66043" d="M13 40 H20.6 V48 H51 V55.2 H13 V40 Z"/>
        </svg>
        <h1>Beck Labs Package Repository</h1>
      </div>
      <p class="sub">
        Signed native Linux repositories (APT, DNF/RPM, and Pacman) and universal installers for
        <a href="https://github.com/beckhq">Beck Labs</a> open-source tools.
        GPG public key: <a href="/gpg.asc"><code>https://pkg.becklabs.dev/gpg.asc</code></a>
        (<code>${key_fpr}</code>)
      </p>

      <div class="pkg-bar" role="group" aria-label="Published packages">
        <span class="pkg-bar-label">Published Packages</span>
${pills_html}      </div>

      <section class="card">
        <h2><span class="tag green">ONE-LINER</span> Auto-Detect Linux Distro (pacman / apt / dnf)</h2>
        <p>Registers the signed Beck Labs repository and installs via your native package manager so OS updates keep tools current automatically. Pass multiple package names to install them together.</p>
        <pre id="cmd-oneliner">curl -fsSL https://pkg.becklabs.dev/setup-repo.sh | sudo sh -s -- ${default_pkg}</pre>
      </section>

      <section class="card">
        <h2><span class="tag">ARCH / OMARCHY</span> Pacman</h2>
        <p>Add the signed repository once; <code>sudo pacman -Syu</code> keeps packages updated automatically.</p>
        <pre id="cmd-pacman">curl -fsSL https://pkg.becklabs.dev/gpg.asc | sudo pacman-key --add -
sudo pacman-key --lsign-key ${key_fpr}

printf '\n[becklabs]\nServer = https://pkg.becklabs.dev/pacman/\$arch\n' | sudo tee -a /etc/pacman.conf
sudo pacman -Sy ${default_pkg}</pre>
      </section>

      <section class="card">
        <h2><span class="tag">UBUNTU / DEBIAN / WSL2</span> APT</h2>
        <p>Signed DEB822 repository for <code>amd64</code> and <code>arm64</code>; auto-updates via <code>apt upgrade</code>.</p>
        <pre id="cmd-apt">sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://pkg.becklabs.dev/gpg.asc | sudo tee /etc/apt/keyrings/becklabs.asc >/dev/null

cat &lt;&lt;'EOT' | sudo tee /etc/apt/sources.list.d/becklabs.sources
Types: deb
URIs: https://pkg.becklabs.dev/apt
Suites: stable
Components: main
Signed-By: /etc/apt/keyrings/becklabs.asc
EOT

sudo apt-get update &amp;&amp; sudo apt-get install -y ${default_pkg}</pre>
      </section>

      <section class="card">
        <h2><span class="tag">FEDORA / RHEL / ROCKY</span> DNF / RPM</h2>
        <p>Signed RPM repository for <code>x86_64</code> and <code>aarch64</code>; auto-updates via <code>dnf upgrade</code>.</p>
        <pre id="cmd-dnf">cat &lt;&lt;'EOT' | sudo tee /etc/yum.repos.d/becklabs.repo
[becklabs]
name=Beck Labs Repository
baseurl=https://pkg.becklabs.dev/rpm
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=https://pkg.becklabs.dev/gpg.asc
EOT

sudo dnf install -y ${default_pkg}</pre>
      </section>

      <section class="card">
        <h2><span class="tag green">ZERO SUDO</span> Universal Shell Installer &amp; Homebrew</h2>
        <p>Static Linux <code>musl</code> binaries (zero glibc dependency) and universal macOS binaries, verified with <code>SHA256SUMS.txt</code>.</p>
        <pre id="cmd-standalone"># Any Linux distro, WSL2, or macOS (installs to ~/.local/bin)
curl -fsSL https://pkg.becklabs.dev/${default_pkg}/install.sh | sh

# Or Homebrew (macOS &amp; Linux)
brew install beckhq/tap/${default_pkg}</pre>
      </section>

      <footer>
        <a href="https://becklabs.net">becklabs.net</a> ·
${footer_links_html}        <a href="https://github.com/beckhq/homebrew-tap">beckhq/homebrew-tap</a>
      </footer>
    </main>

    <script>
      (() => {
        const fpr = "${key_fpr}";
        const pkgs = [${pkg_json}];
        const allStr = "${all_pkgs_str}";
        const buttons = document.querySelectorAll(".pkg-pill");

        function selectPkg(pkg) {
          buttons.forEach((b) => b.classList.toggle("active", b.dataset.pkg === pkg));
          document.getElementById("cmd-oneliner").textContent =
            pkgs.length > 1
              ? "curl -fsSL https://pkg.becklabs.dev/setup-repo.sh | sudo sh -s -- " + pkg + "\n# Or install all published Beck Labs Linux tools at once:\ncurl -fsSL https://pkg.becklabs.dev/setup-repo.sh | sudo sh -s -- " + allStr
              : "curl -fsSL https://pkg.becklabs.dev/setup-repo.sh | sudo sh -s -- " + pkg;
          document.getElementById("cmd-pacman").textContent =
            "curl -fsSL https://pkg.becklabs.dev/gpg.asc | sudo pacman-key --add -\n" +
            "sudo pacman-key --lsign-key " + fpr + "\n\n" +
            "printf '\\\\n[becklabs]\\\\nServer = https://pkg.becklabs.dev/pacman/\$arch\\\\n' | sudo tee -a /etc/pacman.conf\n" +
            "sudo pacman -Sy " + pkg;
          document.getElementById("cmd-apt").textContent =
            "sudo install -d -m 0755 /etc/apt/keyrings\n" +
            "curl -fsSL https://pkg.becklabs.dev/gpg.asc | sudo tee /etc/apt/keyrings/becklabs.asc >/dev/null\n\n" +
            "cat <<'EOT' | sudo tee /etc/apt/sources.list.d/becklabs.sources\n" +
            "Types: deb\nURIs: https://pkg.becklabs.dev/apt\nSuites: stable\nComponents: main\nSigned-By: /etc/apt/keyrings/becklabs.asc\nEOT\n\n" +
            "sudo apt-get update && sudo apt-get install -y " + pkg;
          document.getElementById("cmd-dnf").textContent =
            "cat <<'EOT' | sudo tee /etc/yum.repos.d/becklabs.repo\n" +
            "[becklabs]\nname=Beck Labs Repository\nbaseurl=https://pkg.becklabs.dev/rpm\nenabled=1\ngpgcheck=1\nrepo_gpgcheck=1\ngpgkey=https://pkg.becklabs.dev/gpg.asc\nEOT\n\n" +
            "sudo dnf install -y " + pkg;
          document.getElementById("cmd-standalone").textContent =
            "# Any Linux distro, WSL2, or macOS (installs to ~/.local/bin)\n" +
            "curl -fsSL https://pkg.becklabs.dev/" + pkg + "/install.sh | sh\n\n" +
            "# Or Homebrew (macOS & Linux)\n" +
            "brew install beckhq/tap/" + pkg;
        }

        buttons.forEach((b) => b.addEventListener("click", () => selectPkg(b.dataset.pkg)));
        if (pkgs.length > 0) selectPkg(pkgs[0]);
      })();
    </script>
  </body>
</html>
EOF
}

if [ "${PUBLISH_R2_LIB_ONLY:-0}" = "1" ]; then
  return 0 2>/dev/null || exit 0
fi

: "${R2_ENDPOINT:?R2_ENDPOINT is required}"
: "${R2_BUCKET:?R2_BUCKET is required}"
: "${AWS_ACCESS_KEY_ID:?AWS_ACCESS_KEY_ID is required}"
: "${AWS_SECRET_ACCESS_KEY:?AWS_SECRET_ACCESS_KEY is required}"
: "${PKG_GPG_PRIVATE_KEY:?PKG_GPG_PRIVATE_KEY is required}"
: "${PKG_DIR:?PKG_DIR is required}"

PKG_SLUG="${PKG_SLUG:-switchgear}"
POOL_PREFIX="${PKG_SLUG:0:1}"

export AWS_DEFAULT_REGION="auto"
export AWS_EC2_METADATA_DISABLED="true"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT INT TERM

export GNUPGHOME="${WORK}/gnupg"
mkdir -p "$GNUPGHOME"
chmod 0700 "$GNUPGHOME"

printf '%s\n' "$PKG_GPG_PRIVATE_KEY" | gpg --batch --import

KEY_FPR="$(gpg --list-secret-keys --with-colons | awk -F: '$1 == "fpr" { print $10; exit }')"
[ -n "$KEY_FPR" ] || { echo "error: failed to import GPG signing key" >&2; exit 1; }
echo "Imported signing key fingerprint: ${KEY_FPR}"

GPG_EXTRA=(--batch --yes --pinentry-mode loopback)
if [ -n "${PKG_GPG_PASSPHRASE:-}" ]; then
  printf '%s' "$PKG_GPG_PASSPHRASE" > "${WORK}/gpg-pass"
  chmod 0600 "${WORK}/gpg-pass"
  GPG_EXTRA+=(--passphrase-file "${WORK}/gpg-pass")
fi

gpg --armor --export "$KEY_FPR" > "${WORK}/gpg.asc"

S3="s3://${R2_BUCKET}"
s3_cmd() {
  aws --endpoint-url "$R2_ENDPOINT" s3 "$@"
}

REPO="${WORK}/repo"
mkdir -p \
  "${REPO}/apt/pool/main/${POOL_PREFIX}/${PKG_SLUG}" \
  "${REPO}/apt/dists/stable/main/binary-amd64" \
  "${REPO}/apt/dists/stable/main/binary-arm64" \
  "${REPO}/rpm/packages" \
  "${REPO}/pacman/x86_64" \
  "${REPO}/pacman/aarch64"

sync_existing_prefix() {
  local s3_prefix="$1"
  local local_dir="$2"
  shift 2
  local listing
  if ! listing="$(s3_cmd ls "${s3_prefix}/" 2>&1)"; then
    # `aws s3 ls` exits 1 with empty output when a prefix has no objects yet;
    # any error message indicates a real R2/auth/network failure and must abort.
    if [ -n "$listing" ]; then
      echo "error: failed listing ${s3_prefix}/: ${listing}" >&2
      exit 1
    fi
    return 0
  fi
  [ -n "$listing" ] || return 0
  s3_cmd sync "$s3_prefix" "$local_dir" "$@" --only-show-errors
}

echo "Syncing existing packages from ${S3}..."
sync_existing_prefix "${S3}/apt/pool" "${REPO}/apt/pool"
sync_existing_prefix "${S3}/rpm/packages" "${REPO}/rpm/packages"
sync_existing_prefix "${S3}/pacman/x86_64" "${REPO}/pacman/x86_64" --exclude "*" --include "*.pkg.tar.zst*"
sync_existing_prefix "${S3}/pacman/aarch64" "${REPO}/pacman/aarch64" --exclude "*" --include "*.pkg.tar.zst*"

# ---- Stage new packages ----
for f in "${PKG_DIR}"/*.deb; do
  [ -f "$f" ] || continue
  cp -f "$f" "${REPO}/apt/pool/main/${POOL_PREFIX}/${PKG_SLUG}/"
done

for f in "${PKG_DIR}"/*.rpm; do
  [ -f "$f" ] || continue
  cp -f "$f" "${REPO}/rpm/packages/"
done

for f in "${PKG_DIR}"/*x86_64*.pkg.tar.zst; do
  [ -f "$f" ] || continue
  cp -f "$f" "${REPO}/pacman/x86_64/"
done

for f in "${PKG_DIR}"/*aarch64*.pkg.tar.zst; do
  [ -f "$f" ] || continue
  cp -f "$f" "${REPO}/pacman/aarch64/"
done

# ---- Discover all published package slugs in the bucket (sorted) ----
PUBLISHED_PKGS=()
while IFS= read -r slug; do
  [ -n "$slug" ] || continue
  if [[ "$slug" =~ ^[a-z0-9][a-z0-9._-]*$ ]]; then
    PUBLISHED_PKGS+=("$slug")
  fi
done < <(
  find "${REPO}/apt/pool/main" -mindepth 2 -maxdepth 2 -type d -exec basename {} \; 2>/dev/null | sort -u
)
if [ "${#PUBLISHED_PKGS[@]}" -eq 0 ]; then
  PUBLISHED_PKGS=("$PKG_SLUG")
fi
echo "Discovered published packages in bucket: ${PUBLISHED_PKGS[*]}"

# ---- 1. Build & sign APT repository ----
echo "Building APT repository metadata..."
(
  cd "${REPO}/apt"
  for arch in amd64 arm64; do
    dpkg-scanpackages --multiversion --arch "$arch" pool/main > "dists/stable/main/binary-${arch}/Packages"
    gzip -k -9 -f "dists/stable/main/binary-${arch}/Packages"
  done

  apt-ftparchive \
    -o APT::FTPArchive::Release::Origin="Beck Labs" \
    -o APT::FTPArchive::Release::Label="Beck Labs" \
    -o APT::FTPArchive::Release::Suite="stable" \
    -o APT::FTPArchive::Release::Codename="stable" \
    -o APT::FTPArchive::Release::Architectures="amd64 arm64" \
    -o APT::FTPArchive::Release::Components="main" \
    -o APT::FTPArchive::Release::Description="Beck Labs Official APT Repository" \
    release dists/stable > dists/stable/Release

  gpg "${GPG_EXTRA[@]}" --default-key "$KEY_FPR" --digest-algo SHA256 \
    --clearsign -o dists/stable/InRelease dists/stable/Release
  gpg "${GPG_EXTRA[@]}" --default-key "$KEY_FPR" --digest-algo SHA256 \
    -abs -o dists/stable/Release.gpg dists/stable/Release
)

# ---- 2. Build & sign RPM repository ----
echo "Signing RPM packages and building RPM repository metadata..."
cat > "${WORK}/rpm-gpg" <<EOF
#!/usr/bin/env bash
if [ -f "${WORK}/gpg-pass" ]; then
  exec gpg --batch --yes --pinentry-mode loopback --passphrase-file "${WORK}/gpg-pass" "\$@"
else
  exec gpg --batch --yes --pinentry-mode loopback --passphrase '' "\$@"
fi
EOF
chmod +x "${WORK}/rpm-gpg"

for rpm_file in "${REPO}/rpm/packages/"*.rpm; do
  [ -f "$rpm_file" ] || continue
  if ! rpm -K "$rpm_file" 2>/dev/null | grep -qi "pgp"; then
    rpm --define "_gpg_name ${KEY_FPR}" --define "__gpg ${WORK}/rpm-gpg" --addsign "$rpm_file"
  fi
done
createrepo_c --no-database "${REPO}/rpm"
gpg "${GPG_EXTRA[@]}" --default-key "$KEY_FPR" --digest-algo SHA256 \
  --detach-sign --armor -o "${REPO}/rpm/repodata/repomd.xml.asc" "${REPO}/rpm/repodata/repomd.xml"

# ---- 3. Build & sign Pacman repositories (x86_64 + aarch64) ----
echo "Building Pacman repository databases..."
for arch in x86_64 aarch64; do
  ARCH_DIR="${REPO}/pacman/${arch}"
  shopt -s nullglob
  PKGS=("${ARCH_DIR}"/*.pkg.tar.zst)
  shopt -u nullglob
  [ "${#PKGS[@]}" -gt 0 ] || continue

  for pkg in "${PKGS[@]}"; do
    if [ ! -f "${pkg}.sig" ]; then
      gpg "${GPG_EXTRA[@]}" --default-key "$KEY_FPR" --detach-sign --output "${pkg}.sig" "$pkg"
    fi
  done

  # Build becklabs.db.tar.gz and becklabs.files.tar.gz using official Arch repo-add
  rm -f "${ARCH_DIR}"/becklabs.db* "${ARCH_DIR}"/becklabs.files*
  docker run --rm \
    -u "$(id -u):$(id -g)" \
    -v "${ARCH_DIR}:/repo" \
    -w /repo \
    archlinux:base \
    bash -c 'shopt -s nullglob; repo-add becklabs.db.tar.gz *.pkg.tar.zst'

  # Sign databases on host with our imported GPG key, and materialize real files for S3/R2
  gpg "${GPG_EXTRA[@]}" --default-key "$KEY_FPR" --detach-sign \
    --output "${ARCH_DIR}/becklabs.db.tar.gz.sig" "${ARCH_DIR}/becklabs.db.tar.gz"
  gpg "${GPG_EXTRA[@]}" --default-key "$KEY_FPR" --detach-sign \
    --output "${ARCH_DIR}/becklabs.files.tar.gz.sig" "${ARCH_DIR}/becklabs.files.tar.gz"

  rm -f "${ARCH_DIR}/becklabs.db" "${ARCH_DIR}/becklabs.db.sig" \
        "${ARCH_DIR}/becklabs.files" "${ARCH_DIR}/becklabs.files.sig"
  cp "${ARCH_DIR}/becklabs.db.tar.gz" "${ARCH_DIR}/becklabs.db"
  cp "${ARCH_DIR}/becklabs.db.tar.gz.sig" "${ARCH_DIR}/becklabs.db.sig"
  cp "${ARCH_DIR}/becklabs.files.tar.gz" "${ARCH_DIR}/becklabs.files"
  cp "${ARCH_DIR}/becklabs.files.tar.gz.sig" "${ARCH_DIR}/becklabs.files.sig"
done

# ---- 4. Upload packages first (immutable), then indexes second (short TTL) ----
echo "Uploading packages to ${S3}..."
s3_cmd sync "${REPO}/apt/pool" "${S3}/apt/pool" \
  --cache-control "public, max-age=31536000, immutable" --only-show-errors
s3_cmd sync "${REPO}/rpm/packages" "${S3}/rpm/packages" \
  --cache-control "public, max-age=31536000, immutable" --only-show-errors
for arch in x86_64 aarch64; do
  s3_cmd sync "${REPO}/pacman/${arch}" "${S3}/pacman/${arch}" \
    --exclude "*" --include "*.pkg.tar.zst" --include "*.pkg.tar.zst.sig" \
    --cache-control "public, max-age=31536000, immutable" --only-show-errors
done

echo "Uploading signed repository metadata to ${S3}..."
s3_cmd sync "${REPO}/apt/dists" "${S3}/apt/dists" \
  --delete --cache-control "public, max-age=300" --only-show-errors
s3_cmd sync "${REPO}/rpm/repodata" "${S3}/rpm/repodata" \
  --delete --cache-control "public, max-age=300" --only-show-errors
for arch in x86_64 aarch64; do
  s3_cmd sync "${REPO}/pacman/${arch}" "${S3}/pacman/${arch}" \
    --exclude "*" --include "becklabs.db*" --include "becklabs.files*" \
    --cache-control "public, max-age=300" --only-show-errors
done

s3_cmd cp "${WORK}/gpg.asc" "${S3}/gpg.asc" \
  --content-type "application/pgp-keys" \
  --cache-control "public, max-age=3600" --only-show-errors

if [ -n "${INSTALL_SH_PATH:-}" ] && [ -f "${INSTALL_SH_PATH}" ]; then
  s3_cmd cp "${INSTALL_SH_PATH}" "${S3}/${PKG_SLUG}/install.sh" \
    --content-type "text/x-shellscript; charset=utf-8" \
    --cache-control "public, max-age=300" --only-show-errors
fi

if [ "${SKIP_INDEX_HTML:-0}" != "1" ]; then
  if [ -n "${INDEX_HTML_PATH:-}" ] && [ -f "${INDEX_HTML_PATH}" ]; then
    INDEX_SRC="${INDEX_HTML_PATH}"
  else
    INDEX_SRC="${WORK}/index.html"
    generate_index_html "$INDEX_SRC" "$KEY_FPR" "${PUBLISHED_PKGS[@]}"
  fi
  s3_cmd cp "$INDEX_SRC" "${S3}/index.html" \
    --content-type "text/html; charset=utf-8" \
    --cache-control "public, max-age=300" --only-show-errors
fi

if [ -n "${SETUP_REPO_SH_PATH:-}" ] && [ -f "${SETUP_REPO_SH_PATH}" ]; then
  s3_cmd cp "${SETUP_REPO_SH_PATH}" "${S3}/setup-repo.sh" \
    --content-type "text/x-shellscript; charset=utf-8" \
    --cache-control "public, max-age=300" --only-show-errors
fi

echo "Published APT, RPM, Pacman repositories, and auto-generated index.html cleanly to ${S3}."
