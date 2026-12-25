#!/bin/sh
# update-repo.sh CHANNEL PKGDIR REPO
#
# Add the .deb/.rpm files in PKGDIR (may be empty or missing) to CHANNEL
# (stable or edge) of the package repository tree in REPO, then rebuild and
# sign the indexes of both channels.
#
# Each channel keeps its newest versions only, $KEEP_STABLE and $KEEP_EDGE of
# them. A version takes about 25 MB, and GitHub Pages publishes at most 1 GB.
# The Releases page on GitHub has every version.
#
#   stable  official releases (tags vX.Y.Z)
#   edge    new features first (tags vX.Y.Z-beta.N, -rc.N, older -alpha.N)
#
# Needs: apt-ftparchive (apt-utils), createrepo_c, rpmsign (rpm), gpg with the
# signing key imported and its fingerprint in $PKG_GPG_FPR.
set -eu
channel=$1; in=$2; repo=$3; base=https://kwl3434.github.io/scve
fpr=$PKG_GPG_FPR
keep_stable=${KEEP_STABLE:-10}; keep_edge=${KEEP_EDGE:-5}; limit_mb=${LIMIT_MB:-900}
case $channel in stable|edge) ;; *) echo "channel must be stable or edge" >&2; exit 1 ;; esac
for n in "$keep_stable" "$keep_edge" "$limit_mb"; do
  case $n in ''|*[!0-9]*|0) echo "KEEP_STABLE, KEEP_EDGE and LIMIT_MB must be numbers above 0" >&2; exit 1 ;; esac
done

# The first layout had one channel, "stable", holding only pre-releases.
# Move those to edge once; stable starts empty.
if [ -d "$repo/apt/pool/main" ]; then
  mkdir -p "$repo/apt/pool/edge"
  find "$repo/apt/pool/main" -name '*.deb' -exec mv {} "$repo/apt/pool/edge/" \;
  rm -rf "$repo/apt/pool/main" "$repo/apt/dists/stable"
fi
if [ -d "$repo/rpm/repodata" ]; then
  mkdir -p "$repo/rpm/edge"
  find "$repo/rpm" -maxdepth 1 -name '*.rpm' -exec mv {} "$repo/rpm/edge/" \;
  rm -rf "$repo/rpm/repodata"
fi

mkdir -p "$repo/apt/pool/stable" "$repo/apt/pool/edge" "$repo/rpm/stable" "$repo/rpm/edge"
if [ -d "$in" ]; then
  find "$in" -maxdepth 1 -name '*.deb' -exec cp {} "$repo/apt/pool/$channel/" \;
  for f in "$in"/*.rpm; do
    [ -e "$f" ] || continue
    rpmsign --define "_gpg_name $fpr" --define "__gpg $(command -v gpg)" --addsign "$f" >/dev/null
    cp "$f" "$repo/rpm/$channel/"
  done
fi

# Remove all but the newest versions of a channel. The version comes from the
# package itself: file names say "." where the version says "~".
prune() { # CHANNEL COUNT
  list=$(mktemp)
  for f in "$repo/apt/pool/$1"/*.deb; do
    [ -e "$f" ] || continue
    v=$(dpkg-deb -f "$f" Version)
    printf '%s %s\n' "$v" "$f" >> "$list"
  done
  for f in "$repo/rpm/$1"/*.rpm; do
    [ -e "$f" ] || continue
    v=$(rpm -qp --nosignature --qf '%{VERSION}' "$f")
    printf '%s %s\n' "$v" "$f" >> "$list"
  done
  # sort -V puts 1.0.0~beta.1 before 1.0.0, like apt and dnf do.
  cut -d' ' -f1 "$list" | sort -Vu | head -n "-$2" | while read -r old; do
    while read -r v f; do
      [ "$v" = "$old" ] || continue
      echo "$1: removing $(basename "$f")"
      rm -f "$f"
    done < "$list"
  done
  rm -f "$list"
}
prune stable "$keep_stable"
prune edge "$keep_edge"

# apt: https://wiki.debian.org/DebianRepository/Format
cd "$repo/apt"
for ch in stable edge; do
  for arch in amd64 arm64; do
    d=dists/$ch/main/binary-$arch
    mkdir -p "$d"
    apt-ftparchive --arch "$arch" packages "pool/$ch" > "$d/Packages"
    gzip -9fk "$d/Packages"
  done
  apt-ftparchive -o APT::FTPArchive::Release::Origin=scve -o APT::FTPArchive::Release::Label=scve \
    -o "APT::FTPArchive::Release::Suite=$ch" -o "APT::FTPArchive::Release::Codename=$ch" \
    -o APT::FTPArchive::Release::Components=main -o "APT::FTPArchive::Release::Architectures=amd64 arm64" \
    release "dists/$ch" > "dists/$ch/Release"
  rm -f "dists/$ch/InRelease" "dists/$ch/Release.gpg"
  gpg --batch --yes --local-user "$fpr" --clearsign -o "dists/$ch/InRelease" "dists/$ch/Release"
  gpg --batch --yes --local-user "$fpr" --armor --detach-sign -o "dists/$ch/Release.gpg" "dists/$ch/Release"
done
cd - >/dev/null

# rpm: repository metadata per channel. Newer createrepo_c defaults to zstd,
# which scve doctor and scan cannot read. --update rewrites every file,
# so metadata published as .zst turns into .gz on the next run.
for ch in stable edge; do
  createrepo_c --update --general-compress-type=gz -q "$repo/rpm/$ch"
  rm -f "$repo/rpm/$ch/repodata/repomd.xml.asc"
  gpg --batch --yes --local-user "$fpr" --armor --detach-sign \
    -o "$repo/rpm/$ch/repodata/repomd.xml.asc" "$repo/rpm/$ch/repodata/repomd.xml"
done

# keys, repo files and a short page
gpg --armor --export "$fpr" > "$repo/scve-archive-key.asc"
gpg --export "$fpr" > "$repo/scve-archive-keyring.gpg"
repofile() {
  cat <<REPO
[$1]
name=scve ($2)
baseurl=$base/rpm/$2
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=$base/scve-archive-key.asc
REPO
}
repofile scve stable > "$repo/scve.repo"
repofile scve-edge edge > "$repo/scve-edge.repo"
cat > "$repo/index.html" <<HTML
<!doctype html><meta charset="utf-8"><title>scve packages</title>
<h1>scve packages</h1>
<p>Two channels: <b>stable</b> (official releases) and <b>edge</b> (new features first, pre-releases).
See <a href="https://github.com/kwl3434/scve#versions-and-channels">versions and channels</a>.</p>
<p>Debian / Ubuntu (replace <code>stable</code> with <code>edge</code> for the edge channel):</p>
<pre>curl -fsSL $base/scve-archive-keyring.gpg | sudo tee /usr/share/keyrings/scve-archive-keyring.gpg >/dev/null
echo "deb [signed-by=/usr/share/keyrings/scve-archive-keyring.gpg] $base/apt stable main" | sudo tee /etc/apt/sources.list.d/scve.list
sudo apt update && sudo apt install scve</pre>
<p>RHEL / Rocky / AlmaLinux (<code>scve-edge.repo</code> for the edge channel):</p>
<pre>sudo curl -fsSL -o /etc/yum.repos.d/scve.repo $base/scve.repo
sudo dnf install scve</pre>
<p>Key fingerprint: <code>$fpr</code> · <a href="https://github.com/kwl3434/scve">github.com/kwl3434/scve</a></p>
HTML
# Badges for the README: the newest version in each channel
# (https://shields.io/badges/endpoint-badge).
mkdir -p "$repo/badges"
for ch in stable edge; do
  latest=$(for f in "$repo/apt/pool/$ch"/*_amd64.deb; do
    [ -e "$f" ] && dpkg-deb -f "$f" Version
  done | sort -V | tail -n1 | tr '~' '-')
  if [ -n "$latest" ]; then message="v$latest"; color=$([ "$ch" = stable ] && echo 2ea043 || echo orange)
  else message="none yet"; color=lightgrey; fi
  printf '{"schemaVersion":1,"label":"%s","message":"%s","color":"%s"}\n' "$ch" "$message" "$color" > "$repo/badges/$ch.json"
done
touch "$repo/.nojekyll"

# Say it here, before the published site stops being updated.
size=$(du -sm --exclude=.git "$repo" | cut -f1)
echo "package repository: $size MB"
if [ "$size" -gt "$limit_mb" ]; then
  echo "The package repository has $size MB, more than $limit_mb MB. GitHub Pages publishes at most 1 GB: keep fewer versions." >&2
  exit 1
fi
