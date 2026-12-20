#!/bin/sh
# Add the .deb/.rpm files in $1 to the package repository tree in $2 and sign it.
# Needs: apt-ftparchive (apt-utils), createrepo_c, rpmsign (rpm), gpg with the
# signing key imported and its fingerprint in $PKG_GPG_FPR.
set -eu
in=$1; repo=$2; base=https://kwl3434.github.io/scve
fpr=$PKG_GPG_FPR
mkdir -p "$repo/apt/pool/main" "$repo/rpm"

# apt: https://wiki.debian.org/DebianRepository/Format
cp "$in"/*.deb "$repo/apt/pool/main/"
cd "$repo/apt"
for arch in amd64 arm64; do
  d=dists/stable/main/binary-$arch
  mkdir -p "$d"
  apt-ftparchive --arch "$arch" packages pool > "$d/Packages"
  gzip -9fk "$d/Packages"
done
apt-ftparchive -o APT::FTPArchive::Release::Origin=scve -o APT::FTPArchive::Release::Label=scve \
  -o APT::FTPArchive::Release::Suite=stable -o APT::FTPArchive::Release::Codename=stable \
  -o APT::FTPArchive::Release::Components=main -o "APT::FTPArchive::Release::Architectures=amd64 arm64" \
  release dists/stable > dists/stable/Release
rm -f dists/stable/InRelease dists/stable/Release.gpg
gpg --batch --yes --local-user "$fpr" --clearsign -o dists/stable/InRelease dists/stable/Release
gpg --batch --yes --local-user "$fpr" --armor --detach-sign -o dists/stable/Release.gpg dists/stable/Release
cd - >/dev/null

# rpm: sign packages, then the repository metadata
for f in "$in"/*.rpm; do
  rpmsign --define "_gpg_name $fpr" --addsign "$f" >/dev/null
  cp "$f" "$repo/rpm/"
done
createrepo_c --update -q "$repo/rpm"
rm -f "$repo/rpm/repodata/repomd.xml.asc"
gpg --batch --yes --local-user "$fpr" --armor --detach-sign -o "$repo/rpm/repodata/repomd.xml.asc" "$repo/rpm/repodata/repomd.xml"

# keys, repo file and a short page
gpg --armor --export "$fpr" > "$repo/scve-archive-key.asc"
gpg --export "$fpr" > "$repo/scve-archive-keyring.gpg"
cat > "$repo/scve.repo" <<REPO
[scve]
name=scve
baseurl=$base/rpm
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=$base/scve-archive-key.asc
REPO
cat > "$repo/index.html" <<HTML
<!doctype html><meta charset="utf-8"><title>scve packages</title>
<h1>scve packages</h1>
<p>Debian / Ubuntu:</p>
<pre>curl -fsSL $base/scve-archive-keyring.gpg | sudo tee /usr/share/keyrings/scve-archive-keyring.gpg >/dev/null
echo "deb [signed-by=/usr/share/keyrings/scve-archive-keyring.gpg] $base/apt stable main" | sudo tee /etc/apt/sources.list.d/scve.list
sudo apt update && sudo apt install scve</pre>
<p>RHEL / Rocky / AlmaLinux:</p>
<pre>sudo curl -fsSL -o /etc/yum.repos.d/scve.repo $base/scve.repo
sudo dnf install scve</pre>
<p>Key fingerprint: <code>$fpr</code> · <a href="https://github.com/kwl3434/scve">github.com/kwl3434/scve</a></p>
HTML
touch "$repo/.nojekyll"
