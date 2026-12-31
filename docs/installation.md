# Installing HKDFGuard on Linux

HKDFGuard for Linux ships in three forms. Pick one per host:

| Form | Use it when | Gives you |
|---|---|---|
| [Packages](#packages-deb-and-rpm) (`.deb`, `.rpm`) | Installing on a server or VM | The library, the `hkdfguard` CLI, development files, man page, example policy |
| [Standalone tarball](#standalone-tarball) | No package fits (another distribution, a custom layout) | The same library and CLI as plain files |
| [Container overlay image](#container-overlay-image) | Building a container image | Only the library and the CLI, at their installed paths |

After installing, configure the host ([configuration.md](configuration.md)), then
provision a key and wrap a DEK ([usage.md](usage.md)).

## Requirements

- **Architecture:** x86_64 (amd64) or aarch64 (arm64).
- **tpm2-tss 4.x** runtime libraries. Every build links them, even on hosts
  without a TPM. That is why Debian 12, RHEL 9, SLES 15 and Amazon Linux 2
  (all tpm2-tss 3.x or older) are not supported.
- **glibc 2.39 or newer** for the standalone tarball and the container
  overlay. The packages are each built on their own distribution.

Supported distributions: **Debian 13**, **Ubuntu 24.04**, **RHEL 10** and
compatibles (AlmaLinux, Rocky), **Amazon Linux 2023**, **SLES 16** and
**openSUSE Leap 16**.

## Download and verify

Releases are published on the repository's
[Releases page](https://github.com/runsecure/hkdfguard-native-linux/releases).
Each release contains:

| File | Contents |
|---|---|
| `hkdfguard-<version>-<distro>-<arch>.tar.gz` | The packages for one distribution: `<distro>` is `debian`, `ubuntu24.04`, `el10`, `al2023` or `sles16`; `<arch>` is `amd64` or `arm64` |
| `hkdfguard-<version>-linux-<arch>.tar.gz` | The standalone library, CLI and header |
| `hkdfguard-pipeline-<version>-linux-<arch>.tar.gz` | The pipeline tool, for build machines |
| `SHA256SUMS` | Checksums of every tarball |
| `hkdfguard-<version>.sigstore.json` | The signed build-provenance attestation, for offline verification |

Every file, and every package and binary inside the tarballs, has a
[Sigstore](https://www.sigstore.dev/) build-provenance attestation, signed by
the repository's release workflow. Verify before installing:

```sh
sha256sum --check --ignore-missing SHA256SUMS

# Needs the GitHub CLI (https://cli.github.com). Works on a tarball, or on a
# .deb, .rpm or binary taken out of one.
gh attestation verify hkdfguard-0.9.5-ubuntu24.04-amd64.tar.gz \
    --repo runsecure/hkdfguard-native-linux \
    --signer-workflow runsecure/hkdfguard-native-linux/.github/workflows/release.yml \
    --source-ref refs/heads/main
```

Without network access to GitHub, add
`--bundle hkdfguard-<version>.sigstore.json`. A successful verification proves
the file was built by this repository's release workflow, run from `main`;
add `--source-digest <commit>`, the commit the version's tag points at, to
pin it to that commit. Releases up to 0.9.4 were made from their pushed
tag: verify those with `--source-ref refs/tags/v<version>`, and with cosign
below, the identity `.../release.yml@refs/tags/v<version>`.

**With cosign instead of the GitHub CLI**

[cosign](https://docs.sigstore.dev/cosign/) checks the same bundle and needs
no GitHub account. Name the exact workflow and tag the file must have been
signed by:

```sh
v=0.9.5
cosign verify-blob-attestation --new-bundle-format \
    --bundle "hkdfguard-$v.sigstore.json" \
    --type https://slsa.dev/provenance/v1 \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --certificate-identity "https://github.com/runsecure/hkdfguard-native-linux/.github/workflows/release.yml@refs/heads/main" \
    "hkdfguard-$v-ubuntu24.04-amd64.tar.gz"
```

`--new-bundle-format` is needed with cosign 2.x (2.4 or newer) and is the
default from 3.0. cosign fetches Sigstore's trust root when it runs, so it
needs network access to Sigstore, though not to GitHub.

**In a Docker build**

To install from a release inside a Dockerfile, verify in a separate stage
so nothing unverified reaches the final image. The cosign image has no
shell, so copy its binary into one that does:

```dockerfile
# Pin both by digest.
ARG COSIGN=ghcr.io/sigstore/cosign/cosign:<version>@sha256:<digest>
ARG UBUNTU=ubuntu:24.04@sha256:<digest>

FROM ${COSIGN} AS cosign

FROM ${UBUNTU} AS verify
ARG HKDFGUARD_VERSION=0.9.5
ARG TARGETARCH
COPY --from=cosign /ko-app/cosign /usr/local/bin/cosign
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl
WORKDIR /dl
RUN set -eu; \
    v=$HKDFGUARD_VERSION; \
    base=https://github.com/runsecure/hkdfguard-native-linux/releases/download/v$v; \
    tgz=hkdfguard-$v-ubuntu24.04-$TARGETARCH.tar.gz; \
    curl -fsSL -O "$base/$tgz" -O "$base/hkdfguard-$v.sigstore.json"; \
    cosign verify-blob-attestation --new-bundle-format \
        --bundle "hkdfguard-$v.sigstore.json" \
        --type https://slsa.dev/provenance/v1 \
        --certificate-oidc-issuer https://token.actions.githubusercontent.com \
        --certificate-identity "https://github.com/runsecure/hkdfguard-native-linux/.github/workflows/release.yml@refs/heads/main" \
        "$tgz"; \
    mkdir pkgs; \
    tar -xzf "$tgz" -C pkgs --strip-components=1

FROM ${UBUNTU}
COPY --from=verify /dl/pkgs/ /tmp/hkdfguard/
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        /tmp/hkdfguard/libhkdfguard1_*.deb /tmp/hkdfguard/hkdfguard_*.deb \
    && rm -rf /tmp/hkdfguard /var/lib/apt/lists/*
```

## Packages (.deb and .rpm)

The release tarball for your distribution holds these packages:

| Debian, Ubuntu | RHEL 10, Amazon Linux 2023 | SLES 16 | Contents |
|---|---|---|---|
| `libhkdfguard1` | `hkdfguard-libs` | `libhkdfguard1` | The shared library `libhkdfguard.so.1`, an empty `/etc/hkdfguard` (root, `0755`), the example policy |
| `hkdfguard` | `hkdfguard` | `hkdfguard` | The `hkdfguard` CLI and its man page |
| `libhkdfguard-dev` | `hkdfguard-devel` | `hkdfguard-devel` | `hkdfguard.h`, `libhkdfguard.so`, `hkdfguard.pc` (only for building software against the library) |
| (in `libhkdfguard-dev`) | `hkdfguard-static` | `hkdfguard-devel-static` | The static library `libhkdfguard.a` |

`hkdfguard` requires the same version of the library package, so install them
together. Install the development packages only on build machines.

**Debian and Ubuntu**

```sh
tar -xzf hkdfguard-0.9.5-ubuntu24.04-amd64.tar.gz
cd hkdfguard-0.9.5-ubuntu24.04-amd64
sudo apt install ./libhkdfguard1_*.deb ./hkdfguard_*.deb
```

Keep the `./`: without it, apt looks for the names in its repositories
instead of using the local files.

**RHEL 10 and compatibles, Amazon Linux 2023**

```sh
tar -xzf hkdfguard-0.9.5-el10-amd64.tar.gz
cd hkdfguard-0.9.5-el10-amd64
sudo dnf install ./hkdfguard-libs-0*.rpm ./hkdfguard-0*.rpm
```

On RHEL and AlmaLinux, `hkdfguard-devel` also needs `tpm2-tss-devel` from
the CRB repository (`sudo dnf config-manager --set-enabled crb`).

**SLES 16 and openSUSE Leap 16**

```sh
tar -xzf hkdfguard-0.9.5-sles16-amd64.tar.gz
cd hkdfguard-0.9.5-sles16-amd64
sudo rpm --import https://raw.githubusercontent.com/runsecure/hkdfguard-native-linux/main/packaging/repo/hkdfguard-signing-key.asc
sudo zypper install ./libhkdfguard1-*.rpm ./hkdfguard-0*.rpm
```

From 0.9.5 the RPMs are signed with the project's package signing key,
[packaging/repo/hkdfguard-signing-key.asc](../packaging/repo/hkdfguard-signing-key.asc),
and zypper refuses them until that key is imported. The signature is added
before the release is attested, so the attestation and checksums you
verified above cover the signed files. The `.deb` packages are not signed
individually; apt checks the signed index instead when you install from the
package repository. (0.9.4 and earlier shipped unsigned RPMs: install those
with `--allow-unsigned-rpm`.)

To keep keys in a TPM on openSUSE Leap 16, install two more packages. The
packages above don't bring them in, and neither does `tpm2.0-tools`:

```sh
sudo zypper install tpm2-0-tss libtss2-tcti-device0
```

- `tpm2-0-tss` installs the udev rules that give the `tss` group access to
  `/dev/tpmrm0`, and creates the group. Without it, only root can open the
  TPM.
- `libtss2-tcti-device0` is the tpm2-tss module that talks to a TPM device.
  The library loads it at run time, so nothing reports it missing at
  installation.

Check the result, then add each service's account to the group
([configuration.md](configuration.md#tpm-20)):

```sh
ls -l /dev/tpmrm0                      # crw-rw---- root tss ...
```

**Check the installation**

```sh
hkdfguard --help
ls -l /usr/share/hkdfguard/policy.toml.example
```

The packages create an empty TPM key directory, `/var/lib/hkdfguard/tpm`
(`root:hkdfguard 0750`), and install no policy or PIN file: those are
per-host decisions. The library needs a policy: until
`/etc/hkdfguard/policy.toml` exists, every call fails with
`HKDFGUARD_ERR_POLICY_INVALID` (-9). Start from the example, as
[configuration.md](configuration.md) describes.

## Standalone tarball

`hkdfguard-<version>-linux-<arch>.tar.gz` contains:

```
hkdfguard-<version>-linux-<arch>/
  lib/libhkdfguard.so.1          the shared library (its SONAME)
  lib/libhkdfguard.so            link for compiling with -lhkdfguard
  lib/libhkdfguard.a             the static library
  bin/hkdfguard                  the CLI
  include/hkdfguard.h            the C header
  LICENSE, THIRD-PARTY-LICENSES.txt
```

It was built on Ubuntu 24.04, so it needs glibc 2.39 or newer and the
tpm2-tss 4.x runtime libraries from your distribution (on Debian and Ubuntu:
`libtss2-esys-3.0.2-0t64`, `libtss2-mu-4.0.1-0t64`, `libtss2-tctildr0t64`;
on openSUSE Leap 16: `libtss2-esys0`, `libtss2-mu0`, `libtss2-tctildr0`, and
for a TPM the two packages under
[SLES 16 and openSUSE Leap 16](#packages-deb-and-rpm)).
To install it under `/usr/local`:

```sh
tar -xzf hkdfguard-0.9.5-linux-amd64.tar.gz
cd hkdfguard-0.9.5-linux-amd64
sudo install -m 0644 lib/libhkdfguard.so.1 /usr/local/lib/
sudo ln -sf libhkdfguard.so.1 /usr/local/lib/libhkdfguard.so
sudo install -m 0755 bin/hkdfguard /usr/local/bin/
sudo install -m 0644 include/hkdfguard.h /usr/local/include/
sudo install -d -m 0755 -o root -g root /etc/hkdfguard
sudo ldconfig
```

The language bindings (.NET, Go, Java, Node, Python, Ruby) don't look in
`/usr/local`. They load the library only from where the packages put it, so
for them install it there instead, as root:
`/usr/lib/x86_64-linux-gnu/` or `/usr/lib/aarch64-linux-gnu/` on Debian and
Ubuntu, `/usr/lib64/` on RPM distributions.

If you distribute software that includes these binaries, ship `LICENSE` and
`THIRD-PARTY-LICENSES.txt` with it: the binaries statically link Rust crates
whose licenses require their notices to accompany them.

## Pipeline tool

`hkdfguard-pipeline` creates a DEK on a build machine, encrypts values under it
and seals it to your hosts. It has a tarball of its own,
`hkdfguard-pipeline-<version>-linux-<arch>.tar.gz`, and is in no package,
because it belongs on build machines only: don't install it on a host.
[Verify the download](#download-and-verify) first, then:

```sh
tar -xzf hkdfguard-pipeline-0.9.5-linux-amd64.tar.gz
sudo install -m 0755 hkdfguard-pipeline-0.9.5-linux-amd64/bin/hkdfguard-pipeline /usr/local/bin/
```

It needs glibc 2.39 or newer, but neither tpm2-tss nor a policy file.

## Container overlay image

Each release publishes a `FROM scratch` image that holds only the binaries,
at the paths the Ubuntu 24.04 packages use, for copying into your own image:

```
/usr/lib/<multiarch>/libhkdfguard.so.1
/usr/lib/<multiarch>/libhkdfguard.so.1.sigstore.json
/usr/bin/hkdfguard
```

The `.sigstore.json` file is the Sigstore build-provenance bundle for that
exact library file, so the deployed copy can be verified where it sits.

| Image | Policy |
|---|---|
| `ghcr.io/runsecure/hkdfguard-overlay:<version>` | None: the library's defaults. Add your own `/etc/hkdfguard/policy.toml`. |
| `ghcr.io/runsecure/hkdfguard-overlay-dev:<version>` | A separate image, so a mistyped tag can never select it. A development policy: SoftHSM2 when `/etc/hkdfguard/pkcs11.pin` exists, otherwise **ephemeral keys, lost when the process exits**. Never use it in production. |

```dockerfile
FROM ubuntu:24.04
# The library's runtime dependencies.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        libtss2-esys-3.0.2-0t64 libtss2-mu-4.0.1-0t64 libtss2-tctildr0t64 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=ghcr.io/runsecure/hkdfguard-overlay:0.9.5 / /
```

Things to know:

- **Debian-family images only**, with glibc 2.39 or newer (Ubuntu 24.04+,
  Debian 13). RPM-based images and Alpine (musl) should install the packages
  instead.
- **dpkg doesn't know about the copied files**, so installing the
  `libhkdfguard1` package later in the same image conflicts with them.
  Update by changing the image tag.
- **For the language bindings, use 0.9.5 or later**, with a binding release
  that reads the version from the library. An earlier library or binding
  relies on the package manager's record, which this copy doesn't have, and
  the binding refuses to load it.
- **License notices aren't in the image.** If you distribute an image that
  contains it, add `LICENSE` and `THIRD-PARTY-LICENSES.txt` from the
  release's `linux-<arch>` tarball.
- **Verify the image** before using it:

  ```sh
  gh attestation verify oci://ghcr.io/runsecure/hkdfguard-overlay:0.9.5 \
      --repo runsecure/hkdfguard-native-linux \
      --signer-workflow runsecure/hkdfguard-native-linux/.github/workflows/release.yml \
      --source-ref refs/heads/main
  ```

  Each image is also signed with cosign. To check that signature with
  cosign 3.0 or newer, resolve the tag to a digest, verify the digest, and
  build from that digest so the image you verified is the image you copy
  from:

  ```sh
  v=0.9.5
  image=ghcr.io/runsecure/hkdfguard-overlay
  digest=$(docker buildx imagetools inspect "$image:$v" --format '{{json .Manifest.Digest}}' | tr -d '"')
  cosign verify "$image@$digest" \
      --certificate-oidc-issuer https://token.actions.githubusercontent.com \
      --certificate-identity "https://github.com/runsecure/hkdfguard-native-linux/.github/workflows/release.yml@refs/heads/main"
  docker build --build-arg HKDFGUARD_OVERLAY="$image@$digest" .
  ```

  with `ARG HKDFGUARD_OVERLAY` and `COPY --from=${HKDFGUARD_OVERLAY} / /`
  in the Dockerfile. Do this in your build: an admission controller (the
  sigstore policy-controller, Kyverno) only sees your finished image, not
  the overlay copied into it.

- **Verify the deployed library** against the bundle beside it:

  ```sh
  lib=/usr/lib/x86_64-linux-gnu/libhkdfguard.so.1
  gh attestation verify "$lib" --bundle "$lib.sigstore.json" \
      --repo runsecure/hkdfguard-native-linux \
      --signer-workflow runsecure/hkdfguard-native-linux/.github/workflows/release.yml \
      --source-ref refs/heads/main
  ```

## Building from source

Building needs Rust (the version pinned in `rust-toolchain.toml`, which
rustup installs automatically), a C compiler, `pkg-config` and the tpm2-tss
development headers (`libtss2-dev` on Debian and Ubuntu).

```sh
git clone https://github.com/runsecure/hkdfguard-native-linux.git
cd hkdfguard-native-linux
cargo build --release --features tpm2,pkcs11    # neither is in the default features
```

The library is `target/release/libhkdfguard.so` (Cargo can't produce the
installed name); `scripts/build-release.sh` builds it and adds the
`libhkdfguard.so.1` name. To build the packages themselves, with tests and a
smoke test in a clean container for each distribution, use Docker:

```sh
packaging/build-packages.sh                                # every distribution, amd64 and arm64
DISTROS=ubuntu24.04 ARCHES=amd64 packaging/build-packages.sh   # just one
```

The packages land in `dist/packages/<distro>-<arch>/`.

## Uninstalling

```sh
sudo apt purge libhkdfguard1 hkdfguard            # Debian, Ubuntu
sudo dnf remove hkdfguard hkdfguard-libs          # RHEL, Amazon Linux
sudo zypper remove hkdfguard libhkdfguard1        # SLES
```

Removing the packages leaves `/etc/hkdfguard/policy.toml`, the TPM key
files in `/var/lib/hkdfguard/tpm`, and any other files you created. **Keep
the key files and your other key material if you may need to unwrap
existing DEKs later**: see
[configuration.md](configuration.md#back-up-the-key-files).
