# syntax=docker/dockerfile:1
# Governed Code worker-rea-vm: reverse engineering, sandbox tier (Governed Code 3.1 M11,
# docs/aspm/GOVERNED_CODE_REVERSE_ENGINEERING_SANDBOX.md). Dynamic analysis of a
# build artifact: the artifact runs only inside a throwaway KVM virtual
# machine (QEMU microvm), started fresh for every analysis from the
# read-only guest image built here and destroyed afterwards. Inside the VM
# the sample is traced with strace (system calls), Frida (C library calls of
# dynamically linked native programs) and Qiling (emulation of statically
# linked programs of other architectures). Build context: repository root.
#
# Like worker-rea, the image serves two containers: the worker agent
# (worker-rea-vm, internal worker-api network only) and its sandbox runner
# (worker-rea-vm-sandbox: network none, read-only, no capabilities, its own
# UID and limits, plus the /dev/kvm device), which runs pathos-revm, which
# runs QEMU. Without a usable /dev/kvm pathos-revm refuses (GC-REA-1013):
# there is no fallback to software emulation, the container or the host.
#
# Every input is pinned: images by digest, the kernel source and Frida by
# SHA-256, Python packages by hash (guest/requirements.txt), Debian packages
# through the pinned base images. The guest image's own checksums are
# recorded in /opt/governedcode/revm/guest/manifest.json and checked by
# pathos-revm before every boot.

ARG SOURCE_DATE_EPOCH=1764806400

# The worker agent (as in workers/core/Dockerfile).
FROM golang:1.27.4-alpine@sha256:0a5f7fe796599ff487605987432e7619ae45beeb2fba4c2ce0b907879932aebf AS agent
WORKDIR /src
COPY backend/go.mod backend/go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY backend/ ./
ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_DATE=unknown
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    BI=governedcode/internal/platform/buildinfo; \
    CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X ${BI}.Version=${VERSION} -X ${BI}.Commit=${COMMIT} -X ${BI}.BuildDate=${BUILD_DATE}" -o /out/governedcode-worker ./cmd/governedcode-worker

# pathos-revm (launcher, runner side) and governedcode-guest (PID 1 of the VM):
# pure Go, static.
FROM golang:1.27.4-trixie@sha256:f18c3d73a184fb0582828510722e723b63a93f7188d11dd223d9be6f6880e65d AS revm
ARG VERSION=dev
WORKDIR /src
COPY workers/rea-vm/revm/ ./
RUN --mount=type=cache,target=/root/.cache/go-build set -eux; \
    CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "-s -w -X main.Version=${VERSION}" -o /out/pathos-revm ./cmd/pathos-revm; \
    CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "-s -w" -o /out/governedcode-guest ./cmd/governedcode-guest

# The guest kernel: Linux longterm, x86_64 defconfig + kvm_guest.config +
# guest/kernel.config, everything built in, no modules.
FROM debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2 AS kernel
ARG KERNEL=6.12.120 KERNEL_SHA256=00cef364529fbbb19aa0b69b28292af615d60d395caff411c76c753e3292ac24
ARG SOURCE_DATE_EPOCH
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl xz-utils make gcc libc6-dev bc bison flex \
      libelf-dev libssl-dev perl python3 && rm -rf /var/lib/apt/lists/*
COPY workers/rea-vm/guest/kernel.config /tmp/governedcode-guest.config
RUN --mount=type=cache,target=/cache set -eux; \
    f=/cache/linux-${KERNEL}.tar.xz; \
    if ! echo "${KERNEL_SHA256}  $f" | sha256sum -c - >/dev/null 2>&1; then \
      curl -fsSL --retry 3 -o "$f" "https://cdn.kernel.org/pub/linux/kernel/v${KERNEL%%.*}.x/linux-${KERNEL}.tar.xz"; \
    fi; \
    echo "${KERNEL_SHA256}  $f" | sha256sum -c -; \
    mkdir /src; tar -xJf "$f" -C /src --strip-components 1; \
    cd /src; \
    make -s defconfig; \
    scripts/kconfig/merge_config.sh -m .config kernel/configs/kvm_guest.config /tmp/governedcode-guest.config >/dev/null; \
    make -s olddefconfig; \
    for o in MODULES 9P_FS VIRTIO_FS FUSE_FS VSOCKETS KVM; do ! grep -q "^CONFIG_${o}=y" .config; done; \
    for o in VIRTIO_MMIO VIRTIO_BLK EXT4_FS OVERLAY_FS SERIAL_8250_CONSOLE MEMCG; do grep -q "^CONFIG_${o}=y" .config; done; \
    KBUILD_BUILD_TIMESTAMP="@${SOURCE_DATE_EPOCH}" KBUILD_BUILD_USER=governedcode KBUILD_BUILD_HOST=governedcode \
      make -s -j"$(nproc)" bzImage; \
    mkdir /out; cp arch/x86/boot/bzImage /out/vmlinuz; cp .config /out/kernel.config; cp COPYING /out/linux-COPYING; \
    echo "${KERNEL}" > /out/kernel.version

# Pinned downloads.
FROM debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2 AS downloads
# The glibc build (the musl build needs the musl loader, which the guest does not have).
ARG FRIDA=17.30.2 FRIDA_SHA256=d0a97538a2c387ee1d08b4396564a1677b87b821c08a40dfb350b0f43077f29d
ARG WITH_FRIDA=true
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl xz-utils && rm -rf /var/lib/apt/lists/*
RUN set -eux; mkdir -p /out/frida; \
    if [ "${WITH_FRIDA}" = true ]; then \
      curl -fsSL --retry 3 -o /tmp/frida-inject.xz "https://github.com/frida/frida/releases/download/${FRIDA}/frida-inject-${FRIDA}-linux-x86_64.xz"; \
      echo "${FRIDA_SHA256}  /tmp/frida-inject.xz" | sha256sum -c -; \
      xz -dc /tmp/frida-inject.xz > /out/frida/frida-inject; chmod 0755 /out/frida/frida-inject; \
      echo "${FRIDA}" > /out/frida/version; \
    fi

# The guest root file system: Debian bookworm with Python 3.11 (Qiling
# 1.4.6 and its pinned dependencies), strace, frida-inject, governedcode-guest as init, and an unprivileged user for the
# sample.
FROM python:3.11-slim-bookworm@sha256:ef56ae98435cc40d8a27020b0b32a9941515acd5840f0fba34858bb34dd362d1 AS guest-root
ARG WITH_QILING=true
ARG GUEST_VERSION=3.1.0-1
COPY workers/rea-vm/guest/requirements.txt /tmp/requirements.txt
RUN set -eux; \
    apt-get update; apt-get install -y --no-install-recommends strace; rm -rf /var/lib/apt/lists/*; \
    mkdir -p /opt/governedcode/versions /opt/governedcode/frida /opt/governedcode/qiling; \
    strace -V | head -1 | awk '{print $NF}' > /opt/governedcode/versions/strace; \
    if [ "${WITH_QILING}" = true ]; then \
      pip install --no-cache-dir --no-build-isolation --require-hashes -r /tmp/requirements.txt; \
      # Only Qiling's interactive front ends use these (not the emulator): left out to keep the image small.
      pip uninstall -y -q python-fx asciimatics pillow pyfiglet urwid pyperclip antlr4-python3-runtime questionary prompt-toolkit wcwidth \
        first click loguru dacite yamale jsonpath-ng ply overrides enum-compat; \
      python -c 'import qiling; print(qiling.__version__)' > /opt/governedcode/versions/qiling; \
      for a in aarch64 arm mips riscv64 x86; do mkdir -p /opt/governedcode/qiling/rootfs/$a/tmp /opt/governedcode/qiling/rootfs/$a/etc; done; \
    fi; \
    python -m compileall -q --invalidation-mode unchecked-hash /usr/local/lib/python3.11 || true; \
    useradd -u 1000 -U -M -d /home/sample -s /bin/sh sample; \
    mkdir -p /work /home/sample /run /mnt; \
    echo "${GUEST_VERSION}" > /etc/governedcode-guest-version; \
    rm -rf /tmp/requirements.txt /root/.cache /var/cache/apt /var/log/* /usr/share/doc /usr/share/man /usr/share/info /usr/share/locale \
      /usr/local/lib/python3.11/site-packages/pip /usr/local/lib/python3.11/ensurepip /usr/local/lib/python3.11/test
COPY --from=downloads /out/frida/ /opt/governedcode/frida/
COPY workers/rea-vm/guest/frida-hooks.js /opt/governedcode/frida/hooks.js
COPY workers/rea-vm/guest/qiling-run.py /opt/governedcode/qiling/run.py
COPY --from=revm /out/governedcode-guest /sbin/governedcode-guest
RUN chmod 0755 /sbin/governedcode-guest; chmod -R go-w /opt/governedcode; \
    cp /opt/governedcode/frida/version /opt/governedcode/versions/frida 2>/dev/null || true

# The guest image: an ext4 file system (attached read-only), built with
# fixed UUIDs and timestamps.
FROM debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2 AS guest-img
ARG SOURCE_DATE_EPOCH
ARG GUEST_VERSION=3.1.0-1
RUN apt-get update && apt-get install -y --no-install-recommends e2fsprogs && rm -rf /var/lib/apt/lists/*
COPY --from=guest-root / /rootfs/
COPY --from=kernel /out/ /kernel/
RUN set -eux; \
    rm -rf /rootfs/proc/* /rootfs/sys/* /rootfs/dev/* /rootfs/tmp/* /rootfs/run/* /rootfs/.dockerenv; \
    : > /rootfs/etc/resolv.conf; echo governedcode-guest > /rootfs/etc/hostname; printf '127.0.0.1 localhost governedcode-guest\n' > /rootfs/etc/hosts; \
    mkdir -p /out; \
    for f in strace frida qiling; do test -s /rootfs/opt/governedcode/versions/$f || echo - > /rootfs/opt/governedcode/versions/$f; done; \
    find /rootfs -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} +; \
    size=$(( $(du -sm /rootfs | cut -f1) * 115 / 100 + 64 )); \
    E2FSPROGS_FAKE_TIME="${SOURCE_DATE_EPOCH}" mkfs.ext4 -q -F -t ext4 -L governedcode-guest -U 6a1f5a2e-6f0b-4b7e-9d3c-3e1d2a4b5c60 \
      -E root_owner=0:0,hash_seed=0b6c2d5e-8f4a-4c1b-a2d3-e4f5a6b7c8d9,lazy_itable_init=0,lazy_journal_init=0 \
      -O ^has_journal -d /rootfs /out/rootfs.img "${size}M"; \
    cp /kernel/vmlinuz /out/vmlinuz; \
    mkdir -p /out/licenses; cp /kernel/linux-COPYING /out/licenses/linux-COPYING; cp /kernel/kernel.config /out/kernel.config; \
    printf '{"version":"%s","kernel":{"file":"vmlinuz","sha256":"%s","version":"%s"},"rootfs":{"file":"rootfs.img","sha256":"%s","size":%s},"tools":{"strace":"%s","frida":"%s","qiling":"%s"}}\n' \
      "${GUEST_VERSION}" "$(sha256sum /out/vmlinuz | cut -d' ' -f1)" "$(cat /kernel/kernel.version)" \
      "$(sha256sum /out/rootfs.img | cut -d' ' -f1)" "$(stat -c %s /out/rootfs.img)" \
      "$(cat /rootfs/opt/governedcode/versions/strace)" "$(cat /rootfs/opt/governedcode/versions/frida)" "$(cat /rootfs/opt/governedcode/versions/qiling)" \
      > /out/manifest.json; \
    cat /out/manifest.json

# Test fixtures (not part of the image): the harmless samples of the e2e
# test, built from workers/rea-vm/test/fixtures. `docker build --target
# fixtures --output ...`.
FROM debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2 AS fixtures-build
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev gcc-aarch64-linux-gnu && rm -rf /var/lib/apt/lists/*
COPY workers/rea-vm/test/fixtures/ /f/
RUN set -eux; mkdir /out; \
    gcc -O1 -o /out/sample /f/sample.c; \
    aarch64-linux-gnu-gcc -static -nostdlib -O2 -fno-stack-protector -o /out/sample-arm64 /f/sample-arm64.c
FROM scratch AS fixtures
COPY --from=fixtures-build /out/ /

FROM debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2
# Security updates of the runner's packages (QEMU runs here, next to the
# VM boundary), as in worker-core.
RUN set -eux; \
    apt-get update; \
    apt-get upgrade -y; \
    apt-get install -y --no-install-recommends qemu-system-x86; \
    rm -rf /var/lib/apt/lists/* /usr/share/doc /usr/share/man; \
    test -f /usr/share/qemu/qboot.rom; \
    groupadd -g 10001 governedcode; useradd -u 10001 -g 10001 -M -d /tmp/home -s /usr/sbin/nologin governedcode
COPY --from=agent /out/governedcode-worker /usr/local/bin/governedcode-worker
COPY --from=revm /out/pathos-revm /opt/governedcode/revm/bin/pathos-revm
COPY --from=guest-img /out/ /opt/governedcode/revm/guest/
RUN set -eux; \
    chown -R root:root /opt/governedcode; chmod -R go-w /opt/governedcode; chmod 0444 /opt/governedcode/revm/guest/*.img /opt/governedcode/revm/guest/vmlinuz; \
    /opt/governedcode/revm/bin/pathos-revm version | tee /dev/stderr | grep -q '^pathos-revm .*; guest '
USER 10001:10001
ENV GOVERNED_CODE_WORKER_FAMILY=rea-vm \
    PATH=/opt/governedcode/revm/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ENTRYPOINT ["/usr/local/bin/governedcode-worker"]
