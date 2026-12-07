# syntax=docker/dockerfile:1
FROM debian:trixie-slim AS builder

# Builder stage: full toolchain + CPython 3.15 built from the python.org
# source tarball, exactly like the official python:3.15-slim-trixie image
# (apt's python3 on trixie is 3.13, so the source build is the most
# up-to-date CPython). This stage is discarded: nothing it installs lands
# in the final image.
ENV PATH="/usr/local/bin:$PATH" \
    LANG=C.UTF-8 \
    UV_LINK_MODE=copy

ENV PYTHON_VERSION=3.15.2 \
    PYTHON_SHA256=8b5536d280142ecf6cdfe15d12a21ba1c65e300bbf7b28a8d0cdb849575797de

RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        ca-certificates \
        netbase \
        tzdata \
        dpkg-dev \
        g++ \
        gcc \
        gnupg \
        libbluetooth-dev \
        libbz2-dev \
        libc6-dev \
        libdb-dev \
        libffi-dev \
        libgdbm-dev \
        liblzma-dev \
        libmpdec-dev \
        libncursesw5-dev \
        libreadline-dev \
        libsqlite3-dev \
        libssl-dev \
        libzstd-dev \
        make \
        tk-dev \
        uuid-dev \
        wget \
        xz-utils \
        zlib1g-dev \
    ; \
    wget -O python.tar.xz "https://www.python.org/ftp/python/${PYTHON_VERSION%%[a-z]*}/Python-$PYTHON_VERSION.tar.xz"; \
    echo "$PYTHON_SHA256 *python.tar.xz" | sha256sum -c -; \
    mkdir -p /usr/src/python; \
    tar --extract --directory /usr/src/python --strip-components=1 --file python.tar.xz; \
    rm python.tar.xz; \
    cd /usr/src/python; \
    gnuArch="$(dpkg-architecture --query DEB_BUILD_GNU_TYPE)"; \
    ./configure \
        --build="$gnuArch" \
        --enable-loadable-sqlite-extensions \
        --enable-optimizations \
        --enable-option-checking=fatal \
        --enable-shared \
        $(test "${gnuArch%%-*}" != 'riscv64' && echo '--with-lto') \
        --with-ensurepip \
    ; \
    nproc="$(nproc)"; \
    EXTRA_CFLAGS="$(dpkg-buildflags --get CFLAGS)"; \
    LDFLAGS="$(dpkg-buildflags --get LDFLAGS)"; \
    LDFLAGS="${LDFLAGS:-} -Wl,--strip-all"; \
    arch="$(dpkg --print-architecture)"; arch="${arch##*-}"; \
    case "$arch" in \
        amd64|arm64) EXTRA_CFLAGS="${EXTRA_CFLAGS:-} -fno-omit-frame-pointer -mno-omit-leaf-frame-pointer" ;; \
        i386) ;; \
        *) EXTRA_CFLAGS="${EXTRA_CFLAGS:-} -fno-omit-frame-pointer" ;; \
    esac; \
    make -j "$nproc" \
        "EXTRA_CFLAGS=${EXTRA_CFLAGS:-}" \
        "LDFLAGS=${LDFLAGS:-}" \
    ; \
    rm python; \
    make -j "$nproc" \
        "EXTRA_CFLAGS=${EXTRA_CFLAGS:-}" \
        "LDFLAGS=${LDFLAGS:-} -Wl,-rpath='\$\$ORIGIN/../lib'" \
        python \
    ; \
    make install; \
    cd /; \
    rm -rf /usr/src/python; \
    find /usr/local -depth \
        \( \
            \( -type d -a \( -name test -o -name tests -o -name idle_test \) \) \
            -o \( -type f -a \( -name '*.pyc' -o -name '*.pyo' -o -name 'libpython*.a' \) \) \
        \) -exec rm -rf '{}' + \
    ; \
    ldconfig; \
    export PYTHONDONTWRITEBYTECODE=1; \
    python3 --version; \
    pip3 --version; \
    find /usr/local -type f -executable -not \( -name '*tkinter*' \) -exec ldd '{}' ';' \
        | awk '/=>/ { so = $(NF-1); if (index(so, "/usr/local/") == 1) { next }; gsub("^/(usr/)?", "", so); printf "*%s\n", so }' \
        | sort -u \
        | xargs -rt dpkg-query --search \
        | awk 'sub(":$", "", $1) { print $1 }' \
        | sort -u > /tmp/runtime-pkgs.txt

# make some useful symlinks that are expected to exist ("/usr/local/bin/python" and friends)
RUN set -eux; \
    for src in idle3 pip3 pydoc3 python3 python3-config; do \
        dst="$(echo "$src" | tr -d 3)"; \
        [ -s "/usr/local/bin/$src" ]; \
        [ ! -e "/usr/local/bin/$dst" ]; \
        ln -svT "$src" "/usr/local/bin/$dst"; \
    done

WORKDIR /app

# uv builds the venv strictly from the committed lockfile (uv.lock), so the
# image ships exactly the locked dependency versions. Some locked packages
# (e.g. zstandard) have no cp315 wheel on PyPI and are compiled here, in the
# builder stage, where the toolchain exists.
RUN pip install --no-cache-dir uv==0.11.13

COPY pyproject.toml uv.lock README.md ./
COPY src ./src

# --locked: fail the build if uv.lock is out of sync with pyproject.toml.
# Extras s3 (boto3) + mcp only; dev extras stay out of the production image.
RUN uv sync --locked --no-cache --extra s3 --extra mcp

# ---------------------------------------------------------------------------
# Final stage: clean debian:trixie-slim, fully upgraded, with only the Python
# runtime and the locked venv copied from the builder. No compiler, no
# build dependencies, no headers: /usr/local/include is deliberately not
# copied, and the apt layer installs only runtime libraries (the list is
# generated in the builder from the actual shared objects Python links to).
FROM debian:trixie-slim

# The venv must come FIRST in PATH: /usr/local/bin/python is the bare runtime
# interpreter (no cti package) — with it first, `python -m cti` fails with
# "No module named cti".
ENV PATH="/app/.venv/bin:/usr/local/bin:$PATH" \
    LANG=C.UTF-8 \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    CTI_SQLITE_PATH=/data/cti.db

COPY --from=builder /usr/local/bin /usr/local/bin
COPY --from=builder /usr/local/lib /usr/local/lib
COPY --from=builder /tmp/runtime-pkgs.txt /tmp/runtime-pkgs.txt

# Runtime dependencies + full system update at build time (security fixes).
RUN set -eux; \
    apt-get update; \
    apt-get upgrade -y; \
    apt-get install -y --no-install-recommends \
        ca-certificates \
        netbase \
        tzdata \
        $(cat /tmp/runtime-pkgs.txt) \
    ; \
    rm -f /tmp/runtime-pkgs.txt; \
    ldconfig; \
    apt-get dist-clean; \
    rm -rf /var/lib/apt/lists/*; \
    python3 --version

WORKDIR /app

COPY --from=builder /app/.venv /app/.venv
COPY pyproject.toml uv.lock README.md ./
COPY src ./src
# Tier A configuration (inventory.yaml, rules/) is NOT baked into the image:
# the Helm chart ships it as a ConfigMap mounted at /app (see templates/configmap.yaml).

RUN useradd --system --uid 10001 cti \
    && mkdir -p /data \
    && chown cti:cti /data

USER cti
VOLUME /data
EXPOSE 8080

CMD ["/app/.venv/bin/python", "-m", "cti", "serve"]
