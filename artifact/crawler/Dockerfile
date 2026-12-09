# DachsHound crawler: Node.js, the DachsHound browser and the crawler with its dependencies.
# The base image, the Debian packages (snapshot.debian.org), just and the npm packages
# (package-lock.json) are pinned.
FROM docker.io/library/node:24.6.0-bookworm-slim@sha256:9b741b28148b0195d62fa456ed84dd6c953c1f17a3761f3e6e6797a754d9edff

ARG DEBIAN_SNAPSHOT=20261201T000000Z
RUN rm -f /etc/apt/sources.list.d/debian.sources \
 && printf '%s\n' \
      "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT} bookworm main" \
      "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT} bookworm-updates main" \
      "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/${DEBIAN_SNAPSHOT} bookworm-security main" \
      > /etc/apt/sources.list \
 && apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates curl xz-utils python3 fonts-liberation \
      libasound2 libatk1.0-0 libcairo-gobject2 libcairo2 libdbus-1-3 libdbus-glib-1-2 \
      libfontconfig1 libfreetype6 libgdk-pixbuf-2.0-0 libglib2.0-0 libgtk-3-0 libharfbuzz0b \
      libpango-1.0-0 libpangocairo-1.0-0 libpci3 libx11-6 libx11-xcb1 libxcb-shm0 libxcb1 \
      libxcomposite1 libxcursor1 libxdamage1 libxext6 libxfixes3 libxi6 libxrandr2 libxrender1 libxtst6 \
 && rm -rf /var/lib/apt/lists/*

ARG JUST_VERSION=1.40.0
ARG JUST_SHA256=181b91d0ceebe8a57723fb648ed2ce1a44d849438ce2e658339df4f8db5f1263
RUN curl -fsSL -o /tmp/just.tar.gz \
      "https://github.com/casey/just/releases/download/${JUST_VERSION}/just-${JUST_VERSION}-x86_64-unknown-linux-musl.tar.gz" \
 && echo "${JUST_SHA256}  /tmp/just.tar.gz" | sha256sum -c - \
 && tar -xzf /tmp/just.tar.gz -C /usr/local/bin just \
 && rm /tmp/just.tar.gz

# The DachsHound browser, built from the repository root (see ../../README.md).
COPY foxhound/dachshound-browser-121.0-linux-x86_64.tar.xz /tmp/
RUN tar -xJf /tmp/dachshound-browser-121.0-linux-x86_64.tar.xz -C /opt \
 && rm /tmp/dachshound-browser-121.0-linux-x86_64.tar.xz
ENV FOXHOUND_PATH=/opt/foxhound/foxhound

WORKDIR /dachshound/crawler
ENV PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1
COPY package.json package-lock.json ./
COPY mongo_server/package.json mongo_server/package-lock.json mongo_server/
RUN npm ci --omit=dev \
 && (cd mongo_server && npm ci --omit=dev) \
 && npm cache clean --force

COPY main.js config.js instrServer.js instrWorker.js justfile crawl-workers.sh docker-entrypoint.sh ./
COPY core/ core/
COPY browsers/ browsers/
COPY modules/ modules/
COPY snippets/ snippets/
COPY mongo_server/*.js mongo_server/
COPY analysis/*.js analysis/*.py analysis/
COPY lists/ lists/
COPY selftest/ selftest/
RUN mkdir -p flow_store wasm_store logs results && chown -R node:node /dachshound

USER node
ENV HOME=/tmp
ENTRYPOINT ["/dachshound/crawler/docker-entrypoint.sh"]
CMD ["just", "--list"]
