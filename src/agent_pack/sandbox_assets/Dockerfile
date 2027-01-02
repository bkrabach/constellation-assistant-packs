FROM ubuntu:24.04

ARG AMPLIFIER_VERSION=0.145.47
ARG AMPLIFIER_ARCH=x86_64

LABEL org.amplifier.version="${AMPLIFIER_VERSION}" \
      org.amplifier.sandbox="worker"

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    bash ca-certificates curl git gnupg jq unzip xz-utils \
    && curl -fsSL https://deb.nodesource.com/setup_22.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && rm -rf /var/lib/apt/lists/*

# Install uv globally into /usr/local/bin
RUN curl -LsSf https://astral.sh/uv/install.sh | env UV_INSTALL_DIR=/usr/local/bin sh

# Install self-contained Amplifier Linux runtime directly into /opt/amplifier-sandbox (no systemd needed)
RUN mkdir -p /opt/amplifier-sandbox \
    && curl -fsSL "https://github.com/microsoft/amplifier-unified/releases/download/v${AMPLIFIER_VERSION}/amplifier-unified-${AMPLIFIER_VERSION}-linux-${AMPLIFIER_ARCH}.zip" -o /tmp/amp.zip \
    && unzip -q /tmp/amp.zip -d /opt/amplifier-sandbox \
    && rm -f /tmp/amp.zip

COPY entrypoint.sh /usr/local/bin/worker-sandbox-entrypoint.sh
RUN chmod 0755 /usr/local/bin/worker-sandbox-entrypoint.sh

WORKDIR /workspace
ENTRYPOINT ["/usr/local/bin/worker-sandbox-entrypoint.sh"]
