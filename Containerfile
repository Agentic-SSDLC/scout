FROM fedora:44

RUN dnf install -y \
        python3 \
        python3-pip \
        nodejs \
        npm \
        git-core \
        nss \
        atk \
        at-spi2-atk \
        cups-libs \
        libdrm \
        libXcomposite \
        libXdamage \
        libXrandr \
        mesa-libgbm \
        pango \
        alsa-lib \
        libXtst \
        libxkbcommon \
    && dnf clean all

# Install oc CLI
RUN ARCH=$(uname -m) && \
    if [ "$ARCH" = "aarch64" ]; then \
      OC_URL="https://mirror.openshift.com/pub/openshift-v4/aarch64/clients/ocp/stable/openshift-client-linux.tar.gz"; \
    else \
      OC_URL="https://mirror.openshift.com/pub/openshift-v4/clients/ocp/stable/openshift-client-linux.tar.gz"; \
    fi && \
    curl -sL "$OC_URL" | tar xz -C /usr/local/bin oc kubectl

RUN npm install -g @anthropic-ai/claude-code

COPY --parents pyproject.toml scout-run.sh src/ tools/ agents/ .claude-plugin/ /opt/scout
RUN pip install --no-cache-dir /opt/scout
RUN if [ -f /opt/scout/tools/plum/pyproject.toml ]; then pip install --no-cache-dir /opt/scout/tools/plum; fi
ENV PYTHONPATH="/opt/scout/tools/mango:/opt/scout/tools/plum${PYTHONPATH:+:$PYTHONPATH}"

ENV PLAYWRIGHT_BROWSERS_PATH=/opt/playwright-browsers
RUN npx playwright install chromium chromium-headless-shell

RUN mkdir -p /work \
    && useradd -m -d /home/user user \
    && chown user:user -R /work /opt/scout \
    && chmod -R u=rwX,go=rX /opt/scout $PLAYWRIGHT_BROWSERS_PATH \
    && chmod -R go+w /opt/scout/.claude-plugin

VOLUME /work

USER user

WORKDIR /opt/scout

ENTRYPOINT ["/opt/scout/scout-run.sh"]
