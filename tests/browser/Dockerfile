FROM mcr.microsoft.com/playwright:v1.66.1-noble@sha256:6e51ecafc37cbc4a35e851b5610767561f89e7f0de7d2e91032b74a24f854199
RUN apt-get update && apt-get install -y --no-install-recommends libnss3-tools \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /acceptance
# Match the image tag so Playwright can find its bundled browsers.
RUN npm install --no-audit --no-fund playwright@1.66.0
COPY acceptance.cjs .
COPY renewal.cjs .
COPY gate.cjs .
COPY delivery.cjs .
CMD ["node", "acceptance.cjs"]
