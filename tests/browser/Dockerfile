FROM mcr.microsoft.com/playwright:v1.66.0-noble@sha256:34fd38488e4367bb217f88795119f8f07eb2822ee8684d7f24d3430945319bbe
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
