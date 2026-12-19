# Multi-stage Dockerfile for LeanChain ($LEAN) — Unified Single-Node Arbitrum L3 + Web Setup/Dashboard
FROM ubuntu:24.04 AS builder

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl ca-certificates git build-essential libsodium-dev zstd \
    && rm -rf /var/lib/apt/lists/*

# Install elan & Lean 4 toolchain matching lean-toolchain
RUN curl -sSfL https://raw.githubusercontent.com/leanprover/elan/master/elan-init.sh \
    | sh -s -- -y --default-toolchain none
ENV PATH="/root/.elan/bin:${PATH}"

WORKDIR /app
COPY lean-toolchain lakefile.lean ./
COPY c/ ./c/
COPY Crypto.lean Network.lean Storage.lean Types.lean State.lean Consensus.lean L3Proofs.lean Covenants.lean Proofs.lean Main.lean ./

RUN lake build

# Minimal runtime image with libsodium + python3 (Setup/Dashboard API) + nodejs (Arbitrum L3 Relayer)
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    libsodium23 python3 nodejs npm ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/leanchain
COPY --from=builder /app/.lake/build/bin/leanchain /usr/local/bin/leanchain
COPY dashboard/ /opt/leanchain/dashboard/
COPY contracts/package.json /opt/leanchain/contracts/package.json
COPY contracts/LeanChainL3Rollup.sol contracts/LeanChainVerifier.sol contracts/TestUSDC.sol /opt/leanchain/contracts/
COPY contracts/scripts/compile.js /opt/leanchain/contracts/scripts/compile.js
RUN cd /opt/leanchain/contracts && npm install --omit=dev --no-audit --no-fund && node scripts/compile.js \
    && sed -i 's/\r$//' /opt/leanchain/dashboard/entrypoint.sh && chmod +x /opt/leanchain/dashboard/entrypoint.sh

EXPOSE 8080 9001
ENTRYPOINT ["/bin/bash", "/opt/leanchain/dashboard/entrypoint.sh"]
