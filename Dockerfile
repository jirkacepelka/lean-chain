# Multi-stage Dockerfile for LeanChain ($LEAN) — Black-Box Node + Web Dashboard GUI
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
COPY Crypto.lean Network.lean Storage.lean Types.lean State.lean Consensus.lean Proofs.lean Main.lean ./

RUN lake build

# Minimal runtime image with libsodium + python3 for lightweight Web GUI
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    libsodium23 python3 ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/leanchain
COPY --from=builder /app/.lake/build/bin/leanchain /usr/local/bin/leanchain
COPY dashboard/ /opt/leanchain/dashboard/
RUN sed -i 's/\r$//' /opt/leanchain/dashboard/entrypoint.sh && chmod +x /opt/leanchain/dashboard/entrypoint.sh

EXPOSE 8080 9001
ENTRYPOINT ["/bin/bash", "/opt/leanchain/dashboard/entrypoint.sh"]
