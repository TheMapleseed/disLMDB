# DisLMDB Linux verification image (Clang only; no GCC).
# Build:  docker build --platform linux/<arm64|amd64> -f tests/linux/Dockerfile -t dislmdb-ci:clang tests/linux
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends \
      clang make pkg-config cmake uuid-dev libssl-dev zlib1g-dev \
      golang-go python3 python3-venv curl ca-certificates \
 && rm -rf /var/lib/apt/lists/*
RUN useradd -m dev
USER dev
RUN curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal -q >/dev/null
ENV PATH=/home/dev/.cargo/bin:$PATH CC=clang RUSTFLAGS="-C linker=clang"
WORKDIR /home/dev
