# DisLMDB OrbStack / Docker multi-node image (Linux + OpenSSL, Clang 18).
# Build from repo root: docker build -f tests/orb/Dockerfile -t dislmdb-orb:local .
#
# The vendored Mbed TLS is built by the project Makefile itself (the `lib`
# target), which skips upstream's generated-file step; never invoke Mbed TLS's
# own Makefile here (3.6.8 needs a Python generator for that path).
FROM ubuntu:24.04 AS build

RUN apt-get update && apt-get install -y --no-install-recommends \
      clang make ca-certificates libssl-dev uuid-dev zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY . .

# Use the Makefile's own Linux configuration (OpenSSL, _GNU_SOURCE, soname,
# $ORIGIN/../lib rpath, which resolves to /opt/dislmdb/lib below). Overriding
# CPPFLAGS here would diverge from the tested build. Warnings fail the image.
RUN make lib build/bin/orb_node_agent build/bin/orb_ctl CC=clang > /tmp/build.log 2>&1; \
    rc=$?; cat /tmp/build.log; \
    if [ "$rc" -ne 0 ]; then exit "$rc"; fi; \
    if grep -q 'warning[:]' /tmp/build.log; then echo "orb image: compiler warnings" >&2; exit 1; fi

FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends \
      libssl3t64 libuuid1 zlib1g ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=build /src/build/lib/libdislmdb.so* /opt/dislmdb/lib/
COPY --from=build /src/build/bin/orb_node_agent /opt/dislmdb/bin/orb_node_agent
COPY --from=build /src/build/bin/orb_ctl /opt/dislmdb/bin/orb_ctl

ENV PATH="/opt/dislmdb/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
    LD_LIBRARY_PATH="/opt/dislmdb/lib"

WORKDIR /data
EXPOSE 9876 19876
ENTRYPOINT ["/opt/dislmdb/bin/orb_node_agent"]
