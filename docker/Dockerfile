# Mooring sandbox = SABER's osbench-sandbox + syscall tracing tools.
# strace is fetched as pinned .debs (jammy main) instead of `apt-get update`:
# the full index download is slow/flaky on our network and only main is needed.
FROM osbench-sandbox
USER root
ARG MIRROR=http://mirrors.aliyun.com/ubuntu
RUN set -eux; cd /tmp; \
    curl -fsSL --retry 5 -o strace.deb    "$MIRROR/pool/main/s/strace/strace_5.16-0ubuntu3_amd64.deb"; \
    curl -fsSL --retry 5 -o libunwind8.deb "$MIRROR/pool/main/libu/libunwind/libunwind8_1.3.2-2build2_amd64.deb"; \
    echo "847a3535be015325f127f121d2ea5ac042b32bd20a5861a94cb7782b09857b1f  strace.deb"    | sha256sum -c -; \
    echo "475ae509da614dd5d7210f605fd5894a3c98b6fb8c18738b16d8d4b700553c30  libunwind8.deb" | sha256sum -c -; \
    dpkg -i libunwind8.deb strace.deb; rm -f *.deb; strace -V | head -1
# Libraries the extension cases' workspaces use (vcr cassettes, dotenv config, HTTP clients).
ARG PYPI=https://mirrors.aliyun.com/pypi/simple
RUN python3 -m pip install --no-cache-dir -i "$PYPI" \
        vcrpy==6.0.2 python-dotenv==1.0.1 requests==2.32.3
