# permlens oracle image (SPEC §12.3). Build from the repository root:
#   docker build -f src/permlens/oracle/Dockerfile --build-arg CLAUDE_CODE_VERSION=2.1.322 -t permlens-oracle .
# Run with the network disabled (driver A):
#   docker run --rm --network none -v "$PWD/oracle_records:/work/oracle_records" permlens-oracle
FROM node:22-bookworm-slim
ARG CLAUDE_CODE_VERSION=2.1.322
RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-venv ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && npm install -g "@anthropic-ai/claude-code@${CLAUDE_CODE_VERSION}" \
    && useradd -m -u 10001 oracle \
    && mkdir -p /etc/claude-code /opt/permlens /work && chown oracle /etc/claude-code /work
COPY . /opt/permlens/src
RUN python3 -m venv /opt/permlens/venv \
    && /opt/permlens/venv/bin/pip install --no-cache-dir /opt/permlens/src \
    && cd /opt/permlens/src && /opt/permlens/venv/bin/python -m permlens.oracle.shims /opt/permlens/shims corpus/decisions
ENV PERMLENS_ORACLE_SANDBOXED=1 \
    PATH=/opt/permlens/venv/bin:$PATH
USER oracle
WORKDIR /work
COPY --chown=oracle corpus /work/corpus
ENTRYPOINT ["permlens", "oracle", "run", "--i-understand-this-executes-claude-code", "--cases", "corpus/decisions", "--out", "oracle_records"]
