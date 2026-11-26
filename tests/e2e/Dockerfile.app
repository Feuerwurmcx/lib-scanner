# App image for the kit tests: the kit sits at /lsrec as the init container
# would leave it, the test workloads at /app. Build context: tests/e2e.
# For the end-to-end flow: a pip package (sqlparse) and a Rust program (uv).
ARG KIT_IMAGE=lib-scanner-kit:e2e
FROM ${KIT_IMAGE} AS kit

FROM registry.suse.com/bci/python:3.11
RUN pip install --no-cache-dir sqlparse==0.5.3
COPY --from=ghcr.io/astral-sh/uv:0.5.11 /uv /usr/local/bin/uv
COPY --from=kit /kit/ /lsrec/
COPY workloads/ /app/
RUN chmod -R a+rX /app && chmod a+x /app/entry.sh /app/sub/tool.sh /app/hello.sh
