# Measurement kit: strace with its non-glibc libraries plus the lsrec starter.
# Build from the repository root:  docker build -f kit/Dockerfile .
# The init container copies /kit into the shared volume /lsrec.
ARG BASE=registry.suse.com/bci/bci-base:15.7
FROM ${BASE}

RUN zypper --non-interactive install --no-recommends strace \
 && zypper clean --all

RUN set -eu; \
    mkdir -p /kit/bin /kit/lib /kit/libscanner/pod; \
    cp "$(command -v strace)" /kit/bin/strace; \
    ldd /kit/bin/strace | awk '$2 == "=>" && $3 ~ /^\// { print $3 }' | while read -r lib; do \
        case "$(basename "$lib")" in \
            libc.so*|libm.so*|libpthread.so*|libdl.so*|librt.so*|libresolv.so*|ld-linux*) ;; \
            *) cp -L "$lib" /kit/lib/ ;; \
        esac; \
    done

COPY kit/lsrec.py /kit/lsrec.py
COPY src/libscanner/__init__.py /kit/libscanner/__init__.py
COPY src/libscanner/pod/*.py /kit/libscanner/pod/

RUN chmod -R a+rX /kit
RUN /kit/bin/strace -V
USER 65534
CMD ["cp", "-a", "/kit/.", "/lsrec/"]
