# Measurement kit: strace with its non-glibc libraries plus the lsrec starter.
# Build from the repository root:  docker build -f kit/Dockerfile .
# The init container copies /kit into the shared volume /lsrec.
ARG BASE=registry.suse.com/bci/bci-base:15.7
FROM ${BASE} AS build

RUN zypper --non-interactive install --no-recommends strace \
 && zypper clean --all

# ldd writes to a file first: its failure stops the build (in a pipeline only
# the last command's status would count). Parsed with the shell alone: the
# base image has no awk. glibc's own libraries stay out of the kit: the app
# image brings its glibc, and mixing two glibc versions in one process breaks.
RUN set -eu; \
    mkdir -p /kit/bin /kit/lib /kit/libscanner/pod; \
    cp "$(command -v strace)" /kit/bin/strace; \
    ldd /kit/bin/strace > /tmp/ldd.txt; \
    if grep -q "not found" /tmp/ldd.txt; then cat /tmp/ldd.txt >&2; exit 1; fi; \
    while read -r name arrow lib rest; do \
        [ "$arrow" = "=>" ] || continue; \
        case "$lib" in /*) ;; *) echo "unexpected ldd line: $name $arrow $lib" >&2; exit 1 ;; esac; \
        case "$name" in \
            libc.so*|libm.so*|libpthread.so*|libdl.so*|librt.so*|libresolv.so*|libutil.so*|\
            libanl.so*|libmvec.so*|libnsl.so.1|libthread_db.so*|ld-linux*) ;; \
            *) cp -L "$lib" "/kit/lib/$name" ;; \
        esac; \
    done < /tmp/ldd.txt; \
    rm /tmp/ldd.txt

COPY kit/lsrec.py /kit/lsrec.py
COPY src/libscanner/__init__.py /kit/libscanner/__init__.py
COPY src/libscanner/pod/*.py /kit/libscanner/pod/

RUN chmod -R a+rX /kit

# Final stage: the same base without the strace package, so the check below
# only passes if the kit brings every non-glibc library strace needs
# (LD_LIBRARY_PATH here does what --library-path does for lsrec).
# Still not a full proof: the e2e tests (tests/e2e/test_kit.py) run the kit
# through its loader in an image that has no strace at all.
FROM ${BASE}
COPY --from=build /kit /kit
RUN LD_LIBRARY_PATH=/kit/lib /kit/bin/strace -V
USER 65534
# cp -R without -a/-p: preserving attributes would also set the mode and times
# of the (root-owned) target directory, which uid 65534 may not do.
CMD ["cp", "-R", "/kit/.", "/lsrec/"]
