#!/bin/bash

# Checks that libbpfgo refuses a libbpf other than the one in its submodule.
# A program gets another libbpf in one of two ways:
#
# 1. It is built against the distribution's libbpf headers and libbpf.so.
#    libbpfgo.h has to stop the build.
# 2. It is built against the submodule's headers and linked to the
#    distribution's libbpf.so. Every libbpf 1.x has the soname libbpf.so.1,
#    so the dynamic loader takes any of them that has the symbols libbpfgo
#    calls. libbpfgo has to panic at start.
#
# Usage: run.sh OUTPUT_DIR UAPI_DIR
#
# OUTPUT_DIR holds the submodule's installed headers (make libbpfgo-static)
# and UAPI_DIR its uapi headers. The distribution's libbpf headers and
# libbpf.so have to be installed (libbpf-dev on Ubuntu), in a major.minor
# version other than the submodule's.

set -euo pipefail

output_dir=$1
uapi_dir=$2
go=${GO:-go}

cd "$(dirname "$0")"

tmp=$(mktemp -d)
trap 'rm -rf "${tmp}"' EXIT

pinned_major=$(sed -n 's/^#define LIBBPF_MAJOR_VERSION \([0-9]*\)$/\1/p' "${output_dir}/bpf/libbpf_version.h")
pinned_minor=$(sed -n 's/^#define LIBBPF_MINOR_VERSION \([0-9]*\)$/\1/p' "${output_dir}/bpf/libbpf_version.h")
pinned="${pinned_major}.${pinned_minor}"

distro=$(pkg-config --modversion libbpf)
distro=$(cut -d. -f1-2 <<< "${distro}")
distro_cflags=$(pkg-config --cflags libbpf)
distro_libs=$(pkg-config --libs libbpf)

if [[ ${distro} == "${pinned}" ]]; then
    echo "FAIL: the installed libbpf is v${distro}, the submodule's version: this check needs another one"
    exit 1
fi

echo "INFO: building against the installed libbpf v${distro}"
if CGO_CFLAGS="${distro_cflags}" CGO_LDFLAGS="${distro_libs}" \
    "${go}" build -o "${tmp}/distro" . > "${tmp}/distro.log" 2>&1; then
    echo "FAIL: the build against libbpf v${distro} succeeded, and the program printed:"
    "${tmp}/distro" || true
    exit 1
fi
if ! grep -q 'libbpfgo supports only the libbpf version above' "${tmp}/distro.log"; then
    echo "FAIL: the build against libbpf v${distro} failed for another reason:"
    cat "${tmp}/distro.log"
    exit 1
fi
echo "PASS: libbpfgo does not compile against libbpf v${distro}"

echo "INFO: building against the submodule's libbpf v${pinned}, linked to the installed libbpf.so v${distro}"
if ! CGO_CFLAGS="-I${output_dir} -I${uapi_dir}" CGO_LDFLAGS="${distro_libs}" \
    "${go}" build -o "${tmp}/mixed" . > "${tmp}/mixed.log" 2>&1; then
    echo "FAIL: the build linked to libbpf.so v${distro} failed:"
    cat "${tmp}/mixed.log"
    exit 1
fi
if ! ldd "${tmp}/mixed" | grep -q 'libbpf\.so\.1'; then
    echo "FAIL: the program does not link libbpf.so.1:"
    ldd "${tmp}/mixed"
    exit 1
fi
if "${tmp}/mixed" > "${tmp}/mixed-run.log" 2>&1; then
    echo "FAIL: the program ran with libbpf.so v${distro} and printed:"
    cat "${tmp}/mixed-run.log"
    exit 1
fi
expected="libbpfgo: built for libbpf v${pinned}, running with libbpf v${distro}"
if ! grep -qF "${expected}" "${tmp}/mixed-run.log"; then
    echo "FAIL: the program failed for another reason:"
    cat "${tmp}/mixed-run.log"
    exit 1
fi
echo "PASS: libbpfgo panics at start with libbpf.so v${distro}"
