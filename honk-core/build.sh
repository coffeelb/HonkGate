#!/bin/sh
# Build honk-core for one OpenWrt architecture. Called from Build/Compile in
# honk-core/Makefile:
#
#   HONK_SRC            build directory holding the checked-out sources
#   HONK_VERSION        package version (e.g. 0.1.0_beta8)
#   HONK_GIT_TAG        upstream release tag (e.g. v0.1.0-beta.8)
#   HONK_FEATURES       extra cargo features (default: ebpf)
#   HONK_ARCH_PACKAGES  arch_packages of the target, e.g. aarch64_cortex-a76
#   OPENWRT_CC          OpenWrt cross gcc (TARGET_CROSS + gcc)
#   OPENWRT_CXX         OpenWrt cross g++
#
# Cargo, rustc, rustup (with toolchains pinned in rust-toolchain.toml and
# crates/honk-ebpf/rust-toolchain.toml), and bpf-linker must be on PATH.
set -eu

cd "${HONK_SRC:?HONK_SRC is not set}"

version="${HONK_VERSION:?HONK_VERSION is not set}"
tag="${HONK_GIT_TAG:?HONK_GIT_TAG is not set}"
features="${HONK_FEATURES:-ebpf}"
cc="${OPENWRT_CC:?OPENWRT_CC is not set}"
cxx="${OPENWRT_CXX:?OPENWRT_CXX is not set}"

case "${HONK_ARCH_PACKAGES:?HONK_ARCH_PACKAGES is not set}" in
  x86_64)   target=x86_64-unknown-linux-musl ;;
  aarch64*) target=aarch64-unknown-linux-musl ;;
  *)
    echo "honk-core: unsupported OpenWrt architecture '${HONK_ARCH_PACKAGES}'" >&2
    exit 1
    ;;
esac

unset CFLAGS CPPFLAGS CXXFLAGS LDFLAGS RUSTFLAGS CARGO_ENCODED_RUSTFLAGS

echo "honk-core: building ${version} from tag ${tag} (features: ${features}) for ${HONK_ARCH_PACKAGES} (${target})"
echo "honk-core: C compiler ${cc}"
echo "honk-core: C++ compiler ${cxx}"

# 1. Compiler wrappers dropping clang-style --target flags emitted by CMake
BIN_DIR="${HONK_SRC}/.ccwrap"
mkdir -p "${BIN_DIR}"
cat > "${BIN_DIR}/openwrt-cc" <<'WRAPPER'
#!/bin/sh
case "${0##*/}" in
  *cxx*) cc="${OPENWRT_CXX}" ;;
  *)     cc="${OPENWRT_CC}" ;;
esac
if [ -z "${cc}" ]; then
  echo "${0##*/}: OPENWRT_CC / OPENWRT_CXX is not set" >&2
  exit 1
fi
n=$#
skip_next=0
i=0
while [ "$i" -lt "$n" ]; do
  arg="$1"
  shift
  i=$((i + 1))
  if [ "${skip_next}" = 1 ]; then
    skip_next=0
    continue
  fi
  case "${arg}" in
    --target=*) ;;
    -target|--target) skip_next=1 ;;
    *) set -- "$@" "${arg}" ;;
  esac
done
exec "${cc}" "$@"
WRAPPER
chmod +x "${BIN_DIR}/openwrt-cc"
ln -sf openwrt-cc "${BIN_DIR}/openwrt-cxx"

target_lower="$(printf '%s' "${target}" | tr '-' '_')"
target_upper="$(printf '%s' "${target}" | tr 'a-z-' 'A-Z_')"

# 2. Target include search paths for bindgen
bindgen_args="--target=${target%%-*}-linux-musl"
include_list="$("${cxx}" -E -x c++ -v /dev/null 2>&1 \
  | sed -n '/#include <...> search starts here:/,/End of search list./p' \
  | tail -n +2 | head -n -1 | sed 's/^[[:space:]]*//')"
while IFS= read -r inc; do
  if [ -n "${inc}" ]; then
    bindgen_args="${bindgen_args} -isystem ${inc}"
  fi
done <<EOF
${include_list}
EOF

# 3. Optional native-ui fetch when explicitly requested via HONK_FEATURES
case ",${features}," in
  *,native-ui,*)
    if [ ! -f "ci/fetch-doona.sh" ]; then
      echo "honk-core: ci/fetch-doona.sh is missing, native-ui cannot be built" >&2
      exit 1
    fi
    HONK_DOONA_DIR="$(bash ci/fetch-doona.sh "${HONK_SRC}/.doona")"
    export HONK_DOONA_DIR
    if [ ! -f "${HONK_DOONA_DIR}/index.html" ]; then
      echo "honk-core: ${HONK_DOONA_DIR} has no index.html" >&2
      exit 1
    fi
    echo "honk-core: embedding doona UI from ${HONK_DOONA_DIR}"
    ;;
esac

# 4. Build honk-core dynamically linked against OpenWrt musl & libstdc++
echo "honk-core: compiling binary"
env \
  "CC_${target_lower}=${BIN_DIR}/openwrt-cc" \
  "CXX_${target_lower}=${BIN_DIR}/openwrt-cxx" \
  "CARGO_TARGET_${target_upper}_LINKER=${BIN_DIR}/openwrt-cc" \
  "CARGO_TARGET_${target_upper}_RUSTFLAGS=-C link-self-contained=no -C target-feature=-crt-static" \
  "BINDGEN_EXTRA_CLANG_ARGS=${bindgen_args}" \
  "GITHUB_REF=refs/tags/${tag}" \
  cargo build --release -p honk-core --features "${features}" --target "${target}"

binary="target/${target}/release/honk-core"

if ! grep -aq "${tag}" "${binary}"; then
  echo "honk-core: ${binary} does not embed expected version ${tag}" >&2
  exit 1
fi
echo "honk-core: ${binary} embeds version ${tag}"

if readelf -l "${binary}" | grep -q 'program interpreter'; then
  interpreter="$(readelf -l "${binary}" \
    | sed -n 's/.*program interpreter: *\([^]]*\)\].*/\1/p' | head -n1)"
  echo "honk-core: dynamic loader ${interpreter}"
  case "${interpreter}" in
    /lib/ld-musl-*) ;;
    *)
      echo "honk-core: ${interpreter} is not the OpenWrt musl loader" >&2
      exit 1
      ;;
  esac
fi

if readelf -d "${binary}" | grep -q NEEDED; then
  readelf -d "${binary}" | grep NEEDED
  unexpected="$(readelf -d "${binary}" | grep NEEDED \
    | grep -Ev 'libc\.so|libgcc_s\.so|libstdc\+\+\.so' || true)"
  if [ -n "${unexpected}" ]; then
    echo "honk-core: unexpected shared library dependencies:" >&2
    echo "${unexpected}" >&2
    exit 1
  fi
fi

cp "${binary}" "${HONK_SRC}/honk-core"
