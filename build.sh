#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
build_dir="${project_dir}/Build"

if ! command -v cmake >/dev/null 2>&1; then
    echo "Error: CMake is required to configure the Ninja build." >&2
    exit 1
fi

if ! command -v ninja >/dev/null 2>&1; then
    echo "Error: Ninja is required. Install Ninja and run this script again." >&2
    exit 1
fi

cmake -S "${project_dir}" -B "${build_dir}" -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build "${build_dir}" --parallel
