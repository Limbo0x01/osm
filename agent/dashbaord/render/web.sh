#!/bin/sh
# Builds the browser's viewer into internal/graph/web, where osm embeds it. Needs Emscripten: em++ in the PATH, or in ../.tools.
set -e
cd "$(dirname "$0")"
PATH="$PATH:$PWD/../.tools/emsdk/upstream/emscripten"
[ -f ../.tools/emsdk/.emscripten ] && export EM_CONFIG="$PWD/../.tools/emsdk/.emscripten"
em++ web.cpp -std=c++20 -O3 -flto -Wall -Wextra -Wno-missing-field-initializers -fwasm-exceptions \
  -sMIN_WEBGL_VERSION=2 -sMAX_WEBGL_VERSION=2 -sALLOW_MEMORY_GROWTH -sENVIRONMENT=web -sEXPORTED_FUNCTIONS=_main,_malloc,_free \
  -sDYNAMIC_EXECUTION=0 -o ../../internal/graph/web/graph.js
ls -l ../../internal/graph/web
