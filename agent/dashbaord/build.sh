#!/bin/sh
# Builds the graph engine and puts it and its window beside osm, where /graph and osm -graph find it.
# Linux. Needs cmake, a C++20 compiler and SQLite: apt install g++ cmake libsqlite3-dev
set -e
cd "$(dirname "$0")"
cmake -S engine -B engine/build >/dev/null
cmake --build engine/build -j"$(nproc)" --target osm-graph
cp engine/build/osm-graph ../osm-graph.new && mv ../osm-graph.new ../osm-graph # also while one runs
echo "osm-graph -> $(cd .. && pwd)/osm-graph"
# The window. Without it, or without its libraries (libx11-dev libegl-dev libgles-dev), /graph is for the browser.
if cmake -S render -B render/build >/dev/null 2>&1 && cmake --build render/build -j"$(nproc)" --target graph-view; then
  cp render/build/graph-view ../graph-view.new && mv ../graph-view.new ../graph-view
  echo "graph-view -> $(cd .. && pwd)/graph-view"
else
  rm -f ../graph-view
  echo "no window: it needs libx11-dev libegl-dev libgles-dev. /graph opens in the browser"
fi
