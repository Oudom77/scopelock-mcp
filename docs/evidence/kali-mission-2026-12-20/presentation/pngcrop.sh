#!/usr/bin/env bash
# pngcrop.sh in.png out.png x y w h  -- crop via headless chrome, no edits to pixels
set -euo pipefail
in=$(realpath "$1"); out=$2; x=$3; y=$4; w=$5; h=$6
html=$(mktemp --suffix=.html)
cat >"$html" <<H
<html><body style="margin:0;overflow:hidden"><div style="width:${w}px;height:${h}px;background:url('file://$in') -${x}px -${y}px no-repeat"></div></body></html>
H
google-chrome --headless=new --disable-gpu --hide-scrollbars --allow-file-access-from-files \
  --force-device-scale-factor=1 --window-size=${w},${h} --screenshot="$out" "file://$html" >/dev/null 2>&1
rm -f "$html"; file "$out"
