#!/usr/bin/env bash
# 1 cold run (right after a fresh build, nothing running) + N warm back-to-back runs of present.sh --auto-approve --offline
set -u
repo=$1; n=${2:-9}; out=/tmp/sl-final/reliability
cd "$repo"; make build >/dev/null 2>&1
echo "run,kind,exit,startup_s,after_startup_s,offline_s,wall_s,leftover_listeners" > $out/results.csv
for i in $(seq 0 $n); do
  kind=warm; [ $i -eq 0 ] && kind=cold
  s=$(date +%s.%N)
  scripts/present/present.sh --auto-approve --offline > $out/run-$i.txt 2>&1; rc=$?
  e=$(date +%s.%N)
  st=$(awk '/^startup  /{print $2}' $out/run-$i.txt); tot=$(awk '/^Total after startup/{print $4}' $out/run-$i.txt); off=$(awk '/^Offline narrowing  /{print $3}' $out/run-$i.txt | tail -1)
  left=$(ss -ltn | grep -cE ':(8090|8095|18200|18201)\b')
  echo "$i,$kind,$rc,$st,$tot,$off,$(echo "$e - $s" | bc),$left" >> $out/results.csv
done
cat $out/results.csv
