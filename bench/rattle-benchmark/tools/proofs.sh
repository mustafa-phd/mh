#!/bin/bash
# Build times of the two-function Rattle proof example (default: ~/proof-demo,
# override with PROOF_DIR=/path/to/proof-demo). Three rounds of: the right code
# after an edit, the i += 2 bug and the <= bug. Each edit also changes a comment,
# so Bazel can't answer from its cache.
#
# For mustafa-phd/mh's own formal verification proofs, see:
#   antt check --no-cache verification/antt/src
#   bash verification/rattle/setup_rattle.sh
PROOF_DIR="${PROOF_DIR:-$HOME/proof-demo}"
cd "$PROOF_DIR" || exit 1
cp src/lib.rt /tmp/lib.rt.good
trap 'cp /tmp/lib.rt.good src/lib.rt' EXIT
bazel build //:sift >/dev/null 2>&1
for round in 1 2 3; do
  for kind in good skip lessequal; do
    cp /tmp/lib.rt.good src/lib.rt
    case $kind in
      skip) sed -i 's/i += 1;/i += 2;/' src/lib.rt ;;
      lessequal) sed -i 's/if x < limit/if x <= limit/' src/lib.rt ;;
    esac
    echo "// round $round $(date +%s%N)" >> src/lib.rt
    start=$(date +%s.%N)
    bazel build //:sift >/tmp/proof-$kind-$round.log 2>&1
    code=$?
    echo "{\"round\": $round, \"kind\": \"$kind\", \"exit\": $code, \"seconds\": $(echo "$(date +%s.%N) - $start" | bc)}"
  done
done
