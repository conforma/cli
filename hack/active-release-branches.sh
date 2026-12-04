#!/usr/bin/env bash
# Copyright The Conforma Contributors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0

# Print main and the active release branches, one per line.
# Pyxis content stream tags are maintained when releases are created or retired.
set -o errexit
set -o nounset
set -o pipefail

PYXIS_URL='https://gitlab.cee.redhat.com/releng/pyxis-repo-configs/-/raw/main/products/rhtas/rhtas.yaml'

fail() {
  printf 'Error: %s. Supply explicit branches to override discovery.\n' "$1" >&2
  exit 1
}

for cmd in curl yq; do
  command -v "$cmd" >/dev/null 2>&1 || fail "$cmd is required for active release branch discovery"
done

config_file=$(mktemp)
trap 'rm -f -- "$config_file"' EXIT
curl --fail --location --silent --show-error --proto '=https' --tlsv1.2 \
  --connect-timeout 10 --max-time 60 "$PYXIS_URL" -o "$config_file" ||
  fail "could not read Pyxis config: $PYXIS_URL"

tags_output=$(yq -r '
  .repositories[]
  | select(.repository.repository == "rhtas/ec-rhel9")
  | .repository.content_stream_tags
  | select(tag == "!!seq")
  | .[] | @json
' "$config_file") || fail 'could not parse Pyxis content stream tags'

[[ -n "$tags_output" ]] || fail 'Pyxis has no rhtas/ec-rhel9 content streams'
tags=()
while IFS= read -r tag; do
  # JSON quoting keeps empty or multiline tags visible for validation.
  # Require JSON strings so numeric YAML scalars cannot change version precision.
  [[ "$tag" == \"*\" ]] || fail "unexpected Pyxis content stream tag: $tag (expected a quoted string)"
  tag="${tag#\"}"
  tag="${tag%\"}"
  [[ "$tag" =~ ^[0-9]+\.[0-9]+$ ]] || fail "unexpected Pyxis content stream tag: $tag"
  tags+=("$tag")
done <<< "$tags_output"

# Numeric field sorting works with both GNU and macOS sort.
sorted_tags=$(printf '%s\n' "${tags[@]}" | sort -t . -k 1,1n -k 2,2n | uniq)
printf 'main\n'
while IFS= read -r tag; do
  printf 'release-v%s\n' "$tag"
done <<< "$sorted_tags"
