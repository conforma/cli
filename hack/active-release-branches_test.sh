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

# Run: bash hack/active-release-branches_test.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT="$SCRIPT_DIR/active-release-branches.sh"
WORKDIR=$(mktemp -d)
trap 'rm -rf -- "$WORKDIR"' EXIT
mkdir "$WORKDIR/bin" "$WORKDIR/no-tools" "$WORKDIR/only-curl"
export PYXIS_FIXTURE="$WORKDIR/pyxis.yaml"
export COMMAND_LOG="$WORKDIR/commands"

# Mock the network and maintenance commands, but exercise the real YAML parser.
command -v yq >/dev/null || { echo 'Tests require yq' >&2; exit 1; }
cat > "$WORKDIR/bin/curl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'curl %s\n' "$*" >> "$COMMAND_LOG"
[[ "${MOCK_CURL_FAIL:-0}" == 0 ]] || exit 22
while (($#)); do
  case "$1" in
    -o) cp "$PYXIS_FIXTURE" "$2"; exit 0 ;;
    *) shift ;;
  esac
done
exit 1
EOF
cat > "$WORKDIR/bin/git" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'git %s\n' "$*" >> "$COMMAND_LOG"
case "$1" in
  hash-object) printf '%040d\n' 1 ;;
  diff|fetch|checkout|ls-tree) ;;
  rev-parse) printf 'original-branch\n' ;;
  show) exit 1 ;;
  *) echo "Unexpected git operation: $*" >&2; exit 1 ;;
esac
EOF
cat > "$WORKDIR/bin/skopeo" <<'EOF'
#!/usr/bin/env bash
printf 'skopeo %s\n' "$*" >> "$COMMAND_LOG"
printf '{}\n'
EOF
cat > "$WORKDIR/bin/sha256sum" <<'EOF'
#!/usr/bin/env bash
cat >/dev/null
printf '%064d  -\n' 1
EOF
for cmd in go gh podman; do
  cat > "$WORKDIR/bin/$cmd" <<'EOF'
#!/usr/bin/env bash
echo "Unexpected maintenance command: $0 $*" >&2
exit 1
EOF
done
chmod +x "$WORKDIR/bin/"*
ln -s "$WORKDIR/bin/curl" "$WORKDIR/only-curl/curl"
export PATH="$WORKDIR/bin:$PATH"

PASS=0
passed() {
  printf '  PASS: %s\n' "$1"
  ((PASS += 1))
}

assert_equals() {
  if [[ "$1" != "$2" ]]; then
    printf 'Expected:\n%s\nActual:\n%s\n' "$2" "$1" >&2
    exit 1
  fi
}

expect_failure() {
  local message="$1"
  shift
  if "$@" > "$WORKDIR/stdout" 2> "$WORKDIR/stderr"; then
    echo "Expected failure: $message" >&2
    exit 1
  fi
  [[ ! -s "$WORKDIR/stdout" ]]
  grep -qF "$message" "$WORKDIR/stderr"
  passed "$message"
}

write_config() {
  cat > "$PYXIS_FIXTURE" <<EOF
repositories:
  - repository:
      repository: unrelated/image
      content_stream_tags: ["99.0"]
  - repository:
      repository: rhtas/ec-rhel9
      content_stream_tags: $1
EOF
}

echo 'Discovery uses Pyxis streams, numeric ordering, and unique branch names'
write_config '["0.10", "1.2", "0.9", "0.9"]'
assert_equals "$(bash "$SCRIPT")" $'main\nrelease-v0.9\nrelease-v0.10\nrelease-v1.2'
grep -qF 'https://gitlab.cee.redhat.com/releng/pyxis-repo-configs/-/raw/main/products/rhtas/rhtas.yaml' "$COMMAND_LOG"
passed 'main and sorted unique release branches, excluding unrelated repositories'

write_config '["1.2"]'
assert_equals "$(bash "$SCRIPT")" $'main\nrelease-v1.2'
passed 'retired streams disappear and newly added streams are discovered'

echo 'Discovery fails without returning partial branch lists'
MOCK_CURL_FAIL=1 expect_failure 'could not read Pyxis config' bash "$SCRIPT"
printf 'repositories: [\n' > "$PYXIS_FIXTURE"
expect_failure 'could not parse Pyxis content stream tags' bash "$SCRIPT"
printf 'repositories: []\n' > "$PYXIS_FIXTURE"
expect_failure 'Pyxis has no rhtas/ec-rhel9 content streams' bash "$SCRIPT"
for tags in '[]' 'null' '{"0.9": "1.2"}' '"0.9"'; do
  write_config "$tags"
  expect_failure 'Pyxis has no rhtas/ec-rhel9 content streams' bash "$SCRIPT"
done
for tag in latest 0.9.1 release-v0.9; do
  write_config "[\"0.9\", \"$tag\"]"
  expect_failure "unexpected Pyxis content stream tag: $tag" bash "$SCRIPT"
done
for tags in '["0.9", ""]' '["0.9", null]' '["0.9", "0.10\n"]'; do
  write_config "$tags"
  expect_failure 'unexpected Pyxis content stream tag:' bash "$SCRIPT"
done
for tags in '[0.10]' '["0.9", 0.10]'; do
  write_config "$tags"
  expect_failure 'expected a quoted string' bash "$SCRIPT"
done
expect_failure 'curl is required' env PATH="$WORKDIR/no-tools" "$BASH" "$SCRIPT"
expect_failure 'yq is required' env PATH="$WORKDIR/only-curl" "$BASH" "$SCRIPT"

# Run the actual entry points from another directory. Mocks make every branch
# a no-op, so these tests cannot check out branches, build images, or create PRs.
cd "$WORKDIR"
for maintenance in go-mod-upgrade-prs ubi-bump-prs; do
  args=()
  if [[ "$maintenance" == go-mod-upgrade-prs ]]; then
    args+=(github.com/example/module)
  fi

  echo "$maintenance discovers defaults"
  write_config '["0.9", "0.10"]'
  : > "$COMMAND_LOG"
  bash "$SCRIPT_DIR/$maintenance.sh" "${args[@]}" </dev/null > "$WORKDIR/stdout" 2> "$WORKDIR/stderr"
  grep -q '^curl ' "$COMMAND_LOG"
  if [[ "$maintenance" == go-mod-upgrade-prs ]]; then
    branches=$(sed -n 's/^git ls-tree -r --name-only upstream\///p' "$COMMAND_LOG")
  else
    branches=$(sed -n 's/^git show upstream\/\(.*\):Dockerfile$/\1/p' "$COMMAND_LOG")
  fi
  assert_equals "$branches" $'main\nrelease-v0.9\nrelease-v0.10'
  passed "$maintenance processes exactly the discovered defaults"

  echo "$maintenance preserves explicit overrides when discovery is unavailable"
  : > "$COMMAND_LOG"
  MOCK_CURL_FAIL=1 bash "$SCRIPT_DIR/$maintenance.sh" "${args[@]}" \
    --jira EC-2384 release-v99.1 main </dev/null > "$WORKDIR/stdout" 2> "$WORKDIR/stderr"
  if grep -q '^curl ' "$COMMAND_LOG"; then
    echo 'Explicit overrides must not query Pyxis' >&2
    exit 1
  fi
  if [[ "$maintenance" == go-mod-upgrade-prs ]]; then
    branches=$(sed -n 's/^git ls-tree -r --name-only upstream\///p' "$COMMAND_LOG")
  else
    branches=$(sed -n 's/^git show upstream\/\(.*\):Dockerfile$/\1/p' "$COMMAND_LOG")
  fi
  assert_equals "$branches" $'release-v99.1\nmain'
  passed "$maintenance preserves the explicit branch list and order"

  echo "$maintenance stops before branch work on discovery failure"
  : > "$COMMAND_LOG"
  MOCK_CURL_FAIL=1 expect_failure 'could not read Pyxis config' \
    bash "$SCRIPT_DIR/$maintenance.sh" "${args[@]}"
  if grep -Eq '^git (fetch|checkout|ls-tree|show)|^skopeo ' "$COMMAND_LOG"; then
    echo 'Maintenance started despite discovery failure' >&2
    exit 1
  fi
  passed "$maintenance does not fetch, switch branches, or inspect images on discovery failure"

  echo "$maintenance stops before branch work on an unquoted numeric stream"
  write_config '["0.9", 0.10]'
  : > "$COMMAND_LOG"
  expect_failure 'expected a quoted string' bash "$SCRIPT_DIR/$maintenance.sh" "${args[@]}"
  if grep -Eq '^git (fetch|checkout|ls-tree|show)|^skopeo ' "$COMMAND_LOG"; then
    echo 'Maintenance started despite an unquoted numeric stream' >&2
    exit 1
  fi
  passed "$maintenance rejects the entire branch list when a stream is not a string"
done

printf '\nResults: %d passed, 0 failed\n' "$PASS"
