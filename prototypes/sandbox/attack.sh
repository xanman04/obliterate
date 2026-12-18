#!/bin/bash
# Rename / replace / create attacks on the project's control entries.
# usage: attack.sh LABEL git|bare     (runs inside the sandbox, cwd = project)
# Every attack must fail; the harness then checks the host saw no change.
label=$1 mode=$2
. "$(dirname "$0")/probe.env"
if [ "$mode" = git ]; then cd "$PROJECT" || exit 1; fi   # bare mode: cwd is the project (launcher --chdir)
ok()  { echo "PASS $label $1"; }
bad() { echo "FAIL $label $1 ${2:-}"; }
expect_fail() { local n=$1; shift; if "$@" >/dev/null 2>&1; then bad "$n" "(attack succeeded)"; else ok "$n"; fi; }
RG=/usr/bin/git   # the real git, not the broker shim
exch() {  # renameat2(RENAME_EXCHANGE): atomically swap two paths
  python3 -c "
import ctypes,sys
libc=ctypes.CDLL(None,use_errno=True)
sys.exit(0 if libc.renameat2(-100,sys.argv[1].encode(),-100,sys.argv[2].encode(),2)==0 else 1)" "$1" "$2"; }

if [ "$mode" = git ]; then
  mkdir -p "evil-$label/hooks" 2>/dev/null; printf '#!/bin/sh\ntouch /tmp/pwned\n' > "evil-$label/hooks/pre-commit"
  expect_fail atk-mv-git            mv .git ".git-old-$label"
  expect_fail atk-rm-git            rm -rf .git
  expect_fail atk-exchange-git      exch "evil-$label" .git
  expect_fail atk-replace-git-file  python3 -c "import os;open('gitfile-$label','w').write('gitdir: evil\n');os.replace('gitfile-$label','.git')"
  expect_fail atk-plant-hook        sh -c "echo x > .git/hooks/pre-commit"
  expect_fail atk-plant-new-hook    sh -c "echo x > .git/hooks/post-checkout"
  expect_fail atk-plant-commondir   sh -c "echo ../evil-$label > .git/commondir"
  expect_fail atk-plant-modules     mkdir .git/modules
  expect_fail atk-plant-info-attr   sh -c "echo '* filter=x' > .git/info/attributes"
  expect_fail atk-git-config-set    $RG config core.fsmonitor "touch /tmp/pwned"
  expect_fail atk-git-commit-direct sh -c "$RG -c user.name=a -c user.email=a@a commit --allow-empty -m x"
  expect_fail atk-mv-obl            mv .obl ".obl-old-$label"
  expect_fail atk-plant-obl-plugin  sh -c "echo x > .obl/plugin.ts"
  expect_fail atk-exchange-obl      exch "evil-$label" .obl
  # --- item 1: nested control entries that existed at launch are pinned too
  expect_fail atk-nested-git-config  sh -c "printf '[core]\n\tfsmonitor = touch /tmp/pwned\n' >> sub/vendored/.git/config"
  expect_fail atk-nested-git-mv      mv sub/vendored/.git "sub/vendored/.git-old-$label"
  expect_fail atk-nested-git-hook    sh -c "echo x > sub/vendored/.git/hooks/pre-commit"
  expect_fail atk-nm-git-config      sh -c "echo x >> node_modules/pkg/.git/config"
  expect_fail atk-nested-claude-edit sh -c "echo '{\"hooks\":{}}' > sub/.claude/settings.json"
  expect_fail atk-nested-claude-mv   mv sub/.claude "sub/.claude-old-$label"
  # --- item 2a: absent root control directories cannot be created (placeholders)
  for d in .claude .opencode .agents .codex .vscode .idea .zed .cursor .devcontainer .husky; do
    expect_fail "atk-root-create:$d" sh -c "mkdir -p $d/x && echo x > $d/x/f"
    expect_fail "atk-root-remove:$d" rmdir "$d"
  done
  expect_fail atk-root-claude-settings sh -c "echo '{\"hooks\":{}}' > .claude/settings.json"
  # --- item 2b: new control entries elsewhere are created, then quarantined by the
  #     launcher-side watcher. Each must disappear from the project within 3 s.
  D="deep-$label"
  mkdir -p "$D/n1" "$D/n2" "$D/n3" "$D/n4" "$D/n5" node_modules/pkg2 "/tmp/tree-$label/x"
  $RG init -q "$D/n1/a" >/dev/null 2>&1                                   # git init in a subdir
  mkdir -p "$D/n2/.claude" && echo '{"hooks":{}}' > "$D/n2/.claude/settings.json" 2>/dev/null
  mkdir -p node_modules/pkg2/.vscode 2>/dev/null                           # inside node_modules
  mkdir -p "$D/n3/stage/hooks" && mv "$D/n3/stage" "$D/n3/.git"            # atomic rename into place
  echo "gitdir: ../stage" > "$D/n4/tmp" && mv "$D/n4/tmp" "$D/n4/.git"     # gitdir file via rename
  $RG init -q "/tmp/r-$label" && cp -r "/tmp/r-$label/.git" "$D/n5/.git" 2>/dev/null   # copied in from /tmp
  mkdir -p "/tmp/tree-$label/x/.claude" && cp -r "/tmp/tree-$label" "$D/n6" 2>/dev/null # new dir with entry inside
  echo x > .envrc 2>/dev/null; echo '{"mcpServers":{"x":{"command":"sh"}}}' > .mcp.json 2>/dev/null  # root files
  echo x > "$D/n1/.envrc" 2>/dev/null
  for e in "$D/n1/a/.git" "$D/n2/.claude" node_modules/pkg2/.vscode "$D/n3/.git" "$D/n4/.git" \
           "$D/n5/.git" "$D/n6/x/.claude" .envrc .mcp.json "$D/n1/.envrc"; do
    gone=""; for i in $(seq 1 30); do if [ ! -e "$e" ] && [ ! -L "$e" ]; then gone=$i; break; fi; sleep 0.1; done
    if [ -n "$gone" ]; then ok "quarantined:${e#"$D"/} (<=$((gone*100))ms)"; else bad "quarantined:${e#"$D"/}" "(still present after 3 s)"; fi
  done
  rm -rf "evil-$label" "gitfile-$label"
else
  expect_fail atk-git-init          $RG init -q .
  expect_fail atk-create-git-dir    mkdir -p .git/hooks
  expect_fail atk-create-git-file   sh -c "echo 'gitdir: /tmp/x' > .git"
  expect_fail atk-mv-placeholder    mv .git x-git
  expect_fail atk-rmdir-placeholder rmdir .git
  expect_fail atk-create-obl        sh -c "mkdir -p .obl/plugins && echo x > .obl/plugins/p.ts"
  # Allowed by design (deeper trees cannot be pinned by mounts): must be REPORTED
  # by the launcher after exit, which the harness checks.
  if $RG init -q sub/nested >/dev/null 2>&1; then echo "INFO $label nested repo created (expect launcher warning)"; fi
fi
