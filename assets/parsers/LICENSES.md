# Tree-sitter grammars and queries in this directory

Files are fetched by `scripts/fetch-parsers.sh` from the URLs in `upstream/packages/tui/src/parsers-config.ts`;
`SHA256SUMS` records what was fetched (`scripts/fetch-parsers.sh --verify` checks it). Highlight queries come mostly
from nvim-treesitter's `master` branch, which is not a pinned revision: the recorded sums are the pin.

Licences, checked against each repository's LICENSE file at fetch time:
- MIT: the tree-sitter organisation grammars (python, bash, c, cpp, c-sharp, css, go, haskell, html, java, json, julia,
  ocaml, php, ruby, rust, scala, agda), tree-sitter-grammars (diff, make, toml, vim, xml, yaml), swift (alex-pinkus), kotlin
  (fwcd), fsharp (ionide), nix (nix-community), r (r-lib), and the vue fork (anomalyco, MIT text by Amaan Qureshi).
- Apache-2.0: tree-sitter-elixir, tree-sitter-hcl, and the nvim-treesitter queries (`*.scm` copied from nvim-treesitter).
- Not individually checked: lua, clojure (anomalyco fork), zig and any other repository not listed above. Check
  the repository's own LICENSE before redistributing a bundle.
Each licence requires keeping its copyright notice when redistributing: the upstream repositories named in
`parsers-config.ts` hold the notices.
