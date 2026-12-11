# vector-gen

Writes kastle-mobile's `lib/vault/__tests__/poc-v3-vectors.json` from this
checkout's v3 template (`fixtures/kastle-vault-v3.sil` + `src/template.rs`).

## Regenerate

From a directory that has no `covenant-poc` folder in it:

```sh
git clone https://github.com/Rhyzome-Limited/covenant-poc && cd covenant-poc && git checkout <sha> && cargo +1.97.1 run --release --locked -q -p vector-gen -- --out ../poc-v3-vectors.json
```

That writes the final file next to the clone. Copy it to
`lib/vault/__tests__/poc-v3-vectors.json` in kastle-mobile. The `_source` field of
every generated file carries this exact command with `<sha>` filled in.

### Why `--out`, and why outside the checkout

The tool refuses a dirty tree, because `_source` stamps `git rev-parse HEAD` and
an uncommitted tree would make that sha a lie. A shell redirect into the
checkout (`> poc-v3-vectors.json`) creates the file before the tool starts, so
the tree is already dirty and the run always panics. `--out` is required, and
the tool rejects any path that resolves inside the checkout (it would dirty the
tree for the next run). Relative paths resolve against the directory `cargo run`
was started in, so `../poc-v3-vectors.json` from the clone root lands next to
the clone.

`VECTOR_GEN_ALLOW_DIRTY=1` skips the clean-tree check for development runs;
`_source` then says `DIRTY TREE` and the file must not be committed.

## Toolchain: why `+1.97.1` when `rust-toolchain.toml` says `stable`

They differ on purpose.

- `rust-toolchain.toml` tracks `stable` so CI compiles the root crate, the probe
  and this tool against the current compiler and clippy. A new rustc or lint
  that breaks the build shows up in CI instead of the day someone needs vectors.
  Pinning the file would hide exactly that.
- The regenerate command pins `+1.97.1`, the toolchain the committed vectors were
  produced and checked with, so a re-run months later does not also change
  rustc. The vector bytes come from `silverscript-lang` and rusty-kaspa at the
  revisions in `Cargo.lock` (`--locked` enforces that), not from rustc. The
  pin keeps the toolchain fixed too; it is not known to matter. Output has
  only been checked against 1.97.1.

If `1.97.1` is not installed, `rustup toolchain install 1.97.1` first.

## CI

`tools/vector-gen` is a workspace default member, so CI's bare `cargo clippy`,
`cargo build` and `cargo test` compile it. CI does not run it: the output needs
a clean tree and is checked by kastle-mobile's tests, not here.
