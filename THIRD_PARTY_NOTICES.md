# Third-party notices

The programs are written in Rust and contain the Rust standard library and open source
packages from [crates.io](https://crates.io/). These are used directly, for the reasons in
`Cargo.toml`; `Cargo.lock` lists every package they bring in:

| Package | Used for | License |
| --- | --- | --- |
| `serde`, `serde_json` | reports, plans and sessions as JSON | MIT or Apache-2.0 |
| `cap-std`, `cap-fs-ext` | opening files without following links | Apache-2.0 WITH LLVM-exception, Apache-2.0 or MIT |
| `sha2` | comparing file contents and approving plans | MIT or Apache-2.0 |
| `getrandom` | random IDs and sign-in tokens | MIT or Apache-2.0 |
| `rustix`, `signal-hook` | disk capacity, file owner and Ctrl+C | Apache-2.0 WITH LLVM-exception, Apache-2.0 or MIT; MIT or Apache-2.0 |
| `axum`, `tokio` | the browser UI's server on this computer | MIT |

Every release archive includes the license texts of all packages in its programs
(`DEPENDENCY-LICENSES.txt`) and the notices of the Rust standard library
(`RUST-LIBRARY-NOTICES.html`). The Linux programs also contain parts of musl libc (MIT) and
LLVM libunwind (Apache-2.0 WITH LLVM-exception), see `LINUX-LIBRARY-NOTICES.txt`. `deny.toml` lists the licenses that are accepted.

Development workflow skills under `.agents/skills/` other than the product skill
were supplied by the repository owner in `codex-developer-skills.zip`; they are
preserved as project development guidance. Their inclusion does not assert
exclusive ownership of their underlying general engineering ideas.

No code from the projects listed in [INSPIRATION.md](docs/INSPIRATION.md) is bundled.
GitHub Actions are build-time services rather than runtime dependencies.
