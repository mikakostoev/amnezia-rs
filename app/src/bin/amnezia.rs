//! `amnezia` — canonical CLI-first interface (see `amnezia_menubar::cli`
//! and docs/CLI.md). Thin entry point: all logic lives in the library.

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(amnezia_menubar::cli::run(args));
}
