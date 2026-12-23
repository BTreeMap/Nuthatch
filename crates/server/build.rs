//! Lists page's files for `page.rs`.

use std::path::{Path, PathBuf};
use std::{env, fs};

fn files(dir: &Path, found: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir)
        .unwrap_or_else(|_| panic!("build the page first: cd frontend && npm ci && npm run build"));
    for entry in entries {
        let path = entry.expect("a readable directory").path();
        if path.is_dir() { files(&path, found) } else { found.push(path) }
    }
}

fn main() {
    let dist = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../frontend/dist");
    println!("cargo:rerun-if-changed={}", dist.display());
    let mut found = Vec::new();
    files(&dist, &mut found);
    found.sort();
    let list: String = found
        .iter()
        .filter_map(|path| {
            let name = path.strip_prefix(&dist).ok()?.to_str()?.strip_suffix(".br")?;
            Some(format!("(\"/{name}\", include_bytes!({path:?}).as_slice()),\n"))
        })
        .collect();
    let out = Path::new(&env::var("OUT_DIR").expect("set by cargo")).join("page.rs");
    fs::write(out, format!("&[\n{list}]")).expect("a writable directory");
}
