use std::env;
use std::path::PathBuf;

fn compile_windows_resources() {
    let manifest_dir = match env::var("CARGO_MANIFEST_DIR") {
        Ok(value) => PathBuf::from(value),
        Err(e) => {
            println!("cargo:warning=Impossible de lire CARGO_MANIFEST_DIR: {}", e);
            return;
        }
    };

    let icon_path = manifest_dir.join("assets").join("icon.ico");
    if !icon_path.exists() {
        println!(
            "cargo:warning=assets/icon.ico introuvable; icône EXE Windows non embarquée"
        );
        return;
    }

    let mut res = winres::WindowsResource::new();
    res.set_icon(icon_path.to_string_lossy().as_ref());

    // Depuis Linux (CI), les outils MinGW portent le nom de la cible
    let cross = cfg!(not(windows));
    if cross {
        res.set_windres_path("x86_64-w64-mingw32-windres");
        res.set_ar_path("x86_64-w64-mingw32-ar");
    }

    match res.compile() {
        // L'éditeur de liens GNU écarte la bibliothèque de ressources, que rien
        // n'appelle : lui donner aussi l'objet lui-même.
        Ok(()) if cross => {
            let object = PathBuf::from(env::var("OUT_DIR").unwrap()).join("resource.o");
            println!("cargo:rustc-link-arg-bins={}", object.display());
        }
        Ok(()) => {}
        Err(e) => println!("cargo:warning=Échec compilation ressource icône Windows: {}", e),
    }
}

fn main() {
    println!("cargo:rerun-if-changed=assets/icon.ico");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        compile_windows_resources();
    }
}
