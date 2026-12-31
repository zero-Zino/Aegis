//! Lists the only commands the screens may call.

fn main() {
    let commands = &[
        "view", "act", "rows", "finding", "timeline", "coverage", "history",
    ];
    let manifest = tauri_build::AppManifest::new().commands(commands);
    if let Err(error) =
        tauri_build::try_build(tauri_build::Attributes::new().app_manifest(manifest))
    {
        println!("cargo::error={error:#}");
    }
}
