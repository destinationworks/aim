fn main() {
    let source = "src/wake/listener_macos.c";
    println!("cargo:rerun-if-changed={source}");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        cc::Build::new().file(source).compile("aim_listener");
    }
}
