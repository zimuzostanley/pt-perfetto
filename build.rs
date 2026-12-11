// Link against the system libipt. Distros ship only the versioned runtime
// (libipt.so.2) unless the -dev package is installed, so link it by file name.
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let candidates = [
        "/usr/lib/x86_64-linux-gnu/libipt.so",
        "/usr/lib64/libipt.so",
        "/usr/lib/libipt.so",
    ];
    if candidates.iter().any(|p| std::path::Path::new(p).exists()) {
        println!("cargo:rustc-link-lib=dylib=ipt");
    } else {
        println!("cargo:rustc-link-arg=-l:libipt.so.2");
    }
}
