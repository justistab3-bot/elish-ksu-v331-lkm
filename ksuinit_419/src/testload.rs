use std::env;
use std::ffi::CString;

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: ksu_testload <path/to/kernelsu.ko> [params]");
        std::process::exit(1);
    }
    let path = &args[1];
    let params_str = args.get(2).map(|s| s.as_str()).unwrap_or("");
    let data = std::fs::read(path).expect("failed to read .ko file");
    let params = CString::new(params_str).expect("invalid module params");
    println!(
        "ksu_testload: loading {} ({} bytes), params={:?}",
        path,
        data.len(),
        params
    );
    match ksuinit::load_module(&data, &params) {
        Ok(()) => {
            println!("ksu_testload: init_module SUCCESS!");
            let active = ksuinit::has_kernelsu();
            println!("ksu_testload: has_kernelsu() = {}", active);
        }
        Err(e) => {
            eprintln!("ksu_testload: FAILED: {e:#}");
            std::process::exit(2);
        }
    }
}
