fn main() {
    if let Err(error) = app_client::run() {
        eprintln!("hush: {error}");
        std::process::exit(1);
    }
}
