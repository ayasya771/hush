fn main() {
    slint_build::compile("ui/app.slint").unwrap();
    #[cfg(windows)]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/hush.ico");
        res.set("FileDescription", "hush");
        res.set("ProductName", "hush");
        res.set("CompanyName", "Hush");
        res.set("LegalCopyright", "Hush");
        res.compile().unwrap();
    }
}
