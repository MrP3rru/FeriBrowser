fn main() {
    #[cfg(windows)]
    {
        let mut res = winresource::WindowsResource::new();
        res.set("ProductName", "Feri Browser");
        res.set("FileDescription", "Feri Browser");
        res.set("CompanyName", "Feri Browser");
        res.set("InternalName", "FeriBrowser");
        res.set("OriginalFilename", "FeriBrowser.exe");

        let icon_path = std::path::Path::new("../../assets/icons/feri.ico");
        if icon_path.exists() {
            res.set_icon(icon_path.to_str().unwrap_or_default());
        }
        println!("cargo:rerun-if-changed=../../assets/icons/feri.ico");
        let _ = res.compile();
    }
}
