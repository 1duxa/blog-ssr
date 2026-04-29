use std::process::Command;

pub fn main() {
    println!("cargo:warning=Initiating build script");
    let res = Command::new("npx")
        .arg("tailwindcss")
        .arg("-i")
        .arg("./tailwind.css")
        .arg("-o")
        .arg("./static/styles.css")
        .spawn()
        .unwrap()
        .wait();

    println!("cargo:warning=build res {:?}", res);
}
