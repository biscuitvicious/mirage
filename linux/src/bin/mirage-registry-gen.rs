use std::{
    fs,
    io::Write,
    process::{Command, Stdio},
};

fn format_code(content: &str) -> Option<String> {
    let mut child = Command::new("rustfmt")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;

    let mut stdin = child.stdin.take()?;
    stdin.write_all(content.as_bytes()).ok()?;
    drop(stdin);

    let output = child.wait_with_output().ok()?;
    if output.status.success() {
        String::from_utf8(output.stdout).ok()
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        eprintln!("rustfmt error:\n{}", stderr);
        None
    }
}

fn main() -> anyhow::Result<()> {
    let sys_txt = fs::read_to_string("linux/registry/sys.txt")?;
    let x86_64_txt = fs::read_to_string("linux/registry/x86_64.list")?;
    let arm64_txt = fs::read_to_string("linux/registry/arm64.list")?;
    let override_txt = fs::read_to_string("linux/registry/overrides.txt").ok();

    let output =
        linux::registry_gen::generate(&sys_txt, &x86_64_txt, &arm64_txt, override_txt.as_deref())?;

    let output = format_code(&output).unwrap_or_else(|| {
        eprintln!("warning: rustfmt failed or not found, using unformatted output");
        output
    });

    let out_path = std::env::args().nth(1);
    if let Some(path) = out_path {
        fs::write(&path, output)?;
    } else {
        print!("{}", output);
    }
    Ok(())
}
