use std::fs;

fn main() -> anyhow::Result<()> {
    let sys_txt = fs::read_to_string("util/registry-gen/sys.txt")?;
    let x86_64_txt = fs::read_to_string("util/registry-gen/x86_64.list")?;
    let arm64_txt = fs::read_to_string("util/registry-gen/arm64.list")?;
    let override_txt = fs::read_to_string("util/registry-gen/overrides.txt").ok();

    let output = mirage_registry_gen::generate(
        &sys_txt,
        &x86_64_txt,
        &arm64_txt,
        override_txt.as_deref(),
    )?;

    let out_path = std::env::args().nth(1);
    if let Some(path) = out_path {
        fs::write(&path, output)?;
    } else {
        print!("{}", output);
    }
    Ok(())
}
