pub mod assault;
pub mod file_bind;
pub mod general;
pub mod idempotency;
pub mod mode;
pub mod mount;
pub mod overlay;
pub mod overlay_layers;
pub mod readdir;
pub mod resurrection;
pub mod security;
pub mod snapshot;
pub mod virtual_fs;

use super::*;

#[test]
fn test_overlay_name_encoding_and_hashed_whiteouts() -> io::Result<()> {
    assert_eq!(
        &*encode_overlay_name(OsStr::new("normal.txt")),
        OsStr::new("normal.txt")
    );
    assert_eq!(
        &*encode_overlay_name(OsStr::new(".wh.foo")),
        OsStr::new(".mirage_e..wh.foo")
    );
    assert_eq!(
        &*encode_overlay_name(OsStr::new(".mirage_staging.1")),
        OsStr::new(".mirage_e..mirage_staging.1")
    );
    assert_eq!(
        decode_overlay_name(OsStr::new(".mirage_e..wh.foo")),
        Some(OsStr::new(".wh.foo"))
    );
    assert_eq!(decode_overlay_name(OsStr::new(".mirage_s.00000001")), None);

    // Whiteout hashing boundary: 251 bytes uses `.wh.<name>`, 252..=255 uses
    // `.wh..wh.h.<16-hex>`.
    let len251 = "x".repeat(251);
    let len252 = "x".repeat(252);
    assert!(!wh_uses_hash(OsStr::new(&len251)));
    assert!(wh_uses_hash(OsStr::new(&len252)));
    assert!(wh_uses_hash(OsStr::new(".wh..opq")));
    assert!(wh_uses_hash(OsStr::new(".wh.h.abc")));
    assert_eq!(wh_name(OsStr::new(&len252)).len(), 26);

    // Hashed whiteout content verification prevents false match on wrong name.
    let tmp = tempfile::tempdir()?;
    let wh = wh_path(tmp.path(), OsStr::new(&len252));
    fs::write(&wh, len252.as_bytes())?;
    assert!(is_whiteout_present(tmp.path(), OsStr::new(&len252)));
    assert_eq!(
        read_whiteout_target(wh.file_name().unwrap(), &wh),
        Some(OsString::from(&len252))
    );
    fs::write(&wh, b"other_name")?;
    assert!(!is_whiteout_present(tmp.path(), OsStr::new(&len252)));
    Ok(())
}
