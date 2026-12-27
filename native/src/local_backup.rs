//! Local Keychain archives use their own key and authenticated format identifier.
use crate::{files, guard, support::*, vault};
use std::{
    fs::File,
    io::{Read, Write},
    path::Path,
};
use zeroize::Zeroizing;
const MAGIC: &[u8; 4] = b"ELS1";
pub const CONTENT: &str = "contents.els";

pub fn seal(mut source: impl Read, dst: &Path, key: &[u8]) -> R {
    let dir = dst.parent().ok_or_else(|| err("Destination invalide"))?;
    require(
        dir.canonicalize()? == dir && !dst.try_exists()?,
        "Destination liée ou déjà présente",
    )?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    let mut header = [0; 16];
    header[..4].copy_from_slice(MAGIC);
    openssl::rand::rand_bytes(&mut header[4..])?;
    let mut cipher = vault::crypt(key, &header, openssl::symm::Mode::Encrypt)?;
    tmp.write_all(&header)?;
    let mut plain = Zeroizing::new(vec![0; 65536]);
    let mut block = vec![0; 65552];
    let mut total = 0u64;
    loop {
        crate::work::check()?;
        let n = source.read(&mut plain)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        require(
            total <= (1u64 << 36) - 32,
            "Flux trop volumineux pour une archive",
        )?;
        let len = cipher.update(&plain[..n], &mut block)?;
        tmp.write_all(&block[..len])?;
    }
    let n = cipher.finalize(&mut block)?;
    tmp.write_all(&block[..n])?;
    let mut tag = [0; 16];
    cipher.get_tag(&mut tag)?;
    tmp.write_all(&tag)?;
    tmp.as_file().sync_all()?;
    open(tmp.path(), None, key)?;
    crate::work::check()?;
    tmp.persist_noclobber(dst).map_err(|e| e.error)?;
    File::open(dir)?.sync_all()
}
pub fn open(src: &Path, dst: Option<&Path>, key: &[u8]) -> R {
    vault::verify_format(src, dst, key, 0, MAGIC)
}
pub fn convert(src: &Path, dst: &Path) -> R {
    convert_with_key(src, dst, &guard::local_key(true)?)
}
fn convert_with_key(src: &Path, dst: &Path, key: &[u8]) -> R {
    let parent = dst.parent().ok_or_else(|| err("Destination"))?;
    require(
        parent.canonicalize()? == parent && !dst.try_exists()?,
        "Destination liée ou existante",
    )?;

    let stage = tempfile::Builder::new()
        .prefix(".partial-")
        .tempdir_in(parent)?;
    let file = stage.path().join(CONTENT);
    if src.is_dir() {
        require(
            !src.is_symlink()
                && !parent.starts_with(src.canonicalize()?)
                && !src.join(CONTENT).try_exists()?,
            "Source liée, imbriquée ou déjà protégée",
        )?;
        let raw = files::pack(&[src.to_owned()], false, None)?;
        seal(&raw[..], &file, key)?;
        files::rename_new(stage.path(), dst)?;
        let _ = stage.keep();
    } else {
        let input = regular_input(src)?;
        let meta = input.metadata()?;
        let mut limited = input.take(meta.len());
        seal(&mut limited, &file, key)?;
        require(limited.limit() == 0, "Source tronquée")?;
        files::verify_source(&meta, &limited.get_ref().metadata()?)?;
        files::verify_source(&meta, &src.symlink_metadata()?)?;
        files::rename_new(&file, dst)?;
    }
    File::open(parent)?.sync_all()
}
pub fn export(src: &Path, dst: &Path, kit: bool) -> R {
    let key = if kit {
        vault::kit(false, true)?
    } else {
        guard::unlock("Restaurer une copie locale")?;
        guard::local_key(false)?
    };
    open(src, Some(dst), &key)
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    #[test]
    fn authenticated_and_exclusive() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().canonicalize().unwrap();
        let dest = root.join("backup");
        let out = root.join("out");
        let data = vec![42u8; 65539];
        let key = [17; 32];
        seal(&data[..], &dest, &key).unwrap();
        assert!(seal(&b"new"[..], &dest, &key).is_err());
        assert!(open(&dest, Some(&out), &[18; 32]).is_err());
        assert!(!out.exists());
        open(&dest, Some(&out), &key).unwrap();
        assert_eq!(fs::read(&out).unwrap(), data);
        assert!(open(&dest, Some(&out), &key).is_err());
        let bytes = fs::read(&dest).unwrap();
        for pos in [0, 7, 17, bytes.len() - 1] {
            let mut bad = bytes.clone();
            bad[pos] ^= 1;
            fs::write(&dest, bad).unwrap();
            assert!(open(&dest, None, &key).is_err());
        }
        fs::write(&dest, &bytes[..bytes.len() - 1]).unwrap();
        assert!(open(&dest, None, &key).is_err());
    }
    #[test]
    fn migration_retains_originals() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().canonicalize().unwrap();
        let src = root.join("old");
        let dst = root.join("snapshot-test");
        let output = root.join("restored");
        fs::create_dir(&src).unwrap();
        fs::create_dir(&output).unwrap();
        let file = src.join("notes");
        fs::write(&file, b"fixture").unwrap();
        let key = [39; 32];
        convert_with_key(&src, &dst, &key).unwrap();
        assert!(convert_with_key(&src, &dst, &key).is_err());
        assert_eq!(dst.read_dir().unwrap().count(), 1);
        files::materialize(&dst, &output, &key).unwrap();
        assert_eq!(
            fs::read(output.join("notes")).unwrap(),
            fs::read(&file).unwrap()
        );
        let sealed = root.join("file.els");
        convert_with_key(&file, &sealed, &key).unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"fixture");
        open(&sealed, None, &key).unwrap();
    }
    #[test]
    fn read_failure_never_publishes() {
        struct Broken;
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> R<usize> {
                Err(err("interrompu"))
            }
        }
        let t = tempfile::tempdir().unwrap();
        let root = t.path().canonicalize().unwrap();
        assert!(seal(Broken, &root.join("file"), &[19; 32]).is_err());
        assert_eq!(root.read_dir().unwrap().count(), 0);
    }
}
