use crate::{audit, support::*};
use zeroize::Zeroizing;
#[derive(Debug)]
pub(crate) struct KeychainStatus(pub i32);
impl std::fmt::Display for KeychainStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Accès au Trousseau impossible")
    }
}
impl std::error::Error for KeychainStatus {}

use crate::authorization::{self, Access, Operation};
pub fn unlock(op: Operation, label: &str) -> R {
    let res = match op.access() {
        Access::Read => return Err(err("Opération biométrique invalide")),
        _ if authorization::unattended() => Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Action interactive requise",
        )),
        Access::Owner | Access::Confidential | Access::Change => auth(label),
    };
    audit::record(
        "touch-id",
        res.is_ok(),
        serde_json::json!({"operation":op,"outcome":audit::outcome(&res)}),
    )?;
    res
}
#[cfg(not(target_os = "macos"))]
fn auth(_: &str) -> R {
    Err(err("Touch ID nécessite macOS"))
}
#[cfg(not(target_os = "macos"))]
fn stored(_: bool, _: &str) -> R<Zeroizing<Vec<u8>>> {
    Err(err("macOS Keychain required"))
}
#[cfg(target_os = "macos")]
fn auth(label: &str) -> R {
    use objc2::runtime::Bool;
    use objc2_foundation::{NSError, NSString};
    use objc2_local_authentication::{LABiometryType, LAContext, LAPolicy};
    account_home()?;
    let (tx, rx) = std::sync::mpsc::channel();
    let callback = block2::RcBlock::new(move |ok: Bool, _error: *mut NSError| {
        let cancelled = !ok.as_bool()
            && unsafe { _error.as_ref() }.is_some_and(|e| matches!(e.code(), -2 | -4 | -9));
        let _ = tx.send((ok.as_bool(), cancelled));
    });
    unsafe {
        let ctx = LAContext::new();
        ctx.setLocalizedFallbackTitle(Some(&NSString::from_str("")));
        let policy = LAPolicy::DeviceOwnerAuthenticationWithBiometrics;
        ctx.canEvaluatePolicy_error(policy)
            .map_err(|_| err("Touch ID indisponible"))?;
        require(
            ctx.biometryType() == LABiometryType::TouchID,
            "Touch ID requis",
        )?;
        ctx.evaluatePolicy_localizedReason_reply(
            policy,
            &NSString::from_str(&format!("Éclipse · {label}")),
            &callback,
        );
        match rx.recv_timeout(std::time::Duration::from_secs(90)) {
            Ok((true, _)) => Ok(()),
            Ok((false, true)) => Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "Authentification annulée",
            )),
            Ok((false, false)) => Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Authentification refusée",
            )),
            Err(_) => {
                ctx.invalidate();
                Err(err("Authentification interrompue"))
            }
        }
    }
}
#[cfg(target_os = "macos")]
fn stored(create: bool, account: &str) -> R<Zeroizing<Vec<u8>>> {
    let interactive =
        crate::desktop::active() || std::io::IsTerminal::is_terminal(&std::io::stdin());
    keychain_scope(interactive, || stored_item(create, account, None, false))
}
#[cfg(target_os = "macos")]
fn stored_item(
    create: bool,
    account: &str,
    seed: Option<&[u8]>,
    background: bool,
) -> R<Zeroizing<Vec<u8>>> {
    use core_foundation::{
        base::TCFType,
        data::CFData,
        dictionary::CFDictionary,
        string::{CFString, CFStringRef},
    };
    use security_framework_sys::{
        access_control::kSecAttrAccessibleWhenUnlockedThisDeviceOnly, item::*,
        keychain_item::SecItemAdd,
    };
    extern "C" {
        static kSecAttrAccessible: CFStringRef;
    }
    let service = "local.eclipse.infra";

    let result = security_framework::passwords::get_generic_password(service, account);
    let bytes = match result {
        Ok(k) => Zeroizing::new(k),
        Err(e) if e.code() == -25300 && create => {
            let mut buf = Zeroizing::new(vec![0u8; 32]);
            if let Some(seed) = seed {
                require(seed.len() == 32, "Clé historique incorrecte")?;
                buf.copy_from_slice(seed);
            } else {
                openssl::rand::rand_bytes(&mut buf)?;
            }
            unsafe {
                let s = |x| CFString::wrap_under_get_rule(x);
                let d = CFDictionary::from_CFType_pairs(&[
                    (s(kSecClass), s(kSecClassGenericPassword).as_CFType()),
                    (s(kSecAttrAccount), CFString::new(account).as_CFType()),
                    (s(kSecAttrService), CFString::new(service).as_CFType()),
                    (
                        s(kSecAttrAccessible),
                        s(if background {security_framework_sys::access_control::kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly}else{kSecAttrAccessibleWhenUnlockedThisDeviceOnly}).as_CFType(),
                    ),
                    (s(kSecAttrSynchronizable), core_foundation::boolean::CFBoolean::false_value().as_CFType()),
                    (s(kSecValueData), CFData::from_buffer(&buf).as_CFType()),
                ]);
                require(
                    SecItemAdd(d.as_concrete_TypeRef(), std::ptr::null_mut()) == 0,
                    "Échec de création dans le trousseau",
                )?;
            }
            let readback = stored_item(false, account, None, background)?;
            require(*readback == *buf, "Échec de vérification du Trousseau")?;
            buf
        }
        Err(e) if account == "security-memory-v1" => {
            return Err(std::io::Error::other(KeychainStatus(e.code())))
        }
        _ => return Err(err("Trousseau indisponible ou clé absente")),
    };
    require(
        bytes.len() == 32,
        "Valeur incorrecte · élément du trousseau",
    )?;
    Ok(bytes)
}

pub fn key(create: bool) -> R<Zeroizing<Vec<u8>>> {
    stored(create, "backup-v1")
}

pub fn local_key(create: bool) -> R<Zeroizing<Vec<u8>>> {
    let id = crate::state::app().join("local-backup.id");
    let _lock = lock(&id)?;
    require(!id.is_symlink(), "Empreinte de clé liée")?;
    let exists = id.symlink_metadata().map(|_| true).or_else(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            Ok(false)
        } else {
            Err(e)
        }
    })?;
    let initialize = create && !exists && !existing_local_archives(&crate::files::recovery())?;
    let key = stored(initialize, "local-backup-v1")?;
    let digest = crate::state::digest(&key);
    if exists {
        require(
            crate::state::bytes(&id)? == digest.as_bytes(),
            "Clé locale différente · conserver vos copies et utiliser le kit de secours",
        )?;
    } else if create {
        write(&id, digest.as_bytes())?;
    }
    Ok(key)
}

#[cfg(target_os = "macos")]
pub(crate) fn result_key(
    legacy: bool,
    create: bool,
    seed: Option<&[u8]>,
    interactive: bool,
) -> R<Zeroizing<Vec<u8>>> {
    let account = if legacy {
        "execution-legacy-v1"
    } else {
        "execution-v2"
    };
    account_key(account, create, seed, interactive)
}
#[cfg(target_os = "macos")]
pub(crate) fn monitor_key(create: bool, interactive: bool) -> R<Zeroizing<Vec<u8>>> {
    account_key("security-memory-v1", create, None, interactive)
}
#[cfg(not(target_os = "macos"))]
pub(crate) fn monitor_key(_: bool, _: bool) -> R<Zeroizing<Vec<u8>>> {
    Err(err("Trousseau macOS requis"))
}
#[cfg(target_os = "macos")]
fn account_key(
    account: &str,
    create: bool,
    seed: Option<&[u8]>,
    interactive: bool,
) -> R<Zeroizing<Vec<u8>>> {
    keychain_scope(interactive, || stored_item(create, account, seed, true))
}
#[cfg(target_os = "macos")]
pub(crate) fn keychain_scope<T>(interactive: bool, work: impl FnOnce() -> R<T>) -> R<T> {
    use security_framework_sys::keychain::{
        SecKeychainGetUserInteractionAllowed, SecKeychainSetUserInteractionAllowed,
    };
    use std::sync::Mutex;
    account_home()?;
    static INTERACTION: Mutex<()> = Mutex::new(());
    let _guard = INTERACTION
        .lock()
        .map_err(|_| err("Trousseau indisponible"))?;
    if interactive && !authorization::unattended() {
        return work();
    }
    let mut prior = 0;
    unsafe {
        require(
            SecKeychainGetUserInteractionAllowed(&mut prior) == 0
                && SecKeychainSetUserInteractionAllowed(0) == 0,
            "Trousseau non interactif indisponible",
        )?;
    }
    let result = work();
    require(
        unsafe { SecKeychainSetUserInteractionAllowed(prior) } == 0,
        "État du Trousseau non restauré",
    )?;
    result
}
#[cfg(not(target_os = "macos"))]
pub(crate) fn result_key(_: bool, _: bool, _: Option<&[u8]>, _: bool) -> R<Zeroizing<Vec<u8>>> {
    Err(err("Trousseau macOS requis"))
}

pub(crate) fn private_unlock(label: &str) -> R {
    unlock(Operation::SecurityCenter, label)
}

#[cfg(target_os = "macos")]
fn account_home() -> R {
    use std::{
        ffi::{CStr, OsStr},
        os::unix::ffi::OsStrExt,
        path::Path,
    };
    let mut buffer = vec![0u8; 16384];
    let mut pw = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut found = std::ptr::null_mut();
    unsafe {
        require(
            libc::getpwuid_r(
                libc::geteuid(),
                pw.as_mut_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut found,
            ) == 0
                && !found.is_null()
                && !(*found).pw_dir.is_null(),
            "Compte macOS indisponible",
        )?;
        let home = Path::new(OsStr::from_bytes(
            CStr::from_ptr((*found).pw_dir).to_bytes(),
        ));
        require(
            home == crate::state::home(),
            "Trousseau désactivé pour ce dossier personnel",
        )?;
    }
    Ok(())
}

fn existing_local_archives(root: &std::path::Path) -> R<bool> {
    if root.is_symlink() {
        return Err(err("Dossier de récupération lié"));
    }
    if !root.try_exists()? {
        return Ok(false);
    }
    for entry in std::fs::read_dir(root)? {
        let entry = entry?;
        let path = entry.path();
        let kind = entry.file_type()?;
        if kind.is_symlink() || path.extension().is_some_and(|s| s == "els") {
            return Ok(true);
        }
        if kind.is_dir() {
            match path.join(crate::local_backup::CONTENT).symlink_metadata() {
                Ok(_) => return Ok(true),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
    }
    Ok(false)
}
#[test]
fn local_archive_blocks_key_creation_without_marker() -> R {
    let t = tempfile::tempdir()?;
    assert!(!existing_local_archives(t.path())?);
    std::fs::create_dir(t.path().join("snapshot"))?;
    std::fs::write(t.path().join("snapshot/contents.els"), b"incomplete")?;
    assert!(existing_local_archives(t.path())?);
    Ok(())
}
