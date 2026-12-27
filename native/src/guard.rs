use crate::{audit, support::*};
use zeroize::Zeroizing;
pub fn unlock(label: &str) -> R {
    let res = auth(label);
    audit::record("touch-id", res.is_ok(), serde_json::json!({"action":label}))?;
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
    let (tx, rx) = std::sync::mpsc::channel();
    let callback = block2::RcBlock::new(move |ok: Bool, _error: *mut NSError| {
        let _ = tx.send(ok.as_bool());
    });
    // Retain both context and callback until completion. No password fallback.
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
        require(
            rx.recv_timeout(std::time::Duration::from_secs(90))
                .unwrap_or(false),
            "Authentification refusée",
        )
    }
}
#[cfg(target_os = "macos")]
fn stored(create: bool, account: &str) -> R<Zeroizing<Vec<u8>>> {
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
            openssl::rand::rand_bytes(&mut buf)?;
            // Add only. A concurrent creator must never replace a key.
            unsafe {
                let s = |x| CFString::wrap_under_get_rule(x);
                let d = CFDictionary::from_CFType_pairs(&[
                    (s(kSecClass), s(kSecClassGenericPassword).as_CFType()),
                    (s(kSecAttrAccount), CFString::new(account).as_CFType()),
                    (s(kSecAttrService), CFString::new(service).as_CFType()),
                    (
                        s(kSecAttrAccessible),
                        s(kSecAttrAccessibleWhenUnlockedThisDeviceOnly).as_CFType(),
                    ),
                    (s(kSecValueData), CFData::from_buffer(&buf).as_CFType()),
                ]);
                require(
                    SecItemAdd(d.as_concrete_TypeRef(), std::ptr::null_mut()) == 0,
                    "Échec de création dans le trousseau",
                )?;
            }
            buf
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
    let exists = id.symlink_metadata().map(|_| true).or_else(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            Ok(false)
        } else {
            Err(e)
        }
    })?;
    let key = stored(create && !exists, "local-backup-v1")?;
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
