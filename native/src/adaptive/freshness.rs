//! Independent, non-synchronizing high water mark. SQLite only holds the public generation stamp.
use super::*;
use serde::{Deserialize, Serialize};
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Stamp {
    pub sequence: i64,
    pub generation: String,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Head {
    pub stamp: Stamp,
    pub digest: String,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, Default)]
pub struct Anchor {
    pub current: Option<Head>,
    pub pending: Option<Head>,
}
pub trait Registry {
    fn load(&self) -> R<Option<Anchor>>;
    fn replace(&self, expected: &Option<Anchor>, next: &Anchor) -> R;
}
pub struct Keychain {
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub interactive: bool,
}
impl Keychain {
    pub const BACKGROUND: Self = Self { interactive: false };
}
#[cfg(target_os = "macos")]
const ACCOUNT: &str = "security-freshness-v2";
#[cfg(target_os = "macos")]
const SERVICE: &str = "local.eclipse.infra";
#[cfg(target_os = "macos")]
impl Registry for Keychain {
    fn load(&self) -> R<Option<Anchor>> {
        guard::keychain_scope(self.interactive, || {
            match security_framework::passwords::get_generic_password(SERVICE, ACCOUNT) {
                Ok(data) if data.len() < 2048 => serde_json::from_slice(&data)
                    .map(Some)
                    .map_err(|_| err("Ancre invalide")),
                Err(e) if e.code() == -25300 => Ok(None),
                Err(e) => Err(std::io::Error::other(guard::KeychainStatus(e.code()))),
                Ok(_) => Err(err("Ancre invalide")),
            }
        })
    }
    fn replace(&self, expected: &Option<Anchor>, next: &Anchor) -> R {
        use core_foundation::{
            base::TCFType,
            boolean::CFBoolean,
            data::CFData,
            dictionary::CFDictionary,
            string::{CFString, CFStringRef},
        };
        use security_framework_sys::{
            access_control::kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            item::*,
            keychain_item::{SecItemAdd, SecItemUpdate},
        };
        extern "C" {
            static kSecAttrAccessible: CFStringRef;
        }
        require(&self.load()? == expected, "Ancre modifiée")?;
        let data = serde_json::to_vec(next)?;
        guard::keychain_scope(false, || unsafe {
            let s = |x| CFString::wrap_under_get_rule(x);
            let mut pairs = vec![
                (s(kSecClass), s(kSecClassGenericPassword).as_CFType()),
                (s(kSecAttrAccount), CFString::new(ACCOUNT).as_CFType()),
                (s(kSecAttrService), CFString::new(SERVICE).as_CFType()),
                (
                    s(kSecAttrSynchronizable),
                    CFBoolean::false_value().as_CFType(),
                ),
            ];
            let value = (s(kSecValueData), CFData::from_buffer(&data).as_CFType());
            let status = if expected.is_none() {
                pairs.push((
                    s(kSecAttrAccessible),
                    s(kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly).as_CFType(),
                ));
                pairs.push(value);
                SecItemAdd(
                    CFDictionary::from_CFType_pairs(&pairs).as_concrete_TypeRef(),
                    std::ptr::null_mut(),
                )
            } else {
                SecItemUpdate(
                    CFDictionary::from_CFType_pairs(&pairs).as_concrete_TypeRef(),
                    CFDictionary::from_CFType_pairs(&[value]).as_concrete_TypeRef(),
                )
            };
            require(status == 0, "Écriture de l’ancre refusée")
        })?;
        require(self.load()?.as_ref() == Some(next), "Ancre non confirmée")
    }
}
#[cfg(not(target_os = "macos"))]
impl Registry for Keychain {
    fn load(&self) -> R<Option<Anchor>> {
        Err(err("Trousseau requis"))
    }
    fn replace(&self, _: &Option<Anchor>, _: &Anchor) -> R {
        Err(err("Trousseau requis"))
    }
}
pub fn stamp(c: &Connection) -> R<Option<Stamp>> {
    if !sql(c.table_exists(None, "memory_head"))? {
        return Ok(None);
    }
    let v = sql(c.query_row(
        "SELECT sequence,generation FROM memory_head WHERE id=1",
        [],
        |r| {
            Ok(Stamp {
                sequence: r.get(0)?,
                generation: r.get(1)?,
            })
        },
    ))?;
    require(
        v.sequence > 0 && v.generation.len() == 32,
        "Génération incorrecte",
    )?;
    Ok(Some(v))
}
pub fn next(c: &Connection, anchor: &Option<Anchor>) -> R<Stamp> {
    let mut n = stamp(c)?.map_or(0, |v| v.sequence);
    if let Some(a) = anchor {
        for h in a.current.iter().chain(&a.pending) {
            n = n.max(h.stamp.sequence)
        }
    }
    let v = Stamp {
        sequence: n.checked_add(1).ok_or_else(|| err("Capacité atteinte"))?,
        generation: random_id()?,
    };
    sql(c.execute_batch("CREATE TABLE IF NOT EXISTS memory_head(id INTEGER PRIMARY KEY CHECK(id=1),sequence INTEGER NOT NULL,generation TEXT NOT NULL);"))?;
    sql(c.execute(
        "INSERT OR REPLACE INTO memory_head VALUES(1,?1,?2)",
        rusqlite::params![v.sequence, v.generation],
    ))?;
    Ok(v)
}
pub fn verify(
    reg: &dyn Registry,
    stored: Option<Anchor>,
    image: Option<&[u8]>,
    c: &Connection,
) -> R<Option<Anchor>> {
    let Some(a) = stored.as_ref() else {
        if image.is_some() {
            return Err(store::Issue::Freshness(
                "Mémoire sans ancre · migration ou récupération requise",
            )
            .error());
        }
        return Ok(None);
    };
    let actual = Head {
        stamp: stamp(c)?.ok_or_else(|| store::Issue::Freshness("Génération absente").error())?,
        digest: store::image_digest(image.ok_or_else(|| err("Mémoire absente"))?),
    };
    if let Some(p) = &a.pending {
        if p != &actual {
            return Err(
                store::Issue::Freshness("Transaction interrompue ou image remplacée").error(),
            );
        }
        let committed = Anchor {
            current: Some(actual),
            pending: None,
        };
        reg.replace(&stored, &committed)?;
        return Ok(Some(committed));
    }
    if a.current.as_ref() != Some(&actual) {
        return Err(store::Issue::Freshness("Retour arrière détecté").error());
    }
    Ok(stored)
}
