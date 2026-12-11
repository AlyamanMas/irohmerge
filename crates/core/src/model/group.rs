//! Group membership: which devices are paired.
//!
//! One document shared by all devices:
//!
//! ```text
//! members: { <device id hex>: { name, added (ms), removed: bool } }
//! ```
//!
//! Removal is permanent: once any device marks a member removed it stays removed, no matter
//! what concurrent changes say. Devices only accept sync connections from members that
//! aren't removed.

use std::sync::Arc;

use anyhow::{Context, Result, bail};
use automerge::{AutoCommit, ObjId, ObjType, ROOT, ReadDoc, ScalarValue, Value, transaction::Transactable};

use crate::ids::{Collection, DeviceId, DocId};
use crate::store::{Origin, Store};

const C: Collection = Collection::Group;

pub fn group_doc() -> DocId {
    DocId::derive("group", b"members")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub id: DeviceId,
    pub name: String,
    pub added: i64,
    pub removed: bool,
}

fn members_map(d: &AutoCommit) -> Result<Option<ObjId>> {
    Ok(match d.get(ROOT, "members")? {
        Some((Value::Object(ObjType::Map), id)) => Some(id),
        _ => None,
    })
}

fn ensure(store: &Store, origin: Origin) -> Result<()> {
    store.ensure(C, &group_doc(), origin, |d| {
        d.put_object(ROOT, "members", ObjType::Map)?;
        Ok(())
    })
}

fn device_key(id: &DeviceId) -> String {
    data_encoding::HEXLOWER.encode(id.as_bytes())
}

fn read_member(d: &AutoCommit, members: &ObjId, key: &str) -> Result<Option<Member>> {
    let bytes = data_encoding::HEXLOWER.decode(key.as_bytes())?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| anyhow::anyhow!("bad device id"))?;
    let id = DeviceId::from_bytes(&arr)?;
    let mut name = String::new();
    let mut added = 0;
    let mut removed = false;
    // Look at all concurrent versions of the member entry: removal on any of them wins.
    let all = d.get_all(members, key)?;
    if all.is_empty() {
        return Ok(None);
    }
    for (v, obj) in all.iter().rev() {
        if !matches!(v, Value::Object(ObjType::Map)) {
            continue;
        }
        for (v, _) in d.get_all(obj, "removed")? {
            if matches!(v, Value::Scalar(s) if *s == ScalarValue::Boolean(true)) {
                removed = true;
            }
        }
        if name.is_empty() {
            if let Some((Value::Scalar(s), _)) = d.get(obj, "name")?
                && let ScalarValue::Str(s) = s.as_ref() {
                    name = s.to_string();
                }
            if let Some((Value::Scalar(s), _)) = d.get(obj, "added")?
                && let ScalarValue::Int(i) = s.as_ref() {
                    added = *i;
                }
        }
    }
    Ok(Some(Member { id, name, added, removed }))
}

pub fn members(store: &Store) -> Result<Vec<Member>> {
    Ok(store
        .read(C, &group_doc(), |d| -> Result<Vec<Member>> {
            let Some(m) = members_map(d)? else { return Ok(vec![]) };
            let mut out = Vec::new();
            for key in d.keys(&m).collect::<Vec<_>>() {
                if let Some(member) = read_member(d, &m, &key)? {
                    out.push(member);
                }
            }
            Ok(out)
        })?
        .transpose()?
        .unwrap_or_default())
}

pub fn member(store: &Store, id: &DeviceId) -> Result<Option<Member>> {
    Ok(members(store)?.into_iter().find(|m| m.id == *id))
}

/// Whether `id` may sync with us.
pub fn is_active_member(store: &Store, id: &DeviceId) -> Result<bool> {
    Ok(member(store, id)?.is_some_and(|m| !m.removed))
}

/// Add (or rename) a member. Fails if the device was removed before.
pub fn add_member(store: &Arc<Store>, id: &DeviceId, name: &str, origin: Origin) -> Result<()> {
    ensure(store, origin)?;
    if member(store, id)?.is_some_and(|m| m.removed) {
        bail!("device {} was removed from the group and can't be added again", crate::ids::format_device_id(id));
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    store.update(C, &group_doc(), origin, |d| {
        let m = members_map(d)?.context("group document without members")?;
        let key = device_key(id);
        let entry = match d.get(&m, key.as_str())? {
            Some((Value::Object(ObjType::Map), obj)) => obj,
            _ => {
                let obj = d.put_object(&m, key.as_str(), ObjType::Map)?;
                d.put(&obj, "added", now)?;
                obj
            }
        };
        let current = match d.get(&entry, "name")? {
            Some((Value::Scalar(s), _)) => s.as_str().map(str::to_owned),
            _ => None,
        };
        if current.as_deref() != Some(name) {
            d.put(&entry, "name", name)?;
        }
        Ok(())
    })
}

/// Permanently remove a member.
pub fn remove_member(store: &Arc<Store>, id: &DeviceId, origin: Origin) -> Result<()> {
    ensure(store, origin)?;
    store.update(C, &group_doc(), origin, |d| {
        let m = members_map(d)?.context("group document without members")?;
        let key = device_key(id);
        let entry = match d.get(&m, key.as_str())? {
            Some((Value::Object(ObjType::Map), obj)) => obj,
            _ => d.put_object(&m, key.as_str(), ObjType::Map)?,
        };
        d.put(&entry, "removed", true)?;
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use automerge::ActorId;

    #[test]
    fn removal_wins_over_concurrent_rename() {
        let dir = tempfile::tempdir().unwrap();
        let a = Store::open(&dir.path().join("a"), ActorId::random()).unwrap();
        let b = Store::open(&dir.path().join("b"), ActorId::random()).unwrap();
        let x = iroh::SecretKey::generate().public();
        add_member(&a, &x, "phone", Origin::Local("t")).unwrap();
        let mut da = a.read(C, &group_doc(), |d| d.fork()).unwrap().unwrap();
        b.update(C, &group_doc(), Origin::Local("t"), |d| Ok(d.merge(&mut da)?)).unwrap();

        remove_member(&a, &x, Origin::Local("t")).unwrap();
        add_member(&b, &x, "renamed phone", Origin::Local("t")).unwrap();
        let mut db = b.read(C, &group_doc(), |d| d.fork()).unwrap().unwrap();
        a.update(C, &group_doc(), Origin::Local("t"), |d| Ok(d.merge(&mut db)?)).unwrap();

        let m = member(&a, &x).unwrap().unwrap();
        assert!(m.removed);
        assert!(!is_active_member(&a, &x).unwrap());
        assert!(add_member(&a, &x, "again", Origin::Local("t")).is_err());
    }
}
