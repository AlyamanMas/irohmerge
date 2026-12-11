//! Notes: Markdown text documents.
//!
//! ```text
//! path:     relative path inside the notes folder, e.g. "work/ideas.md" (last writer wins)
//! content:  Automerge Text, merged character by character
//! deleted:  bool
//! modified: ms
//! ```

use std::path::{Component, Path};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use automerge::{AutoCommit, ChangeHash, ObjId, ObjType, ROOT, ReadDoc, ScalarValue, Value, transaction::Transactable};

use crate::ids::{Collection, DocId};
use crate::store::{Origin, Store};

const C: Collection = Collection::Notes;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    pub id: DocId,
    pub path: String,
    pub content: String,
    pub deleted: bool,
    pub modified: i64,
    /// The document version this content belongs to.
    pub heads: Vec<ChangeHash>,
}

/// Check that a note path is a safe relative path ending in `.md`: no absolute paths, no
/// `..`, no hidden components. Paths come from other devices, so this is a security
/// boundary: a peer must never be able to make us write outside the notes folder.
pub fn validate_path(p: &str) -> Result<()> {
    if p.is_empty() || p.len() > 1024 {
        bail!("invalid note path length");
    }
    if !p.ends_with(".md") {
        bail!("note path must end in .md: {p:?}");
    }
    if p.contains('\\') || p.contains('\0') || p.contains(':') {
        bail!("note path contains forbidden characters: {p:?}");
    }
    let path = Path::new(p);
    for c in path.components() {
        match c {
            Component::Normal(s) => {
                let s = s.to_str().context("note path is not UTF-8")?;
                if s.starts_with('.') {
                    bail!("note path has a hidden component: {p:?}");
                }
                if s.chars().any(|c| c.is_control() || matches!(c, '<' | '>' | '"' | '|' | '?' | '*')) {
                    bail!("note path contains forbidden characters: {p:?}");
                }
            }
            _ => bail!("note path must be relative without '..': {p:?}"),
        }
    }
    Ok(())
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn content_obj(d: &AutoCommit) -> Result<Option<ObjId>> {
    Ok(match d.get(ROOT, "content")? {
        Some((Value::Object(ObjType::Text), id)) => Some(id),
        _ => None,
    })
}

fn get_str(d: &AutoCommit, key: &str) -> Result<Option<String>> {
    Ok(match d.get(ROOT, key)? {
        Some((Value::Scalar(s), _)) => s.as_str().map(str::to_owned),
        _ => None,
    })
}

fn read_note(id: &DocId, d: &mut AutoCommit) -> Result<Note> {
    let heads = d.get_heads();
    let content = match content_obj(d)? {
        Some(t) => d.text(&t)?,
        None => String::new(),
    };
    let deleted = matches!(d.get(ROOT, "deleted")?, Some((Value::Scalar(s), _)) if *s == ScalarValue::Boolean(true));
    let modified = match d.get(ROOT, "modified")? {
        Some((Value::Scalar(s), _)) => s.as_i64().unwrap_or(0),
        _ => 0,
    };
    Ok(Note { id: *id, path: get_str(d, "path")?.unwrap_or_default(), content, deleted, modified, heads })
}

pub struct Notes {
    store: Arc<Store>,
}

impl Notes {
    pub fn new(store: Arc<Store>) -> Self {
        Notes { store }
    }

    pub fn list(&self) -> Result<Vec<DocId>> {
        self.store.list(C)
    }

    pub fn read(&self, id: &DocId) -> Result<Option<Note>> {
        self.store.read(C, id, |d| read_note(id, d))?.transpose()
    }

    pub fn all(&self) -> Result<Vec<Note>> {
        let mut out = Vec::new();
        for id in self.list()? {
            if let Some(n) = self.read(&id)? {
                out.push(n);
            }
        }
        Ok(out)
    }

    pub fn create(&self, path: &str, content: &str, origin: Origin) -> Result<DocId> {
        validate_path(path)?;
        let id = DocId::random();
        self.store.ensure(C, &id, origin, |d| {
            d.put_object(ROOT, "content", ObjType::Text)?;
            Ok(())
        })?;
        self.store.update(C, &id, origin, |d| {
            d.put(ROOT, "path", path)?;
            let t = content_obj(d)?.context("missing content")?;
            d.update_text(&t, content)?;
            d.put(ROOT, "modified", now_ms())?;
            Ok(())
        })?;
        Ok(id)
    }

    /// Replace the content, recording only the difference so concurrent edits merge.
    pub fn set_content(&self, id: &DocId, content: &str, origin: Origin) -> Result<()> {
        self.store.update(C, id, origin, |d| {
            let t = match content_obj(d)? {
                Some(t) => t,
                None => d.put_object(ROOT, "content", ObjType::Text)?,
            };
            if d.text(&t)? != content {
                d.update_text(&t, content)?;
                d.put(ROOT, "modified", now_ms())?;
            }
            Ok(())
        })
    }

    /// The document's current heads, to remember which version an external copy (a file)
    /// was based on.
    pub fn heads(&self, id: &DocId) -> Result<Vec<ChangeHash>> {
        self.store.heads(C, id)
    }

    /// Apply an edit made to an external copy that was based on version `base`.
    ///
    /// The edit is computed against `base`, not the current content, and merged in. So if
    /// other devices changed the note in the meantime, both edits are kept instead of the
    /// external copy overwriting theirs.
    pub fn edit_from(&self, id: &DocId, base: &[ChangeHash], content: &str, origin: Origin) -> Result<()> {
        self.store.update(C, id, origin, |d| {
            let mut fork = match d.fork_at(base) {
                Ok(f) if !base.is_empty() => f,
                // Unknown base (e.g. it was never recorded): fall back to the current state.
                _ => d.fork(),
            }
            // A fresh actor: the fork must not reuse sequence numbers of this device's actor.
            .with_actor(automerge::ActorId::random());
            let t = match content_obj(&fork)? {
                Some(t) => t,
                None => fork.put_object(ROOT, "content", ObjType::Text)?,
            };
            if fork.text(&t)? != content {
                fork.update_text(&t, content)?;
                fork.put(ROOT, "modified", now_ms())?;
            }
            fork.commit();
            d.merge(&mut fork)?;
            Ok(())
        })
    }

    pub fn set_path(&self, id: &DocId, path: &str, origin: Origin) -> Result<()> {
        validate_path(path)?;
        self.store.update(C, id, origin, |d| {
            if get_str(d, "path")?.as_deref() != Some(path) {
                d.put(ROOT, "path", path)?;
                d.put(ROOT, "modified", now_ms())?;
            }
            Ok(())
        })
    }

    pub fn set_deleted(&self, id: &DocId, deleted: bool, origin: Origin) -> Result<()> {
        self.store.update(C, id, origin, |d| {
            let cur = matches!(d.get(ROOT, "deleted")?, Some((Value::Scalar(s), _)) if *s == ScalarValue::Boolean(true));
            if cur != deleted {
                d.put(ROOT, "deleted", deleted)?;
                d.put(ROOT, "modified", now_ms())?;
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_validation() {
        for ok in ["a.md", "dir/sub/note.md", "with space.md", "ünïcode.md"] {
            validate_path(ok).unwrap();
        }
        for bad in [
            "", "a.txt", "/etc/x.md", "../x.md", "a/../../x.md", ".hidden.md", "a/.git/x.md", "C:\\x.md", "a\\b.md",
            "./a.md", "con|x.md",
        ] {
            assert!(validate_path(bad).is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn concurrent_text_edits_merge() {
        let dir = tempfile::tempdir().unwrap();
        let a = Store::open(&dir.path().join("a"), automerge::ActorId::random()).unwrap();
        let b = Store::open(&dir.path().join("b"), automerge::ActorId::random()).unwrap();
        let na = Notes::new(a.clone());
        let nb = Notes::new(b.clone());
        let id = na.create("n.md", "line one\nline two\n", Origin::Local("t")).unwrap();
        let mut d = a.read(C, &id, |d| d.fork()).unwrap().unwrap();
        b.update(C, &id, Origin::Local("t"), |x| Ok(x.merge(&mut d)?)).unwrap();
        na.set_content(&id, "line one, edited\nline two\n", Origin::Local("t")).unwrap();
        nb.set_content(&id, "line one\nline two\nline three\n", Origin::Local("t")).unwrap();
        let mut d = b.read(C, &id, |d| d.fork()).unwrap().unwrap();
        a.update(C, &id, Origin::Local("t"), |x| Ok(x.merge(&mut d)?)).unwrap();
        assert_eq!(na.read(&id).unwrap().unwrap().content, "line one, edited\nline two\nline three\n");
    }

    #[test]
    fn external_edit_merges_with_newer_changes() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(&dir.path().join("a"), automerge::ActorId::random()).unwrap();
        let n = Notes::new(s);
        let id = n.create("n.md", "a\nb\n", Origin::Local("t")).unwrap();
        let base = n.heads(&id).unwrap();
        // Someone else edits the note after the file was written...
        n.set_content(&id, "a\nb\nc\n", Origin::Local("t")).unwrap();
        // ... while the file, still based on the old version, was edited too.
        n.edit_from(&id, &base, "A\nb\n", Origin::Local("t")).unwrap();
        assert_eq!(n.read(&id).unwrap().unwrap().content, "A\nb\nc\n");
    }
}
