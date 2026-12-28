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
use crate::store::{KvWrite, Origin, Store};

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

/// Replace the text `t` with `new`, recording the difference line by line: unchanged lines
/// stay, removed lines are deleted, and new lines are inserted whole. A line edited only a
/// little (most of it unchanged) is edited in place, so concurrent edits of one line merge.
///
/// A plain character diff would build new lines partly out of characters of old ones (the
/// "t" and the line break of a replaced line, say). When another device deletes or changes
/// the old line meanwhile, those characters go with it, and the merged text comes out with
/// new lines cut apart or run together. Here new text is always inserted in one piece, so
/// it reaches every device intact.
fn update_text_by_lines(d: &mut AutoCommit, t: &ObjId, new: &str) -> Result<()> {
    let old = d.text(t)?;
    if old == new {
        return Ok(());
    }
    let old_lines: Vec<&str> = old.split_inclusive('\n').collect();
    let new_lines: Vec<&str> = new.split_inclusive('\n').collect();
    // Position (in characters) where each old line starts.
    let mut start = Vec::with_capacity(old_lines.len() + 1);
    let mut at = 0;
    start.push(0);
    for l in &old_lines {
        at += l.chars().count();
        start.push(at);
    }
    // (position in the old text, characters deleted, text inserted), in order.
    let mut edits: Vec<(usize, usize, String)> = Vec::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    for op in similar::capture_diff_slices_deadline(similar::Algorithm::Myers, &old_lines, &new_lines, Some(deadline)) {
        match op {
            similar::DiffOp::Equal { .. } => {}
            similar::DiffOp::Delete { old_index, old_len, .. } => {
                edits.push((start[old_index], start[old_index + old_len] - start[old_index], String::new()));
            }
            similar::DiffOp::Insert { old_index, new_index, new_len } => {
                edits.push((start[old_index], 0, new_lines[new_index..new_index + new_len].concat()));
            }
            similar::DiffOp::Replace { old_index, old_len, new_index, new_len } => {
                let within = (old_len == 1 && new_len == 1)
                    .then(|| edit_within_line(old_lines[old_index], new_lines[new_index]))
                    .flatten();
                match within {
                    Some((at, del, ins)) => edits.push((start[old_index] + at, del, ins)),
                    None => edits.push((
                        start[old_index],
                        start[old_index + old_len] - start[old_index],
                        new_lines[new_index..new_index + new_len].concat(),
                    )),
                }
            }
        }
    }
    let mut shift: isize = 0;
    for (pos, del, ins) in edits {
        let at = (pos as isize + shift) as usize;
        d.splice_text(t, at, del as isize, &ins)?;
        shift += ins.chars().count() as isize - del as isize;
    }
    if d.text(t)? != new {
        // Can't happen; but never store anything but the intended text.
        d.update_text(t, new)?;
    }
    Ok(())
}

/// An edit of `old` into `new` as one splice (offset, characters deleted, text inserted),
/// if the two are mostly the same (a word changed, text added at the end, ...).
fn edit_within_line(old: &str, new: &str) -> Option<(usize, usize, String)> {
    let o: Vec<char> = old.chars().collect();
    let n: Vec<char> = new.chars().collect();
    let pre = o.iter().zip(&n).take_while(|(a, b)| a == b).count();
    let max_suf = o.len().min(n.len()) - pre;
    let suf = o.iter().rev().zip(n.iter().rev()).take(max_suf).take_while(|(a, b)| a == b).count();
    if (pre + suf) * 2 < o.len().max(n.len()) {
        return None;
    }
    Some((pre, o.len() - pre - suf, n[pre..n.len() - suf].iter().collect()))
}

fn deleted_flag(d: &AutoCommit) -> Result<bool> {
    Ok(matches!(d.get(ROOT, "deleted")?, Some((Value::Scalar(s), _)) if *s == ScalarValue::Boolean(true)))
}

fn alive_marks(d: &AutoCommit) -> Result<Option<ObjId>> {
    Ok(match d.get(ROOT, "alive")? {
        Some((Value::Object(ObjType::Map), id)) => Some(id),
        _ => None,
    })
}

/// Whether a note is deleted. A note stays live while its "alive" set holds a mark: every
/// change replaces the marks it sees with a new one, a deletion removes the marks it sees.
/// So a note edited on one device while it was deleted on another stays (the deletion
/// didn't see the edit's mark), instead of the edit going to the trash. Notes not changed
/// since keep the plain flag.
fn is_deleted(d: &AutoCommit) -> Result<bool> {
    match alive_marks(d)? {
        Some(m) => Ok(d.keys(&m).next().is_none()),
        None => deleted_flag(d),
    }
}

fn mark_alive(d: &mut AutoCommit) -> Result<()> {
    let m = match alive_marks(d)? {
        Some(m) => m,
        None => d.put_object(ROOT, "alive", ObjType::Map)?,
    };
    for k in d.keys(&m).collect::<Vec<_>>() {
        d.delete(&m, k.as_str())?;
    }
    d.put(&m, data_encoding::HEXLOWER.encode(&crate::ids::random_bytes()[..8]).as_str(), true)?;
    if deleted_flag(d)? {
        // (For devices that only know the flag.)
        d.put(ROOT, "deleted", false)?;
    }
    Ok(())
}

fn mark_deleted(d: &mut AutoCommit) -> Result<()> {
    if let Some(m) = alive_marks(d)? {
        for k in d.keys(&m).collect::<Vec<_>>() {
            d.delete(&m, k.as_str())?;
        }
    }
    d.put(ROOT, "deleted", true)?;
    Ok(())
}

fn read_note(id: &DocId, d: &mut AutoCommit) -> Result<Note> {
    let heads = d.get_heads();
    let content = match content_obj(d)? {
        Some(t) => d.text(&t)?,
        None => String::new(),
    };
    let deleted = is_deleted(d)?;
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
        self.create_with_kv(path, content, origin, |_, _| vec![])
    }

    /// Create a note, and commit `kv(id, heads)` together with it (see
    /// [`Store::update_with_kv`]).
    pub fn create_with_kv(
        &self,
        path: &str,
        content: &str,
        origin: Origin,
        kv: impl FnOnce(&DocId, &[ChangeHash]) -> Vec<KvWrite>,
    ) -> Result<DocId> {
        validate_path(path)?;
        let id = DocId::random();
        self.store.ensure(C, &id, origin, |d| {
            d.put_object(ROOT, "content", ObjType::Text)?;
            Ok(())
        })?;
        self.store.update_with_kv(C, &id, origin, |d| {
            d.put(ROOT, "path", path)?;
            let t = content_obj(d)?.context("missing content")?;
            update_text_by_lines(d, &t, content)?;
            d.put(ROOT, "modified", now_ms())?;
            mark_alive(d)?;
            d.commit();
            Ok(((), kv(&id, &d.get_heads())))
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
                update_text_by_lines(d, &t, content)?;
                d.put(ROOT, "modified", now_ms())?;
                mark_alive(d)?;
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
        self.edit_from_with_kv(id, base, content, false, origin, |_| vec![])
    }

    /// [`edit_from`](Self::edit_from), also clearing a deletion if `undelete`, and
    /// committing `kv(version)` in the same transaction. `version` is the version the
    /// edited copy now corresponds to: `base` plus the edit (without changes merged from
    /// elsewhere), so a later edit of the same copy is computed from it.
    pub fn edit_from_with_kv(
        &self,
        id: &DocId,
        base: &[ChangeHash],
        content: &str,
        undelete: bool,
        origin: Origin,
        kv: impl FnOnce(&[ChangeHash]) -> Vec<KvWrite>,
    ) -> Result<()> {
        self.store.update_with_kv(C, id, origin, |d| {
            let mut fork = match d.fork_at(base) {
                Ok(f) if !base.is_empty() => f,
                // Unknown base (e.g. it was never recorded): fall back to the current state.
                _ => d.fork(),
            }
            // A fresh actor: the fork must not reuse sequence numbers of this device's actor.
            .with_actor(automerge::ActorId::from(crate::ids::random_bytes()));
            let t = match content_obj(&fork)? {
                Some(t) => t,
                None => fork.put_object(ROOT, "content", ObjType::Text)?,
            };
            let edited = fork.text(&t)? != content;
            if edited {
                update_text_by_lines(&mut fork, &t, content)?;
                fork.put(ROOT, "modified", now_ms())?;
            }
            fork.commit();
            let version = fork.get_heads();
            d.merge(&mut fork)?;
            if edited || (undelete && is_deleted(d)?) {
                mark_alive(d)?;
                d.put(ROOT, "modified", now_ms())?;
            }
            Ok(((), kv(&version)))
        })
    }

    /// The content as of version `heads` (None if the note or the version is unknown).
    pub fn content_at(&self, id: &DocId, heads: &[ChangeHash]) -> Result<Option<String>> {
        Ok(self
            .store
            .read(C, id, |d| -> Option<String> {
                let f = d.fork_at(heads).ok()?;
                Some(match content_obj(&f).ok()? {
                    Some(t) => f.text(&t).ok()?,
                    None => String::new(),
                })
            })?
            .flatten())
    }

    pub fn set_path(&self, id: &DocId, path: &str, origin: Origin) -> Result<()> {
        validate_path(path)?;
        self.store.update(C, id, origin, |d| {
            if get_str(d, "path")?.as_deref() != Some(path) {
                d.put(ROOT, "path", path)?;
                d.put(ROOT, "modified", now_ms())?;
                mark_alive(d)?;
            }
            Ok(())
        })
    }

    pub fn set_deleted(&self, id: &DocId, deleted: bool, origin: Origin) -> Result<()> {
        self.store.update(C, id, origin, |d| {
            if is_deleted(d)? != deleted {
                if deleted {
                    mark_deleted(d)?;
                } else {
                    mark_alive(d)?;
                }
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

    fn merged(base: &str, a: &str, b: &str) -> String {
        let dir = tempfile::tempdir().unwrap();
        let sa = Store::open(&dir.path().join("a"), automerge::ActorId::random()).unwrap();
        let sb = Store::open(&dir.path().join("b"), automerge::ActorId::random()).unwrap();
        let (na, nb) = (Notes::new(sa.clone()), Notes::new(sb.clone()));
        let id = na.create("n.md", base, Origin::Local("t")).unwrap();
        let mut d = sa.read(C, &id, |d| d.fork()).unwrap().unwrap();
        sb.update(C, &id, Origin::Local("t"), |x| Ok(x.merge(&mut d)?)).unwrap();
        na.set_content(&id, a, Origin::Local("t")).unwrap();
        nb.set_content(&id, b, Origin::Local("t")).unwrap();
        let mut d = sb.read(C, &id, |d| d.fork()).unwrap().unwrap();
        sa.update(C, &id, Origin::Local("t"), |x| Ok(x.merge(&mut d)?)).unwrap();
        na.read(&id).unwrap().unwrap().content
    }

    #[test]
    fn new_lines_stay_whole_when_old_ones_change_elsewhere() {
        // One device rewrites a line, the other deletes it: the new line comes through
        // whole (a character diff would reuse "t" and the line break of the old line, and
        // lose them with it).
        assert_eq!(merged("t3abc\nnext\n", "t18xyz\nnext\n", "next\n"), "t18xyz\nnext\n");
        // Both replace the same line: both new lines are kept, neither cut apart.
        let m = merged("old line\n", "first version\n", "second take\n");
        assert!(m.contains("first version\n") && m.contains("second take\n"), "{m:?}");
        // Edits of different lines.
        assert_eq!(merged("a\nb\nc\n", "A\nb\nc\n", "a\nb\nC\n"), "A\nb\nC\n");
        // Small edits of the same line still merge within it.
        assert_eq!(merged("Meeting at 5\n", "Meeting at 6\n", "Meeting at 5 sharp\n"), "Meeting at 6 sharp\n");
        // Text without a final line break, and non-ASCII text.
        assert_eq!(merged("ä\nö", "ä\nö ü", "é\nä\nö"), "é\nä\nö ü");
    }

    #[test]
    fn a_note_edited_while_deleted_elsewhere_stays() {
        let dir = tempfile::tempdir().unwrap();
        let a = Store::open(&dir.path().join("a"), automerge::ActorId::random()).unwrap();
        let b = Store::open(&dir.path().join("b"), automerge::ActorId::random()).unwrap();
        let (na, nb) = (Notes::new(a.clone()), Notes::new(b.clone()));
        let sync = |from: &Store, to: &Store, id: &DocId| {
            let mut d = from.read(C, id, |d| d.fork()).unwrap().unwrap();
            to.update(C, id, Origin::Local("t"), |x| Ok(x.merge(&mut d)?)).unwrap();
        };
        let id = na.create("n.md", "text\n", Origin::Local("t")).unwrap();
        sync(&a, &b, &id);
        na.set_deleted(&id, true, Origin::Local("t")).unwrap();
        nb.set_content(&id, "text\nmore\n", Origin::Local("t")).unwrap();
        sync(&a, &b, &id);
        sync(&b, &a, &id);
        for n in [&na, &nb] {
            let note = n.read(&id).unwrap().unwrap();
            assert!(!note.deleted);
            assert_eq!(note.content, "text\nmore\n");
        }
        // Deleting after seeing the edit deletes.
        na.set_deleted(&id, true, Origin::Local("t")).unwrap();
        sync(&a, &b, &id);
        assert!(nb.read(&id).unwrap().unwrap().deleted);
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
