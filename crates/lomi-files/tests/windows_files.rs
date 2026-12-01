//! Windows Explorer-engine checks against the real filesystem: the reads that
//! back `files.list`/`files.read` and the name and reparse-point refusals.
#![cfg(windows)]

use lomi_files::{Error, FileRoot, Kind};
use std::{fs, path::PathBuf, process::Command};

struct Dir(PathBuf);
impl Dir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("lomi-files-win-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(path.join("root").join("sub")).unwrap();
        fs::create_dir_all(path.join("outside")).unwrap();
        Self(path)
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = Command::new("cmd")
            .args(["/C", "rmdir"])
            .arg(self.0.join("root").join("jx"))
            .output();
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn lists_and_reads_inside_the_root() {
    let dir = Dir::new();
    let root = dir.0.join("root");
    fs::write(root.join("a.txt"), "hello\r\n").unwrap();
    let files = FileRoot::open(&root, &[]).unwrap();
    let page = files.list(files.root_entry(), None, 100).unwrap();
    let names: Vec<_> = page.entries.iter().map(|m| m.name.clone()).collect();
    assert!(names.contains(&b"a.txt".to_vec()) && names.contains(&b"sub".to_vec()));
    let file = page.entries.iter().find(|m| m.name == b"a.txt").unwrap();
    assert_eq!(file.kind, Kind::File);
    let read = files.read(file.entry, None, 0, 1024).unwrap();
    assert_eq!(read.bytes, b"hello\r\n");
}

#[test]
fn junction_is_listed_as_itself_and_never_traversed() {
    let dir = Dir::new();
    let root = dir.0.join("root");
    fs::write(dir.0.join("outside").join("secret.txt"), "secret").unwrap();
    let made = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(root.join("jx"))
        .arg(dir.0.join("outside"))
        .output()
        .unwrap();
    assert!(made.status.success(), "mklink /J failed: {made:?}");
    let files = FileRoot::open(&root, &[]).unwrap();
    let page = files.list(files.root_entry(), None, 100).unwrap();
    let junction = page.entries.iter().find(|m| m.name == b"jx").unwrap();
    assert_ne!(junction.kind, Kind::Directory);
    assert!(files.list(junction.entry, None, 100).is_err());
    assert!(files.read(junction.entry, None, 0, 1024).is_err());
}

#[test]
fn root_that_is_a_junction_does_not_reach_outside_through_children() {
    let dir = Dir::new();
    fs::write(dir.0.join("outside").join("secret.txt"), "secret").unwrap();
    let link = dir.0.join("link");
    let made = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&link)
        .arg(dir.0.join("outside"))
        .output()
        .unwrap();
    assert!(made.status.success(), "mklink /J failed: {made:?}");
    // The root is resolved to its target, so a later swap of the link cannot
    // redirect the pinned handle.
    let files = FileRoot::open(&link, &[]).unwrap();
    fs::remove_dir(&link).unwrap();
    fs::create_dir(&link).unwrap();
    fs::write(link.join("other.txt"), "x").unwrap();
    let page = files.list(files.root_entry(), None, 100).unwrap();
    assert!(page.entries.iter().any(|m| m.name == b"secret.txt"));
    assert!(!page.entries.iter().any(|m| m.name == b"other.txt"));
}

#[test]
fn refuses_streams_devices_and_ambiguous_names() {
    let dir = Dir::new();
    let root = dir.0.join("root");
    let files = FileRoot::open(&root, &[]).unwrap();
    let revision = files.stat(files.root_entry(), None).unwrap().revision;
    for name in [
        &b"file.txt:stream"[..],
        b"file.txt::$DATA",
        b"CON",
        b"nul",
        b"COM1.txt",
        b"trailing.",
        b"trailing ",
        b"..",
        b"a\\b",
        b"a/b",
        b"GIT~1",
        b".GIT",
        b"wild*",
    ] {
        let result = files.create_file(files.root_entry(), &revision, name);
        assert!(
            matches!(result, Err(Error::Invalid | Error::Protected)),
            "{:?} was accepted: {result:?}",
            String::from_utf8_lossy(name)
        );
    }
    assert_eq!(fs::read_dir(&root).unwrap().count(), 1, "only `sub` remains");
}

#[test]
fn creates_a_plain_file_and_refuses_a_case_insensitive_duplicate() {
    let dir = Dir::new();
    let root = dir.0.join("root");
    let files = FileRoot::open(&root, &[]).unwrap();
    let revision = files.stat(files.root_entry(), None).unwrap().revision;
    let created = files
        .create_file(files.root_entry(), &revision, b"Notes.txt")
        .unwrap();
    assert_eq!(created.kind, Kind::File);
    let revision = files.stat(files.root_entry(), None).unwrap().revision;
    let duplicate = files.create_file(files.root_entry(), &revision, b"NOTES.TXT");
    assert!(matches!(duplicate, Err(Error::Exists | Error::Changed)), "{duplicate:?}");
}

/// Audit W2-4: `to_lowercase` folds the Kelvin sign to `k`, NTFS keeps them apart; both files
/// must stay addressable after one listing.
#[test]
fn names_that_only_rust_folds_together_keep_their_own_entries() {
    let dir = Dir::new();
    let root = dir.0.join("root");
    fs::write(root.join("k.txt"), "ascii").unwrap();
    fs::write(root.join("\u{212a}.txt"), "kelvin").unwrap();
    assert_eq!(fs::read_dir(&root).unwrap().count(), 3, "NTFS keeps two files");
    let files = FileRoot::open(&root, &[]).unwrap();
    let page = files.list(files.root_entry(), None, 100).unwrap();
    let both: Vec<_> = page
        .entries
        .iter()
        .filter(|m| m.name != b"sub")
        .collect();
    assert_eq!(both.len(), 2);
    for meta in both {
        assert!(files.stat(meta.entry, None).is_ok(), "{:?}", meta.name);
    }
}

/// Audit W2-7: one directory over the entry limit does not end the whole search.
#[test]
fn an_oversized_directory_does_not_abort_the_name_search() {
    let dir = Dir::new();
    let root = dir.0.join("root");
    let big = root.join("big");
    fs::create_dir(&big).unwrap();
    for n in 0..100_001u32 {
        fs::File::create(big.join(format!("f{n}"))).unwrap();
    }
    fs::write(root.join("sub").join("needle.txt"), "x").unwrap();
    let files = FileRoot::open(&root, &[]).unwrap();
    let page = files.search_names(files.root_entry(), "needle", None, 10).unwrap();
    assert!(page.entries.iter().any(|m| m.name == b"needle.txt"));
    assert!(page.truncated, "the skipped directory is reported");
}
