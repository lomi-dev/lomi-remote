//! `hiding_secrets` treats secret and hidden names as absent for the calls it wraps, and leaves
//! every other call on the same `FileRoot` unchanged.
#![cfg(any(unix, windows))]

use lomi_files::{EntryRef, Error, FileRoot, hiding_secrets};
use std::{fs, path::PathBuf};

struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn find(files: &FileRoot, parent: EntryRef, name: &str) -> lomi_files::Meta {
    let page = files.list(parent, None, 100).unwrap();
    page.entries
        .into_iter()
        .find(|m| m.name == name.as_bytes())
        .unwrap_or_else(|| panic!("{name} missing"))
}

fn names(files: &FileRoot, parent: EntryRef) -> Vec<String> {
    let page = files.list(parent, None, 100).unwrap();
    page.entries
        .iter()
        .map(|m| String::from_utf8_lossy(&m.name).into_owned())
        .collect()
}

#[test]
fn hidden_names_do_not_exist_for_the_wrapped_call() {
    let dir = Dir(std::env::temp_dir().join(format!("lomi-hide-{}", uuid::Uuid::new_v4())));
    let root = dir.0.join("root");
    fs::create_dir_all(root.join(".git")).unwrap();
    fs::create_dir_all(root.join(".github")).unwrap();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join(".env"), "TOKEN=1").unwrap();
    fs::write(root.join(".git").join("config"), "url = x").unwrap();
    fs::write(root.join(".github").join("ci.yml"), "ci").unwrap();
    fs::write(root.join("src").join("main.rs"), "fn main() {}").unwrap();
    fs::write(root.join("src").join("server.pem"), "KEY").unwrap();
    let files = FileRoot::open(&root, &[]).unwrap();
    let top = files.root_entry();

    // Entry ids obtained while nothing is hidden.
    let env = find(&files, top, ".env");
    let git = find(&files, top, ".git");
    let config = find(&files, git.entry, "config");
    let src = find(&files, top, "src");
    let pem = find(&files, src.entry, "server.pem");
    assert!(names(&files, top).contains(&".env".to_owned()));

    hiding_secrets(true, || {
        let listed = names(&files, top);
        assert!(listed.contains(&"src".to_owned()) && listed.contains(&".github".to_owned()));
        assert!(!listed.contains(&".env".to_owned()) && !listed.contains(&".git".to_owned()));
        assert_eq!(names(&files, src.entry), ["main.rs"]);
        for entry in [env.entry, git.entry, config.entry, pem.entry] {
            assert_eq!(files.stat(entry, None), Err(Error::NotFound));
            assert!(matches!(
                files.read(entry, None, 0, 64),
                Err(Error::NotFound)
            ));
        }
        assert!(matches!(
            files.list(git.entry, None, 10),
            Err(Error::NotFound)
        ));
        assert!(matches!(
            files.watch_directory(git.entry),
            Err(Error::NotFound)
        ));
        for query in ["env", "config", "pem"] {
            let found = files.search_names(top, query, None, 50).unwrap();
            assert!(found.entries.is_empty(), "{query}");
        }
        let found = files.search_names(top, "main", None, 50).unwrap();
        assert_eq!(found.entries.len(), 1);
        assert_eq!(
            files.create_file(src.entry, &src.revision, b".env.local"),
            Err(Error::Protected)
        );
        assert_eq!(
            files.create_file(git.entry, &git.revision, b"x"),
            Err(Error::NotFound)
        );
        assert_eq!(
            files.remove(
                env.entry,
                &env.revision,
                top,
                &files.stat(top, None).unwrap().revision
            ),
            Err(Error::NotFound)
        );
    });

    // Same root, no scope: unchanged.
    assert_eq!(
        files.read(env.entry, None, 0, 64).unwrap().bytes,
        b"TOKEN=1"
    );
    assert_eq!(
        files.read(config.entry, None, 0, 64).unwrap().bytes,
        b"url = x"
    );
    assert!(names(&files, src.entry).contains(&"server.pem".to_owned()));
    // A nested scope restores the outer one.
    hiding_secrets(true, || {
        hiding_secrets(false, || assert!(files.stat(env.entry, None).is_ok()));
        assert_eq!(files.stat(env.entry, None), Err(Error::NotFound));
    });
}
