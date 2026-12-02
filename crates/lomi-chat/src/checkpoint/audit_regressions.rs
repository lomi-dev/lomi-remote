//! Regression tests for the December 2026 audit (G1-3, G1-4, G1-5, G1-9).
use super::*;
use std::fs;

fn g(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}: {out:?}");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn repo() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    g(p, &["init", "-q"]);
    g(p, &["config", "user.name", "T"]);
    g(p, &["config", "user.email", "t@example.com"]);
    g(p, &["config", "commit.gpgsign", "false"]);
    fs::create_dir_all(p.join("app")).unwrap();
    fs::create_dir_all(p.join("other")).unwrap();
    fs::write(p.join("app/in.txt"), "in\n").unwrap();
    fs::write(p.join("other/secret.txt"), "secret v0\n").unwrap();
    g(p, &["add", "-A"]);
    g(p, &["commit", "-q", "-m", "init"]);
    dir
}

const R1: &str = "refs/lomi/chat/t1/1-before";
const R2: &str = "refs/lomi/chat/t1/1-after";

fn paths(list: &[FileChange]) -> Vec<&str> {
    list.iter().map(|c| c.path.as_str()).collect()
}

#[test]
fn g1_3_subfolder_thread_sees_and_undoes_only_its_folder() {
    let dir = repo();
    let top = dir.path();
    let app = top.join("app");
    // Tokens taken at the repo root (as an older Lomi or a moved thread folder would
    // have them) must be scoped when read through the thread folder.
    let (wide_before, wide_after);
    let before = capture(sr().as_deref(), &app, R1).unwrap().unwrap();
    wide_before = capture(sr().as_deref(), top, "refs/lomi/chat/t2/1-before")
        .unwrap()
        .unwrap();
    fs::write(top.join("other/secret.txt"), "secret v1 PROD=hunter2\n").unwrap();
    fs::write(top.join("other/created.txt"), "new outside\n").unwrap();
    fs::write(app.join("in.txt"), "in changed\n").unwrap();
    let after = capture(sr().as_deref(), &app, R2).unwrap().unwrap();
    wide_after = capture(sr().as_deref(), top, "refs/lomi/chat/t2/1-after")
        .unwrap()
        .unwrap();

    for (b, a) in [(&before, &after), (&wide_before, &wide_after)] {
        assert_eq!(
            paths(&changes(sr().as_deref(), &app, b, a).unwrap()),
            ["app/in.txt"]
        );
        assert!(file_diff(sr().as_deref(), &app, b, a, "other/secret.txt").is_err());
        assert!(
            file_diff(sr().as_deref(), &app, b, a, "app/in.txt")
                .unwrap()
                .contains("+in changed")
        );
    }
    // A repo-root view still lists everything: the scope is the thread folder, not the repo.
    assert!(
        paths(&changes(sr().as_deref(), top, &wide_before, &wide_after).unwrap())
            .contains(&"other/secret.txt")
    );

    let rep = undo(sr().as_deref(), &app, &wide_before, &wide_after, None).unwrap();
    assert_eq!(rep.restored, ["app/in.txt"]);
    assert_eq!(fs::read_to_string(app.join("in.txt")).unwrap(), "in\n");
    assert_eq!(
        fs::read_to_string(top.join("other/secret.txt")).unwrap(),
        "secret v1 PROD=hunter2\n"
    );
    assert!(top.join("other/created.txt").exists());
    // Explicitly naming a path outside the folder changes nothing either.
    let only = ["other/secret.txt".to_string()];
    let rep = undo(
        sr().as_deref(),
        &app,
        &wide_before,
        &wide_after,
        Some(&only),
    )
    .unwrap();
    assert!(rep.restored.is_empty());
    assert!(top.join("other/created.txt").exists());
}

fn hook_script(marker: &Path) -> String {
    format!("#!/bin/sh\necho \"$1\" >> '{}'\nexit 0\n", marker.display())
}

fn make_exec(p: &Path) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn g1_4_repository_hooks_never_run() {
    let dir = repo();
    let p = dir.path();
    let out = tempfile::tempdir().unwrap();
    let marker = out.path().join("marker");
    let hook = p.join(".git/hooks/reference-transaction");
    fs::write(&hook, hook_script(&marker)).unwrap();
    make_exec(&hook);
    let hooks = tempfile::tempdir().unwrap();
    let hook2 = hooks.path().join("reference-transaction");
    fs::write(&hook2, hook_script(&marker)).unwrap();
    make_exec(&hook2);
    g(
        p,
        &[
            "config",
            "--local",
            "core.hooksPath",
            hooks.path().to_str().unwrap(),
        ],
    );
    capture(sr().as_deref(), p, R1).unwrap().unwrap();
    remove_refs(sr().as_deref(), p, "refs/lomi/chat/t1").unwrap();
    assert!(!marker.exists(), "a repository hook ran");
}

#[test]
fn g1_5_undo_skips_files_with_a_second_name() {
    let dir = repo();
    let top = dir.path();
    let outside = tempfile::tempdir().unwrap();
    fs::write(top.join("app/x.txt"), "old\n").unwrap();
    let before = capture(sr().as_deref(), top, R1).unwrap().unwrap();
    fs::write(top.join("app/x.txt"), "new\n").unwrap();
    let after = capture(sr().as_deref(), top, R2).unwrap().unwrap();
    // The turn's file now shares its inode with a file outside the work tree.
    let ext = outside.path().join("ext.txt");
    fs::hard_link(top.join("app/x.txt"), &ext).unwrap();
    let rep = undo(sr().as_deref(), top, &before, &after, None).unwrap();
    assert_eq!(rep.skipped, ["app/x.txt"]);
    assert_eq!(fs::read_to_string(&ext).unwrap(), "new\n");
}

#[test]
fn g1_5_restore_replaces_the_inode_instead_of_writing_through() {
    let dir = repo();
    let top = dir.path();
    let sha = g(top, &["hash-object", "-w", "app/in.txt"]);
    let outside = tempfile::tempdir().unwrap();
    let ext = outside.path().join("ext.txt");
    fs::write(&ext, "external\n").unwrap();
    fs::remove_file(top.join("app/in.txt")).unwrap();
    std::os::unix::fs::symlink(&ext, top.join("app/in.txt")).unwrap();
    let repo = Repo {
        top: top.to_path_buf(),
        git_dir: None,
        prefix: None,
    };
    restore_path(&repo, "app/in.txt", "100644", sha.trim()).unwrap();
    assert_eq!(fs::read_to_string(&ext).unwrap(), "external\n");
    assert_eq!(fs::read_to_string(top.join("app/in.txt")).unwrap(), "in\n");
}

#[test]
fn g1_9_shadow_store_is_private() {
    use std::os::unix::fs::PermissionsExt;
    let (dir, root) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    TEST_ROOT.with(|r| *r.borrow_mut() = Some(root.path().to_path_buf()));
    fs::write(dir.path().join("a.txt"), "a\n").unwrap();
    capture(sr().as_deref(), dir.path(), R1).unwrap().unwrap();
    let store = root.path().join("checkpoints");
    let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&store), 0o700);
    let shadow = fs::read_dir(&store)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    assert_eq!(mode(&shadow), 0o700);
}
