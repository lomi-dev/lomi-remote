//! Workspace logos shown to remote devices (remote-pairing/10-ikony-obszarow.md): the image the
//! desktop picked (kept in the profile), else the project's favicon, else the GitHub owner of
//! `origin`. The automatic result is cached per workspace.
use lomi_remote_protocol::rpc::{GithubOwner, LogoMime, LogoSha256};
use lomi_remote_protocol::tunnel::DirectoryLogo;
use lomi_remote_protocol::{LogoBytes, WORKSPACE_LOGO_BYTES, WorkspaceId};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Moves when a picked image changes, so the directory is rebuilt at the next tick.
pub(super) static REVISION: AtomicU64 = AtomicU64::new(0);
const AUTO_TTL: Duration = Duration::from_secs(60);
const FAVICON_DIRS: [&str; 7] = ["", "public", "static", "assets", "app", "src/app", "src"];
const FAVICON_NAMES: [(&str, LogoMime); 3] = [
    ("favicon.ico", LogoMime::Icon),
    ("favicon.png", LogoMime::Png),
    ("favicon.svg", LogoMime::Svg),
];
const GIT_CONFIG_BYTES: u64 = 64 * 1024;

pub(super) struct Image {
    pub mime: LogoMime,
    pub bytes: Vec<u8>,
    pub sha256: String,
}
impl Image {
    fn new(mime: LogoMime, bytes: Vec<u8>) -> Option<Arc<Self>> {
        if bytes.is_empty()
            || bytes.len() as u64 > WORKSPACE_LOGO_BYTES
            || !matches_mime(mime, &bytes)
        {
            return None;
        }
        let sha256 = format!("{:x}", Sha256::digest(&bytes));
        Some(Arc::new(Self {
            mime,
            bytes,
            sha256,
        }))
    }
}
#[derive(Clone)]
pub(super) enum Logo {
    Image(Arc<Image>),
    Github(GithubOwner),
}
impl Logo {
    pub(super) fn directory(&self) -> Option<DirectoryLogo> {
        Some(match self {
            Logo::Image(i) => DirectoryLogo::Image {
                sha256: LogoSha256::try_from(i.sha256.clone()).ok()?,
                mime: i.mime,
                size: LogoBytes::new(i.bytes.len() as u64).ok()?,
            },
            Logo::Github(owner) => DirectoryLogo::Github {
                owner: owner.clone(),
            },
        })
    }
}

/// When it was resolved, for which root, and what came out.
type AutoLogo = (Instant, PathBuf, Option<Logo>);

#[derive(Default)]
pub(super) struct Logos {
    /// Where picked images live; `None` keeps them in memory only (tests, no profile).
    dir: Option<PathBuf>,
    picked: Mutex<HashMap<WorkspaceId, Option<Arc<Image>>>>,
    auto: Mutex<HashMap<WorkspaceId, AutoLogo>>,
}
fn ext(mime: LogoMime) -> &'static str {
    match mime {
        LogoMime::Png => "png",
        LogoMime::Jpeg => "jpg",
        LogoMime::Webp => "webp",
        LogoMime::Svg => "svg",
        LogoMime::Icon => "ico",
    }
}
const MIMES: [LogoMime; 5] = [
    LogoMime::Png,
    LogoMime::Jpeg,
    LogoMime::Webp,
    LogoMime::Svg,
    LogoMime::Icon,
];
fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Logos {
    pub(super) fn at(dir: PathBuf) -> Self {
        Self {
            dir: Some(dir),
            ..Self::default()
        }
    }

    fn file(&self, id: WorkspaceId, mime: LogoMime) -> Option<PathBuf> {
        Some(
            self.dir
                .as_ref()?
                .join(format!("{}.{}", String::from(id), ext(mime))),
        )
    }

    /// Sets the picked image (`Some`) or returns to the automatic logo (`None`).
    pub(super) fn set(
        &self,
        id: WorkspaceId,
        image: Option<(LogoMime, Vec<u8>)>,
    ) -> Result<(), &'static str> {
        let new = match image {
            Some((mime, bytes)) => Some(Image::new(mime, bytes).ok_or("invalid logo image")?),
            None => None,
        };
        if let Some(dir) = &self.dir {
            std::fs::create_dir_all(dir).map_err(|_| "logo storage")?;
            if let Some(image) = &new {
                use std::io::Write;
                let path = self.file(id, image.mime).ok_or("logo storage")?;
                static TMP: AtomicU64 = AtomicU64::new(0);
                let tmp = path.with_extension(format!(
                    "{}.{}.tmp",
                    std::process::id(),
                    TMP.fetch_add(1, Ordering::Relaxed)
                ));
                let mut options = std::fs::OpenOptions::new();
                options.write(true).create(true).truncate(true);
                #[cfg(unix)]
                std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
                let mut file = options.open(&tmp).map_err(|_| "logo storage")?;
                let written = file
                    .write_all(&image.bytes)
                    .and_then(|()| file.sync_all())
                    .and_then(|()| std::fs::rename(&tmp, &path));
                if written.is_err() {
                    let _ = std::fs::remove_file(&tmp);
                    return Err("logo storage");
                }
            }
            for mime in MIMES {
                if new.as_ref().is_none_or(|i| i.mime != mime)
                    && let Some(old) = self.file(id, mime)
                {
                    let _ = std::fs::remove_file(old);
                }
            }
        }
        lock(&self.picked).insert(id, new);
        REVISION.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    /// The workspace is gone: drop its picked image and cached results.
    pub(super) fn forget(&self, id: WorkspaceId) {
        for mime in MIMES {
            if let Some(path) = self.file(id, mime) {
                let _ = std::fs::remove_file(path);
            }
        }
        lock(&self.picked).remove(&id);
        lock(&self.auto).remove(&id);
    }

    fn picked(&self, id: WorkspaceId) -> Option<Arc<Image>> {
        if let Some(known) = lock(&self.picked).get(&id) {
            return known.clone();
        }
        let loaded = MIMES.into_iter().find_map(|mime| {
            let bytes = read_regular(&self.file(id, mime)?)?;
            Image::new(mime, bytes)
        });
        lock(&self.picked).insert(id, loaded.clone());
        loaded
    }

    pub(super) fn resolve(&self, id: WorkspaceId, root: &Path) -> Option<Logo> {
        if let Some(image) = self.picked(id) {
            return Some(Logo::Image(image));
        }
        if let Some((at, cached_root, logo)) = lock(&self.auto).get(&id)
            && at.elapsed() < AUTO_TTL
            && cached_root == root
        {
            return logo.clone();
        }
        let logo = favicon(root)
            .map(Logo::Image)
            .or_else(|| github_owner_of(root).map(Logo::Github));
        lock(&self.auto).insert(id, (Instant::now(), root.to_owned(), logo.clone()));
        logo
    }

    /// The bytes behind an `Image` logo, the same ones the directory announced.
    pub(super) fn image(&self, id: WorkspaceId, root: &Path) -> Option<Arc<Image>> {
        match self.resolve(id, root)? {
            Logo::Image(image) => Some(image),
            Logo::Github(_) => None,
        }
    }
}

/// The bytes of a non-empty regular file of at most `WORKSPACE_LOGO_BYTES`. A symlink, FIFO or
/// device is refused before it is opened, and the opened file must be the one that was checked.
fn read_regular(path: &Path) -> Option<Vec<u8>> {
    let before = std::fs::symlink_metadata(path).ok()?;
    if !before.is_file() {
        return None;
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(
        &mut options,
        libc::O_NOFOLLOW | libc::O_NONBLOCK,
    );
    let file = options.open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > WORKSPACE_LOGO_BYTES {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (meta.dev(), meta.ino()) != (before.dev(), before.ino()) {
            return None;
        }
    }
    let mut bytes = Vec::new();
    file.take(WORKSPACE_LOGO_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() as u64 <= WORKSPACE_LOGO_BYTES).then_some(bytes)
}

/// Whether the bytes look like the claimed type (no decoding, only the signature).
fn matches_mime(mime: LogoMime, b: &[u8]) -> bool {
    match mime {
        LogoMime::Png => b.starts_with(b"\x89PNG"),
        LogoMime::Jpeg => b.starts_with(&[0xFF, 0xD8, 0xFF]),
        LogoMime::Webp => b.len() >= 12 && &b[..4] == b"RIFF" && &b[8..12] == b"WEBP",
        LogoMime::Icon => b.starts_with(&[0, 0, 1, 0]),
        LogoMime::Svg => svg_start(b),
    }
}
/// Text that starts (after a BOM, whitespace, an XML declaration, comments or a doctype) with `<svg`.
fn svg_start(mut b: &[u8]) -> bool {
    b = b.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(b);
    loop {
        b = b.trim_ascii_start();
        let end: &[u8] = if b.starts_with(b"<?xml") {
            b"?>"
        } else if b.starts_with(b"<!--") {
            b"-->"
        } else if b.starts_with(b"<!DOCTYPE") {
            b">"
        } else {
            return b.starts_with(b"<svg");
        };
        let Some(at) = b.windows(end.len()).position(|w| w == end) else {
            return false;
        };
        b = &b[at + end.len()..];
    }
}

fn favicon(root: &Path) -> Option<Arc<Image>> {
    let root = root.canonicalize().ok()?;
    for dir in FAVICON_DIRS {
        // The directory may be a link; it must still resolve inside the workspace.
        let Ok(parent) = root.join(dir).canonicalize() else {
            continue;
        };
        if !parent.starts_with(&root) {
            continue;
        }
        for (name, mime) in FAVICON_NAMES {
            // The file itself is never a symlink (`read_regular`): a link could name any file.
            if let Some(image) = read_regular(&parent.join(name)).and_then(|b| Image::new(mime, b))
            {
                return Some(image);
            }
        }
    }
    None
}

fn github_owner_of(root: &Path) -> Option<GithubOwner> {
    let path = root.join(".git/config");
    if !std::fs::symlink_metadata(&path).ok()?.is_file() {
        return None;
    }
    let mut text = String::new();
    std::fs::File::open(path)
        .ok()?
        .take(GIT_CONFIG_BYTES)
        .read_to_string(&mut text)
        .ok()?;
    github_owner(origin_url(&text)?)
}

/// `url` of `[remote "origin"]` in a git config.
fn origin_url(config: &str) -> Option<&str> {
    let mut in_origin = false;
    for line in config.lines().map(str::trim) {
        if let Some(header) = line.strip_prefix('[') {
            let header = header.split(']').next().unwrap_or("");
            let mut words = header.split_whitespace();
            in_origin = words
                .next()
                .is_some_and(|w| w.eq_ignore_ascii_case("remote"))
                && words.next() == Some("\"origin\"")
                && words.next().is_none();
        } else if in_origin
            && let Some((key, value)) = line.split_once('=')
            && key.trim().eq_ignore_ascii_case("url")
        {
            return Some(value.trim());
        }
    }
    None
}

/// The owner of a github.com remote url:
/// `^(?:https?://(?:[^/@\s]+@)?|ssh://git@|git@)github\.com[/:]([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/[^/\s]+?(?:\.git)?/?$`
/// (case-insensitive).
pub(super) fn github_owner(url: &str) -> Option<GithubOwner> {
    let lower = url.to_ascii_lowercase(); // same byte offsets as `url`
    let mut at = if lower.starts_with("https://") || lower.starts_with("http://") {
        let rest = &url[lower.find("://")? + 3..];
        // Optional `userinfo@`: no `/`, `@` or whitespace before the `@`.
        match rest.find('@') {
            Some(i) if i > 0 && !rest[..i].contains(|c: char| c == '/' || c.is_whitespace()) => {
                url.len() - rest.len() + i + 1
            }
            _ => url.len() - rest.len(),
        }
    } else if lower.starts_with("ssh://git@") {
        "ssh://git@".len()
    } else if lower.starts_with("git@") {
        "git@".len()
    } else {
        return None;
    };
    if !lower[at..].starts_with("github.com") {
        return None;
    }
    at += "github.com".len();
    if !matches!(url.as_bytes().get(at), Some(b'/' | b':')) {
        return None;
    }
    at += 1;
    let rest = &url[at..];
    let (owner, repo) = rest.split_once('/')?;
    let repo = repo.strip_suffix('/').unwrap_or(repo);
    if repo.is_empty() || repo.contains(|c: char| c == '/' || c.is_whitespace()) {
        return None;
    }
    GithubOwner::try_from(owner.to_owned()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    const PNG: &[u8] = b"\x89PNG-data";
    const WEBP: &[u8] = b"RIFF\0\0\0\0WEBPdata";
    fn padded(head: &[u8], len: usize) -> Vec<u8> {
        let mut v = head.to_vec();
        v.resize(len, 0);
        v
    }

    fn id() -> WorkspaceId {
        WorkspaceId::try_from("11111111-1111-4111-8111-111111111111".to_owned()).unwrap()
    }
    fn dir(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("lomi-logo-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }
    fn owner(url: &str) -> Option<String> {
        github_owner(url).map(|o| o.as_str().to_owned())
    }

    #[test]
    fn github_owner_follows_the_desktop_rules() {
        for (url, expected) in [
            ("https://github.com/acme/app.git", Some("acme")),
            ("https://github.com/acme/app/", Some("acme")),
            ("HTTPS://GitHub.com/Acme/app", Some("Acme")),
            ("http://github.com/acme/app", Some("acme")),
            ("https://user:tok@github.com/acme/app.git", Some("acme")),
            ("ssh://git@github.com/acme/app.git", Some("acme")),
            ("ssh://git@github.com:acme/app", Some("acme")),
            ("git@github.com:a-b/app.git", Some("a-b")),
            ("https://github.com/acme", None),
            ("https://github.com/acme/app/extra", None),
            ("https://github.com/-acme/app", None),
            ("https://gitlab.com/acme/app", None),
            ("https://github.com.evil.com/acme/app", None),
            ("https://github.com/acme/ap p", None),
            ("ssh://other@github.com/acme/app", None),
            ("git@github.com/acme/", None),
        ] {
            assert_eq!(owner(url).as_deref(), expected, "{url}");
        }
        assert!(owner(&format!("https://github.com/{}/r", "a".repeat(39))).is_some());
        assert!(owner(&format!("https://github.com/{}/r", "a".repeat(40))).is_none());
    }

    #[test]
    fn origin_is_read_from_git_config() {
        let config = "[core]\n\turl = https://github.com/no/core\n[remote \"upstream\"]\n\turl = https://github.com/no/up\n[REMOTE \"origin\"]\n\tfetch = +refs/*\n\tURL = git@github.com:acme/app.git\n";
        assert_eq!(origin_url(config), Some("git@github.com:acme/app.git"));
        assert_eq!(origin_url("[remote \"upstream\"]\nurl = x\n"), None);
        let root = dir("git");
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::write(root.join(".git/config"), config).unwrap();
        assert_eq!(github_owner_of(&root).unwrap().as_str(), "acme");
    }

    #[test]
    fn favicon_is_found_in_known_dirs_and_capped() {
        let root = dir("favicon");
        fs::create_dir_all(root.join("public")).unwrap();
        fs::write(root.join("public/favicon.png"), PNG).unwrap();
        let logo = Logos::default().resolve(id(), &root).unwrap();
        let Logo::Image(image) = logo else { panic!() };
        assert_eq!(
            (image.mime, image.bytes.as_slice()),
            (LogoMime::Png, &PNG[..])
        );
        assert_eq!(image.sha256, format!("{:x}", Sha256::digest(PNG)));
        // The root's own favicon wins over `public/`; too large files are skipped.
        let ico = [0, 0, 1, 0];
        fs::write(
            root.join("favicon.ico"),
            padded(&ico, WORKSPACE_LOGO_BYTES as usize + 1),
        )
        .unwrap();
        assert_eq!(favicon(&root).unwrap().mime, LogoMime::Png);
        fs::write(
            root.join("favicon.ico"),
            padded(&ico, WORKSPACE_LOGO_BYTES as usize),
        )
        .unwrap();
        assert_eq!(favicon(&root).unwrap().mime, LogoMime::Icon);
    }

    #[cfg(unix)]
    #[test]
    fn any_symlink_favicon_is_ignored() {
        let outside = dir("outside");
        fs::write(outside.join("secret.png"), PNG).unwrap();
        let root = dir("escape");
        std::os::unix::fs::symlink(outside.join("secret.png"), root.join("favicon.png")).unwrap();
        assert!(favicon(&root).is_none());
        // Not even a link that stays inside the workspace (`favicon.png -> .env`).
        fs::write(root.join("real.svg"), b"<svg/>").unwrap();
        std::os::unix::fs::symlink(root.join("real.svg"), root.join("favicon.svg")).unwrap();
        assert!(favicon(&root).is_none());
        // A directory that is a link out of the root is ignored; one that stays inside is read.
        fs::write(outside.join("favicon.png"), PNG).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("public")).unwrap();
        assert!(favicon(&root).is_none());
        fs::create_dir(root.join("real-static")).unwrap();
        fs::write(root.join("real-static/favicon.png"), PNG).unwrap();
        std::os::unix::fs::symlink(root.join("real-static"), root.join("static")).unwrap();
        assert!(favicon(&root).is_some());
    }

    #[cfg(unix)]
    #[test]
    fn a_fifo_favicon_does_not_block() {
        let root = dir("fifo");
        let path = std::ffi::CString::new(root.join("favicon.png").to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
        assert!(favicon(&root).is_none());
    }

    #[test]
    fn content_must_match_the_mime() {
        let root = dir("mime");
        fs::write(root.join("favicon.png"), b"<svg/>").unwrap();
        assert!(favicon(&root).is_none());
        fs::write(root.join("favicon.png"), PNG).unwrap();
        assert!(favicon(&root).is_some());
        let svg = |t: &str| svg_start(t.as_bytes());
        assert!(svg(
            "\u{feff} <?xml version=\"1.0\"?>\n<!-- c -->\n<svg xmlns=\"x\"/>"
        ));
        assert!(svg("<svg/>"));
        assert!(!svg("<?xml version=\"1.0\"?><html/>"));
        assert!(!svg("<?xml"));
        assert!(!svg("not svg"));
        let logos = Logos::default();
        assert!(
            logos
                .set(id(), Some((LogoMime::Jpeg, PNG.to_vec())))
                .is_err()
        );
        assert!(
            logos
                .set(id(), Some((LogoMime::Webp, b"RIFF\0\0\0\0WAVE".to_vec())))
                .is_err()
        );
        assert!(
            logos
                .set(id(), Some((LogoMime::Icon, vec![0, 0, 1, 0, 1])))
                .is_ok()
        );
    }

    #[test]
    fn picked_image_wins_survives_restart_and_clears() {
        let root = dir("picked-root");
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::write(
            root.join(".git/config"),
            "[remote \"origin\"]\nurl = git@github.com:acme/app\n",
        )
        .unwrap();
        let store = dir("picked-store");
        let logos = Logos::at(store.clone());
        assert!(matches!(logos.resolve(id(), &root), Some(Logo::Github(_))));
        logos
            .set(id(), Some((LogoMime::Webp, WEBP.to_vec())))
            .unwrap();
        let image = logos.image(id(), &root).unwrap();
        assert_eq!(
            (image.mime, image.bytes.as_slice()),
            (LogoMime::Webp, &WEBP[..])
        );
        // A new process reads it back from the profile.
        let again = Logos::at(store.clone());
        assert_eq!(again.image(id(), &root).unwrap().sha256, image.sha256);
        // Replacing with another type leaves one file; invalid images are refused.
        logos
            .set(id(), Some((LogoMime::Png, PNG.to_vec())))
            .unwrap();
        assert_eq!(fs::read_dir(&store).unwrap().count(), 1);
        assert!(logos.set(id(), Some((LogoMime::Png, Vec::new()))).is_err());
        let big = vec![0; WORKSPACE_LOGO_BYTES as usize + 1];
        assert!(logos.set(id(), Some((LogoMime::Png, big))).is_err());
        // A removed workspace loses its stored image and cached results.
        logos.forget(id());
        assert_eq!(fs::read_dir(&store).unwrap().count(), 0);
        assert!(matches!(logos.resolve(id(), &root), Some(Logo::Github(_))));
        logos
            .set(id(), Some((LogoMime::Png, PNG.to_vec())))
            .unwrap();
        logos.set(id(), None).unwrap();
        assert!(matches!(logos.resolve(id(), &root), Some(Logo::Github(_))));
        assert_eq!(fs::read_dir(&store).unwrap().count(), 0);
        assert!(
            Logos::at(store)
                .resolve(id(), &root)
                .is_some_and(|l| matches!(l, Logo::Github(_)))
        );
    }
}
