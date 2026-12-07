//! The names of the file an open refers to.
//!
//! The pathname argument of an open is one spelling of a name. The same file is reached
//! through `..`, through a path relative to the working directory or to a directory
//! descriptor, and through symbolic links, and a trigger that only reads the argument is
//! avoided by any of them. This module works out the names the way the runtime and the
//! kernel do, so the regex is tested against where an open leads.
//!
//! Nothing here issues a call: symbolic links are read through [`Links`], which the clamp
//! implements with `readlink` on behalf of the cage and the tests with a table.

/// Symbolic links followed for one open before giving up, as in the kernel.
const MAX_LINKS: usize = 40;

/// Reads symbolic links.
pub trait Links {
    /// The target of `path` if it is a symbolic link. `path` is absolute and has no
    /// symbolic link, `.` or `..` in it before its last component.
    fn target(&mut self, path: &[u8]) -> Option<Vec<u8>>;
}

fn components(path: &[u8]) -> impl DoubleEndedIterator<Item = &[u8]> {
    path.split(|&b| b == b'/').filter(|c| !c.is_empty())
}

/// Drop the last component of an absolute path. The root is its own parent.
fn pop(path: &mut Vec<u8>) {
    match path.iter().rposition(|&b| b == b'/') {
        Some(0) | None => path.truncate(1),
        Some(at) => path.truncate(at),
    }
}

fn push(path: &mut Vec<u8>, component: &[u8]) {
    if path.last() != Some(&b'/') {
        path.push(b'/');
    }
    path.extend_from_slice(component);
}

/// The absolute path the runtime makes of the argument of `open`: a relative one is put
/// after the working directory, then `.` and `..` are folded without looking at the
/// filesystem. `a/link/../b` is `a/b` here even where `link` leads elsewhere.
pub fn normalize(cwd: &[u8], path: &[u8]) -> Vec<u8> {
    let mut out = vec![b'/'];
    let relative = !path.starts_with(b"/");
    for component in components(if relative { cwd } else { &[] }).chain(components(path)) {
        match component {
            b"." => {}
            b".." => pop(&mut out),
            _ => push(&mut out, component),
        }
    }
    out
}

/// Follow `path` from the directory `start` as the kernel does and return where it leads:
/// an absolute path with no symbolic link, `.` or `..` in it.
///
/// `start` must itself be such a path. `..` is the parent of the directory reached, not of
/// the name written. The last component is not followed if `follow_last` is false, as
/// with `O_NOFOLLOW`.
///
/// Every name the walk goes through is added to `names`: the path as given, the path
/// after each link is replaced by its target, and the result. Returns `None` if there are
/// more links than the kernel would follow.
pub fn resolve(
    links: &mut impl Links,
    start: &[u8],
    path: &[u8],
    follow_last: bool,
    names: &mut Vec<Vec<u8>>,
) -> Option<Vec<u8>> {
    let mut at: Vec<u8> = if path.starts_with(b"/") {
        vec![b'/']
    } else {
        start.to_vec()
    };
    // What is left to walk, last component first.
    let mut rest: Vec<Vec<u8>> = components(path).rev().map(<[u8]>::to_vec).collect();
    let mut followed = 0;

    names.push(spelled(&at, &rest));
    while let Some(component) = rest.pop() {
        match component.as_slice() {
            b"." => continue,
            b".." => {
                pop(&mut at);
                continue;
            }
            _ => {}
        }
        let mut next = at.clone();
        push(&mut next, &component);

        let target = if rest.is_empty() && !follow_last {
            None
        } else {
            links.target(&next)
        };
        match target {
            Some(target) => {
                followed += 1;
                if followed > MAX_LINKS {
                    return None;
                }
                if target.starts_with(b"/") {
                    at = vec![b'/'];
                }
                rest.extend(components(&target).rev().map(<[u8]>::to_vec));
                names.push(spelled(&at, &rest));
            }
            None => at = next,
        }
    }
    names.push(at.clone());
    Some(at)
}

/// The path that is `rest` walked from `at`, written out.
fn spelled(at: &[u8], rest: &[Vec<u8>]) -> Vec<u8> {
    let mut out = at.to_vec();
    for component in rest.iter().rev() {
        push(&mut out, component);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    struct Table(HashMap<&'static [u8], &'static [u8]>);

    impl Links for Table {
        fn target(&mut self, path: &[u8]) -> Option<Vec<u8>> {
            self.0.get(path).map(|t| t.to_vec())
        }
    }

    fn table(links: &[(&'static str, &'static str)]) -> Table {
        Table(links.iter().map(|(l, t)| (l.as_bytes(), t.as_bytes())).collect())
    }

    fn walk(
        links: &[(&'static str, &'static str)],
        start: &str,
        path: &str,
    ) -> (Option<String>, Vec<String>) {
        let mut names = Vec::new();
        let (start, path) = (start.as_bytes(), path.as_bytes());
        let end = resolve(&mut table(links), start, path, true, &mut names);
        let text = |b: Vec<u8>| String::from_utf8(b).unwrap();
        (end.map(text), names.into_iter().map(text).collect())
    }

    #[test]
    fn normalize_follows_the_runtime() {
        let n = |cwd: &str, path: &str| {
            String::from_utf8(normalize(cwd.as_bytes(), path.as_bytes())).unwrap()
        };
        assert_eq!(n("/home", "/tmp/secret"), "/tmp/secret");
        assert_eq!(n("/home", "/tmp//a/./../secret"), "/tmp/secret");
        assert_eq!(n("/tmp/a", "../secret"), "/tmp/secret");
        assert_eq!(n("/tmp", "secret"), "/tmp/secret");
        assert_eq!(n("/", "secret/"), "/secret");
        assert_eq!(n("/tmp", "../../.."), "/");
    }

    #[test]
    fn a_plain_path_leads_to_itself() {
        let (end, names) = walk(&[], "/", "/tmp/secret");
        assert_eq!(end.as_deref(), Some("/tmp/secret"));
        assert_eq!(names, ["/tmp/secret", "/tmp/secret"]);
    }

    #[test]
    fn a_relative_path_starts_at_the_directory() {
        let (end, _) = walk(&[], "/tmp/dir", "secret");
        assert_eq!(end.as_deref(), Some("/tmp/dir/secret"));
        let (end, _) = walk(&[], "/tmp/dir/sub", "../secret");
        assert_eq!(end.as_deref(), Some("/tmp/dir/secret"));
        let (end, _) = walk(&[], "/tmp/dir", "/etc/passwd");
        assert_eq!(end.as_deref(), Some("/etc/passwd"));
    }

    #[test]
    fn links_are_followed_wherever_they_are() {
        // The file itself, an absolute target.
        let (end, names) = walk(&[("/tmp/link", "/home/secret")], "/", "/tmp/link");
        assert_eq!(end.as_deref(), Some("/home/secret"));
        assert_eq!(names, ["/tmp/link", "/home/secret", "/home/secret"]);

        // A directory on the way, a relative target.
        let (end, names) = walk(&[("/tmp/alias", "real")], "/", "/tmp/alias/secret");
        assert_eq!(end.as_deref(), Some("/tmp/real/secret"));
        assert!(names.contains(&"/tmp/alias/secret".to_string()));

        // A link to a link.
        let (end, _) = walk(&[("/a", "/b"), ("/b", "/tmp/secret")], "/", "/a");
        assert_eq!(end.as_deref(), Some("/tmp/secret"));
    }

    #[test]
    fn dot_dot_is_the_parent_of_where_the_walk_is() {
        // "/tmp/alias/.." is the parent of "/var/real", not "/tmp".
        let links = [("/tmp/alias", "/var/real")];
        let (end, _) = walk(&links, "/", "/tmp/alias/../secret");
        assert_eq!(end.as_deref(), Some("/var/secret"));
        // In a link's target as well.
        let (end, _) = walk(&[("/tmp/sub/rel", "../dir/secret")], "/", "/tmp/sub/rel");
        assert_eq!(end.as_deref(), Some("/tmp/dir/secret"));
        let (end, _) = walk(&[], "/", "/../../tmp/secret");
        assert_eq!(end.as_deref(), Some("/tmp/secret"));
    }

    #[test]
    fn the_last_component_can_be_left_alone() {
        let mut names = Vec::new();
        let links = [("/tmp/alias", "/var/real"), ("/var/real/link", "/home/secret")];
        let end = resolve(&mut table(&links), b"/", b"/tmp/alias/link", false, &mut names);
        assert_eq!(end.as_deref(), Some(&b"/var/real/link"[..]));
    }

    #[test]
    fn a_loop_ends() {
        let (end, _) = walk(&[("/a", "/b"), ("/b", "/a")], "/", "/a");
        assert_eq!(end, None);
    }
}
