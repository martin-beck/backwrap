// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Read-only qualification of two trusted, stable filesystem trees.
//!
//! This compares mounted directory trees, not image formats or exporter output.
//! The caller must prevent all modifications, mount and path changes until the
//! comparison ends. Path-based traversal and metadata checks are not a security
//! boundary. Symlink reads can update atime; use disposable local filesystems.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// Resource ceilings for untrusted sizes in otherwise trusted test trees.
#[derive(Clone, Copy)]
pub struct Limits {
    pub entries: usize,
    pub depth: usize,
    pub bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            entries: 100_000,
            depth: 128,
            bytes: 1024 * 1024 * 1024,
        }
    }
}

/// A difference or an explicitly unverified feature at a relative path.
#[derive(Debug, PartialEq, Eq)]
pub struct Finding {
    pub path: PathBuf,
    pub feature: &'static str,
    pub unsupported: bool,
}

/// A report with unsupported findings is not a successful qualification.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub findings: Vec<Finding>,
}

/// A mismatch takes precedence over incomplete evidence; neither is a match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Match,
    Mismatch,
    Incomplete,
}

impl Report {
    /// Classify the observed findings without treating unverified data as equal.
    pub fn verdict(&self) -> Verdict {
        if self.findings.iter().any(|finding| !finding.unsupported) {
            Verdict::Mismatch
        } else if self.findings.is_empty() {
            Verdict::Match
        } else {
            Verdict::Incomplete
        }
    }

    pub fn is_match(&self) -> bool {
        self.verdict() == Verdict::Match
    }

    fn add(&mut self, path: &Path, feature: &'static str, unsupported: bool) {
        self.findings.push(Finding {
            path: path.to_owned(),
            feature,
            unsupported,
        });
    }
}

/// Compare all supported entries. An error is never a successful qualification.
///
/// Both roots must be caller-protected local directories on stable, quiescent
/// filesystems with stable ancestor paths and no nested mounts. Regular files
/// and directories are opened
/// with `O_NOATIME`; lack of permission is an error. Unsupported xattrs or sparse
/// extent queries are findings, not matches. Special entries are unsupported and
/// never opened. This does not inspect ACL semantics, devices, mount identity,
/// security policy, deletion history or concurrent mutations.
pub fn compare(source: &Path, candidate: &Path, limits: Limits) -> io::Result<Report> {
    if limits.depth > 128 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "depth limit exceeds 128",
        ));
    }
    for root in [source, candidate] {
        if !fs::symlink_metadata(root)?.file_type().is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "comparison roots must be directories",
            ));
        }
    }
    let mut state = Comparator {
        limits,
        entries: 0,
        bytes: 0,
        links_left: BTreeMap::new(),
        links_right: BTreeMap::new(),
        report: Report::default(),
    };
    state.visit(source, candidate, Path::new(""), 0)?;
    Ok(state.report)
}

/// Compare two already-open directory roots without crossing mountpoints.
///
/// # Safety
/// The caller must prevent all tree, mount and descriptor changes for the
/// duration of comparison and exclude writable aliases. Symlinks and special
/// objects are reported as unsupported, never as complete matches.
pub unsafe fn compare_open_roots(
    source: &File,
    candidate: &File,
    limits: Limits,
) -> io::Result<Report> {
    if limits.depth > 128 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "depth limit exceeds 128",
        ));
    }
    if !source.metadata()?.is_dir() || !candidate.metadata()?.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "comparison roots must be directories",
        ));
    }
    let mut state = Comparator {
        limits,
        entries: 0,
        bytes: 0,
        links_left: BTreeMap::new(),
        links_right: BTreeMap::new(),
        report: Report::default(),
    };
    state.visit_open_directories(source, candidate, Path::new(""), 0)?;
    Ok(state.report)
}

/// Open a descendant below a retained root without following links or crossing
/// mountpoints, including bind mounts. This only opens directories and is not a
/// complete tree comparator. Kernel `openat2` support is required.
pub fn open_directory_beneath(root: &File, path: &Path) -> io::Result<File> {
    if path.as_os_str().is_empty() || path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "relative nonempty path required",
        ));
    }
    let fd = rustix::fs::openat2(
        root,
        path,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NOATIME
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
        rustix::fs::ResolveFlags::BENEATH
            | rustix::fs::ResolveFlags::NO_SYMLINKS
            | rustix::fs::ResolveFlags::NO_XDEV,
    )
    .map_err(io::Error::from)?;
    Ok(File::from(fd))
}

/// Open a regular file beneath a retained root without following links or
/// crossing mountpoints. A non-regular final object is rejected without opening
/// it for reading, including FIFOs and device nodes.
///
/// # Safety
/// The caller must keep the tree and its mounts stable between inspection and
/// opening. This primitive does not authorize comparison or publication.
pub unsafe fn open_regular_beneath(root: &File, path: &Path) -> io::Result<File> {
    if path.as_os_str().is_empty() || path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "relative nonempty path required",
        ));
    }
    let inspect = rustix::fs::openat2(
        root,
        path,
        rustix::fs::OFlags::PATH | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
        rustix::fs::ResolveFlags::BENEATH
            | rustix::fs::ResolveFlags::NO_SYMLINKS
            | rustix::fs::ResolveFlags::NO_XDEV,
    )
    .map_err(io::Error::from)?;
    let inspect = File::from(inspect);
    let before = inspect.metadata()?;
    if !before.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "regular file required",
        ));
    }
    let opened = rustix::fs::openat2(
        root,
        path,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NOATIME
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
        rustix::fs::ResolveFlags::BENEATH
            | rustix::fs::ResolveFlags::NO_SYMLINKS
            | rustix::fs::ResolveFlags::NO_XDEV,
    )
    .map_err(io::Error::from)?;
    let opened = File::from(opened);
    let after = opened.metadata()?;
    if !after.is_file() || before.dev() != after.dev() || before.ino() != after.ino() {
        return Err(io::Error::other("file changed during opening"));
    }
    Ok(opened)
}

fn inspect_entry(root: &File, path: &Path) -> io::Result<File> {
    let fd = rustix::fs::openat2(
        root,
        path,
        rustix::fs::OFlags::PATH | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
        rustix::fs::ResolveFlags::BENEATH
            | rustix::fs::ResolveFlags::NO_SYMLINKS
            | rustix::fs::ResolveFlags::NO_XDEV,
    )
    .map_err(io::Error::from)?;
    Ok(File::from(fd))
}

type Inode = (u64, u64);
struct Comparator {
    limits: Limits,
    entries: usize,
    bytes: u64,
    links_left: BTreeMap<Inode, Inode>,
    links_right: BTreeMap<Inode, Inode>,
    report: Report,
}

impl Comparator {
    fn visit_open_directories(
        &mut self,
        left: &File,
        right: &File,
        rel: &Path,
        depth: usize,
    ) -> io::Result<()> {
        self.charge_entry(depth)?;
        let a = left.metadata()?;
        let b = right.metadata()?;
        if !a.is_dir() || !b.is_dir() {
            return Err(io::Error::other("directory descriptor required"));
        }
        self.compare_metadata(&a, &b, rel);
        self.xattrs(left, right, rel)?;
        let lnames = names(left, self.limits.entries)?;
        let rnames = names(right, self.limits.entries)?;
        for name in lnames.union(&rnames) {
            let path = rel.join(name);
            if !lnames.contains(name) || !rnames.contains(name) {
                self.charge_entry(depth + 1)?;
                self.report.add(&path, "entry", false);
                continue;
            }
            let name = Path::new(name);
            let a = inspect_entry(left, name)?;
            let b = inspect_entry(right, name)?;
            let ma = a.metadata()?;
            let mb = b.metadata()?;
            let ta = ma.file_type();
            let tb = mb.file_type();
            if (ta.is_file(), ta.is_dir(), ta.is_symlink())
                != (tb.is_file(), tb.is_dir(), tb.is_symlink())
            {
                self.charge_entry(depth + 1)?;
                self.report.add(&path, "type", false);
            } else if ta.is_dir() {
                let l = open_directory_beneath(left, name)?;
                let r = open_directory_beneath(right, name)?;
                self.visit_open_directories(&l, &r, &path, depth + 1)?;
            } else if ta.is_file() {
                self.charge_entry(depth + 1)?;
                // SAFETY: this comparator requires caller-protected stable trees and mounts.
                let l = unsafe { open_regular_beneath(left, name) }?;
                // SAFETY: this comparator requires caller-protected stable trees and mounts.
                let r = unsafe { open_regular_beneath(right, name) }?;
                let lm = l.metadata()?;
                let rm = r.metadata()?;
                self.compare_metadata(&lm, &rm, &path);
                self.compare_open_files(l, r, &path, &lm, &rm)?;
            } else {
                self.charge_entry(depth + 1)?;
                self.report.add(
                    &path,
                    if ta.is_symlink() {
                        "symlink"
                    } else {
                        "special-file"
                    },
                    true,
                );
            }
        }
        Ok(())
    }

    fn compare_metadata(&mut self, a: &Metadata, b: &Metadata, rel: &Path) {
        if a.mode() & 0o7777 != b.mode() & 0o7777 {
            self.report.add(rel, "mode", false);
        }
        if (a.uid(), a.gid()) != (b.uid(), b.gid()) {
            self.report.add(rel, "ownership", false);
        }
        if (a.mtime(), a.mtime_nsec()) != (b.mtime(), b.mtime_nsec()) {
            self.report.add(rel, "mtime", false);
        }
    }

    fn charge_entry(&mut self, depth: usize) -> io::Result<()> {
        self.entries = self
            .entries
            .checked_add(1)
            .ok_or_else(|| io::Error::other("entry count overflow"))?;
        if self.entries > self.limits.entries || depth > self.limits.depth {
            return Err(io::Error::other("comparison entry or depth limit exceeded"));
        }
        Ok(())
    }

    fn visit(&mut self, left: &Path, right: &Path, rel: &Path, depth: usize) -> io::Result<()> {
        self.charge_entry(depth)?;
        let a = fs::symlink_metadata(left)?;
        let b = fs::symlink_metadata(right)?;
        let kind_a = a.file_type();
        let kind_b = b.file_type();
        if (kind_a.is_file(), kind_a.is_dir(), kind_a.is_symlink())
            != (kind_b.is_file(), kind_b.is_dir(), kind_b.is_symlink())
        {
            self.report.add(rel, "type", false);
            return Ok(());
        }
        if !(kind_a.is_file() || kind_a.is_dir() || kind_a.is_symlink()) {
            self.report.add(rel, "special-file", true);
            return Ok(());
        }
        if a.mode() & 0o7777 != b.mode() & 0o7777 {
            self.report.add(rel, "mode", false);
        }
        if (a.uid(), a.gid()) != (b.uid(), b.gid()) {
            self.report.add(rel, "ownership", false);
        }
        if (a.mtime(), a.mtime_nsec()) != (b.mtime(), b.mtime_nsec()) {
            self.report.add(rel, "mtime", false);
        }
        if kind_a.is_symlink() {
            if fs::read_link(left)? != fs::read_link(right)? {
                self.report.add(rel, "symlink-target", false);
            }
            if let (Some(a), Some(b)) = (symlink_xattrs(left)?, symlink_xattrs(right)?) {
                if a != b {
                    self.report.add(rel, "symlink-xattrs", false);
                }
            }
            // Namespace visibility is privilege- and policy-dependent.
            self.report.add(rel, "symlink-xattrs", true);
        } else if kind_a.is_dir() {
            let l = open_noatime(left, true)?;
            let r = open_noatime(right, true)?;
            self.xattrs(&l, &r, rel)?;
            let lnames = names(&l, self.limits.entries)?;
            let rnames = names(&r, self.limits.entries)?;
            for name in lnames.union(&rnames) {
                let path = rel.join(name);
                if !lnames.contains(name) || !rnames.contains(name) {
                    self.charge_entry(depth + 1)?;
                    self.report.add(&path, "entry", false);
                    continue;
                }
                self.visit(&left.join(name), &right.join(name), &path, depth + 1)?;
            }
        } else {
            self.compare_file(left, right, rel, &a, &b)?;
        }
        Ok(())
    }

    fn compare_file(
        &mut self,
        left: &Path,
        right: &Path,
        rel: &Path,
        a: &Metadata,
        b: &Metadata,
    ) -> io::Result<()> {
        let l = open_noatime(left, false)?;
        let r = open_noatime(right, false)?;
        self.compare_open_files(l, r, rel, a, b)
    }

    fn compare_open_files(
        &mut self,
        mut l: File,
        mut r: File,
        rel: &Path,
        a: &Metadata,
        b: &Metadata,
    ) -> io::Result<()> {
        let ai = (a.dev(), a.ino());
        let bi = (b.dev(), b.ino());
        let left_changed = self.links_left.insert(ai, bi).is_some_and(|old| old != bi);
        let right_changed = self.links_right.insert(bi, ai).is_some_and(|old| old != ai);
        if left_changed || right_changed {
            self.report.add(rel, "hard-links", false);
        }
        self.xattrs(&l, &r, rel)?;
        if a.len() != b.len() {
            self.report.add(rel, "content", false);
            return Ok(());
        }
        self.bytes = self
            .bytes
            .checked_add(a.len())
            .ok_or_else(|| io::Error::other("byte count overflow"))?;
        if self.bytes > self.limits.bytes {
            return Err(io::Error::other("comparison byte limit exceeded"));
        }
        let mut lb = [0; 8192];
        let mut rb = [0; 8192];
        loop {
            let n = l.read(&mut lb)?;
            r.read_exact(&mut rb[..n])?;
            if lb[..n] != rb[..n] {
                self.report.add(rel, "content", false);
                break;
            }
            if n == 0 {
                break;
            }
        }
        match (extents(&l, a.len()), extents(&r, b.len())) {
            (Ok(Some(x)), Ok(Some(y))) if x != y => self.report.add(rel, "sparse-layout", false),
            (Ok(Some(_)), Ok(Some(_))) => {}
            (Ok(_), Ok(_)) => self.report.add(rel, "sparse-layout", true),
            (Err(e), _) | (_, Err(e)) => return Err(e),
        }
        Ok(())
    }

    fn xattrs(&mut self, left: &File, right: &File, rel: &Path) -> io::Result<()> {
        match (xattrs(left)?, xattrs(right)?) {
            (Some(a), Some(b)) if a != b => self.report.add(rel, "xattrs", false),
            (Some(_), Some(_)) => {}
            _ => self.report.add(rel, "xattrs", true),
        }
        Ok(())
    }
}

fn symlink_xattrs(path: &Path) -> io::Result<Option<BTreeMap<Vec<u8>, Vec<u8>>>> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: path is a NUL-terminated pathname; a null buffer requests size only.
    let count = unsafe { libc::llistxattr(path.as_ptr(), std::ptr::null_mut(), 0) };
    if count < 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::EOPNOTSUPP) {
            return Ok(None);
        }
        return Err(error);
    }
    if count > 1024 * 1024 {
        return Err(io::Error::other("xattr list limit exceeded"));
    }
    let mut names = vec![0_u8; count as usize];
    // SAFETY: names is writable for its supplied length.
    let got = unsafe { libc::llistxattr(path.as_ptr(), names.as_mut_ptr().cast(), names.len()) };
    if got < 0 {
        return Err(io::Error::last_os_error());
    }
    names.truncate(got as usize);
    if !names.is_empty() && names.last() != Some(&0) {
        return Err(io::Error::other("unterminated xattr list"));
    }
    let mut values = BTreeMap::new();
    let mut total = names.len();
    for name in names.split(|b| *b == 0).filter(|n| !n.is_empty()) {
        let name = std::ffi::CString::new(name)?;
        // SAFETY: path and name are valid C strings; null value requests size.
        let len = unsafe { libc::lgetxattr(path.as_ptr(), name.as_ptr(), std::ptr::null_mut(), 0) };
        if len < 0 {
            return Err(io::Error::last_os_error());
        }
        if len > 1024 * 1024 {
            return Err(io::Error::other("xattr value limit exceeded"));
        }
        total = total
            .checked_add(len as usize)
            .ok_or_else(|| io::Error::other("xattr size overflow"))?;
        if total > 4 * 1024 * 1024 {
            return Err(io::Error::other("aggregate xattr limit exceeded"));
        }
        let mut value = vec![0_u8; len as usize];
        // SAFETY: value is writable for its supplied length.
        let got = unsafe {
            libc::lgetxattr(
                path.as_ptr(),
                name.as_ptr(),
                value.as_mut_ptr().cast(),
                value.len(),
            )
        };
        if got < 0 {
            return Err(io::Error::last_os_error());
        }
        value.truncate(got as usize);
        values.insert(name.as_bytes().to_vec(), value);
    }
    Ok(Some(values))
}

fn open_noatime(path: &Path, directory: bool) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(
            libc::O_NOFOLLOW
                | libc::O_NOATIME
                | libc::O_CLOEXEC
                | if directory { libc::O_DIRECTORY } else { 0 },
        )
        .open(path)
}

fn names(directory: &File, limit: usize) -> io::Result<BTreeSet<std::ffi::OsString>> {
    use std::os::unix::ffi::OsStringExt;
    let mut result = BTreeSet::new();
    for entry in rustix::fs::Dir::read_from(directory)? {
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        result.insert(std::ffi::OsString::from_vec(name.to_vec()));
        if result.len() > limit {
            return Err(io::Error::other("directory entry limit exceeded"));
        }
    }
    Ok(result)
}

fn extents(file: &File, len: u64) -> io::Result<Option<Vec<(u64, u64)>>> {
    use std::os::fd::AsRawFd;
    walk_extents(len, |pos, whence| {
        // SAFETY: lseek does not retain the descriptor or the supplied offset.
        let result = unsafe { libc::lseek(file.as_raw_fd(), pos as libc::off_t, whence) };
        if result < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(result as u64)
        }
    })
}

fn walk_extents(
    len: u64,
    mut seek: impl FnMut(u64, libc::c_int) -> io::Result<u64>,
) -> io::Result<Option<Vec<(u64, u64)>>> {
    if len > i64::MAX as u64 {
        return Err(io::Error::other("file exceeds seek range"));
    }
    let mut result = Vec::new();
    let mut pos = 0;
    while pos < len {
        let data = match seek(pos, libc::SEEK_DATA) {
            Ok(data) => data,
            Err(e) => {
                if e.raw_os_error() == Some(libc::ENXIO) {
                    break;
                }
                if matches!(
                    e.raw_os_error(),
                    Some(libc::EINVAL) | Some(libc::EOPNOTSUPP)
                ) {
                    return Ok(None);
                }
                return Err(e);
            }
        };
        if data < pos || data >= len {
            return Err(io::Error::other("invalid sparse extent"));
        }
        let hole = match seek(data, libc::SEEK_HOLE) {
            Ok(hole) => hole,
            Err(e) => {
                if matches!(
                    e.raw_os_error(),
                    Some(libc::EINVAL) | Some(libc::EOPNOTSUPP)
                ) {
                    return Ok(None);
                }
                return Err(e);
            }
        };
        if hole <= data {
            return Err(io::Error::other("invalid sparse extent"));
        }
        let end = hole.min(len);
        result.push((data, end));
        if result.len() > 100_000 {
            return Err(io::Error::other("sparse extent limit exceeded"));
        }
        pos = end;
    }
    Ok(Some(result))
}

fn xattrs(file: &File) -> io::Result<Option<BTreeMap<Vec<u8>, Vec<u8>>>> {
    use std::os::fd::AsRawFd;
    let fd = file.as_raw_fd();
    let n = unsafe { libc::flistxattr(fd, std::ptr::null_mut(), 0) };
    if n < 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::EOPNOTSUPP) {
            return Ok(None);
        }
        return Err(e);
    }
    if n > 1024 * 1024 {
        return Err(io::Error::other("xattr list limit exceeded"));
    }
    let mut names = vec![0_u8; n as usize];
    let got = unsafe { libc::flistxattr(fd, names.as_mut_ptr().cast(), names.len()) };
    if got < 0 {
        return Err(io::Error::last_os_error());
    }
    names.truncate(got as usize);
    let mut values = BTreeMap::new();
    let mut total = names.len();
    for name in names.split(|b| *b == 0).filter(|n| !n.is_empty()) {
        let c = std::ffi::CString::new(name)?;
        let len = unsafe { libc::fgetxattr(fd, c.as_ptr(), std::ptr::null_mut(), 0) };
        if len < 0 {
            return Err(io::Error::last_os_error());
        }
        if len > 1024 * 1024 {
            return Err(io::Error::other("xattr value limit exceeded"));
        }
        total = total
            .checked_add(len as usize)
            .ok_or_else(|| io::Error::other("xattr size overflow"))?;
        if total > 4 * 1024 * 1024 {
            return Err(io::Error::other("aggregate xattr limit exceeded"));
        }
        let mut value = vec![0_u8; len as usize];
        let got =
            unsafe { libc::fgetxattr(fd, c.as_ptr(), value.as_mut_ptr().cast(), value.len()) };
        if got < 0 {
            return Err(io::Error::last_os_error());
        }
        value.truncate(got as usize);
        values.insert(name.to_vec(), value);
    }
    Ok(Some(values))
}

#[cfg(test)]
mod tests {
    #[test]
    fn extent_walk_rejects_non_monotonic_and_invalid_offsets() {
        use super::walk_extents;
        use std::{collections::VecDeque, io};

        let run = |values: Vec<(i32, u64)>| {
            let mut values = VecDeque::from(values);
            let result = walk_extents(16, |_, whence| {
                let (expected, offset) = values.pop_front().unwrap();
                assert_eq!(whence, expected);
                Ok(offset)
            });
            assert!(values.is_empty());
            result
        };
        assert_eq!(
            run(vec![
                (libc::SEEK_DATA, 1),
                (libc::SEEK_HOLE, 4),
                (libc::SEEK_DATA, 8),
                (libc::SEEK_HOLE, 20)
            ])
            .unwrap(),
            Some(vec![(1, 4), (8, 16)])
        );
        for values in [
            vec![
                (libc::SEEK_DATA, 1),
                (libc::SEEK_HOLE, 4),
                (libc::SEEK_DATA, 3),
            ],
            vec![(libc::SEEK_DATA, 16)],
            vec![(libc::SEEK_DATA, 3), (libc::SEEK_HOLE, 3)],
        ] {
            assert!(run(values).is_err());
        }
        assert_eq!(
            walk_extents(8, |_, _| Err(io::Error::from_raw_os_error(libc::ENXIO))).unwrap(),
            Some(vec![])
        );
        assert_eq!(
            walk_extents(8, |_, _| Err(io::Error::from_raw_os_error(libc::EINVAL))).unwrap(),
            None
        );
        assert!(walk_extents(i64::MAX as u64 + 1, |_, _| unreachable!()).is_err());
    }

    #[test]
    fn open_root_comparison_reports_content_and_unsupported_symlinks() {
        use super::{Limits, Verdict, compare_open_roots};
        use std::{fs, fs::File, os::unix::fs::symlink};
        let parent = tempfile::tempdir().unwrap();
        let left = parent.path().join("left");
        let right = parent.path().join("right");
        fs::create_dir(&left).unwrap();
        fs::create_dir(&right).unwrap();
        fs::write(left.join("file"), b"same").unwrap();
        fs::write(right.join("file"), b"same").unwrap();
        let l = File::open(&left).unwrap();
        let r = File::open(&right).unwrap();
        symlink("file", left.join("link")).unwrap();
        symlink("file", right.join("link")).unwrap();
        // SAFETY: this test exclusively owns the stable trees.
        let report = unsafe { compare_open_roots(&l, &r, Limits::default()) }.unwrap();
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.path == std::path::Path::new("link") && f.unsupported)
        );
        assert_ne!(report.verdict(), Verdict::Match);
        fs::write(right.join("file"), b"else").unwrap();
        // SAFETY: modifications have completed and the trees are again stable.
        let report = unsafe { compare_open_roots(&l, &r, Limits::default()) }.unwrap();
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.path == std::path::Path::new("file") && f.feature == "content")
        );
        assert_eq!(report.verdict(), Verdict::Mismatch);
    }
    #[test]
    fn regular_open_rejects_nonfiles_symlinks_and_escape() {
        use super::open_regular_beneath;
        use std::{fs, fs::File, io::Read, os::unix::fs::symlink, path::Path};
        let parent = tempfile::tempdir().unwrap();
        fs::write(parent.path().join("file"), b"content").unwrap();
        fs::create_dir(parent.path().join("dir")).unwrap();
        symlink("file", parent.path().join("link")).unwrap();
        let fifo =
            std::ffi::CString::new(parent.path().join("fifo").as_os_str().as_encoded_bytes())
                .unwrap();
        // SAFETY: the temporary path is a valid, unused C pathname.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        let root = File::open(parent.path()).unwrap();
        // SAFETY: this test exclusively owns the unchanged temporary tree.
        let mut file = unsafe { open_regular_beneath(&root, Path::new("file")) }.unwrap();
        let mut contents = Vec::new();
        file.read_to_end(&mut contents).unwrap();
        assert_eq!(contents, b"content");
        for path in ["dir", "link", "fifo", "../", "/tmp", ""] {
            // SAFETY: the test exclusively owns the unchanged temporary tree.
            assert!(unsafe { open_regular_beneath(&root, Path::new(path)) }.is_err());
        }
    }
    #[test]
    fn descendant_open_rejects_escape_and_symlink() {
        use super::open_directory_beneath;
        use std::{fs, fs::File, os::unix::fs::symlink, path::Path};
        let parent = tempfile::tempdir().unwrap();
        fs::create_dir(parent.path().join("dir")).unwrap();
        symlink("dir", parent.path().join("link")).unwrap();
        let root = File::open(parent.path()).unwrap();
        assert!(open_directory_beneath(&root, Path::new("dir")).is_ok());
        assert!(open_directory_beneath(&root, Path::new("link")).is_err());
        assert!(open_directory_beneath(&root, Path::new("../")).is_err());
        assert!(open_directory_beneath(&root, Path::new("/tmp")).is_err());
        assert!(open_directory_beneath(&root, Path::new("")).is_err());
    }
    #[test]
    fn open_root_comparison_uses_retained_directories_after_rename() {
        use super::{Limits, compare_open_roots};
        use std::{fs, fs::File};
        let parent = tempfile::tempdir().unwrap();
        let left = parent.path().join("left");
        let right = parent.path().join("right");
        fs::create_dir(&left).unwrap();
        fs::create_dir(&right).unwrap();
        fs::write(left.join("file"), b"same").unwrap();
        fs::write(right.join("file"), b"same").unwrap();
        let a = File::open(&left).unwrap();
        let b = File::open(&right).unwrap();
        let before = unsafe { compare_open_roots(&a, &b, Limits::default()) }.unwrap();
        fs::rename(&right, parent.path().join("original")).unwrap();
        fs::create_dir(&right).unwrap();
        fs::write(right.join("file"), b"replacement").unwrap();
        let after = unsafe { compare_open_roots(&a, &b, Limits::default()) }.unwrap();
        assert_eq!(before, after);
        assert_ne!(
            before,
            super::compare(&left, &right, Limits::default()).unwrap()
        );
    }
    use super::*;
    use std::io::{Seek, SeekFrom, Write};
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn fixture(root: &Path) -> io::Result<()> {
        fs::create_dir(root.join("directory"))?;
        fs::write(root.join("directory/file"), b"content")?;
        fs::hard_link(root.join("directory/file"), root.join("hardlink"))?;
        let mut sparse = File::create(root.join("sparse"))?;
        sparse.seek(SeekFrom::Start(65536))?;
        sparse.write_all(b"end")?;
        symlink("directory/file", root.join("link"))?;
        Ok(())
    }

    #[test]
    fn verdict_never_promotes_incomplete_or_different_evidence_to_match() {
        let mut report = Report::default();
        assert_eq!(report.verdict(), Verdict::Match);
        assert!(report.is_match());
        report.add(Path::new("link"), "symlink-xattrs", true);
        assert_eq!(report.verdict(), Verdict::Incomplete);
        assert!(!report.is_match());
        report.add(Path::new("link"), "symlink-xattrs", false);
        assert_eq!(report.verdict(), Verdict::Mismatch);
        assert!(!report.is_match());
        report.findings.retain(|finding| !finding.unsupported);
        assert_eq!(report.verdict(), Verdict::Mismatch);
        assert!(!report.is_match());
    }

    #[test]
    fn self_comparison_reports_unchecked_symlink_xattrs() -> io::Result<()> {
        let root = tempfile::tempdir()?;
        fixture(root.path())?;
        let report = compare(root.path(), root.path(), Limits::default())?;
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.feature == "symlink-xattrs" && f.unsupported)
        );
        assert!(!report.findings.iter().any(|f| !f.unsupported));
        assert_eq!(report.verdict(), Verdict::Incomplete);
        assert!(!report.is_match());
        Ok(())
    }

    #[test]
    fn symlink_xattr_reads_do_not_follow_the_target() -> io::Result<()> {
        let root = tempfile::tempdir()?;
        let target = root.path().join("target");
        fs::write(&target, b"payload")?;
        let file = File::open(&target)?;
        use std::os::fd::AsRawFd;
        // SAFETY: the descriptor and value buffer are valid.
        if unsafe {
            libc::fsetxattr(
                file.as_raw_fd(),
                c"user.fixture".as_ptr(),
                b"value".as_ptr().cast(),
                5,
                0,
            )
        } == -1
        {
            return Err(io::Error::last_os_error());
        }
        let link = root.path().join("link");
        symlink("target", &link)?;
        let attributes =
            symlink_xattrs(&link)?.ok_or_else(|| io::Error::other("xattrs unsupported"))?;
        assert!(!attributes.contains_key(b"user.fixture".as_slice()));
        Ok(())
    }

    #[test]
    fn equal_plain_tree_passes_and_modified_content_fails() -> io::Result<()> {
        let root = tempfile::tempdir()?;
        fs::write(root.path().join("file"), b"content")?;
        let other = tempfile::tempdir()?;
        fs::write(other.path().join("file"), b"content")?;
        for path in [
            root.path(),
            other.path(),
            &root.path().join("file"),
            &other.path().join("file"),
        ] {
            let file = File::open(path)?;
            use std::os::fd::AsRawFd;
            let time = [libc::timespec {
                tv_sec: 1_600_000_000,
                tv_nsec: 123_456_789,
            }; 2];
            assert_eq!(
                unsafe { libc::futimens(file.as_raw_fd(), time.as_ptr()) },
                0
            );
        }
        let report = compare(root.path(), other.path(), Limits::default())?;
        assert!(report.findings.iter().all(|f| f.unsupported), "{report:?}");
        if report.findings.is_empty() {
            assert!(report.is_match());
        }
        fs::write(other.path().join("file"), b"changed")?;
        let report = compare(root.path(), other.path(), Limits::default())?;
        assert!(report.findings.iter().any(|f| f.feature == "content"));
        Ok(())
    }

    #[test]
    fn identifies_hardlink_mode_target_and_missing_entry() -> io::Result<()> {
        let a = tempfile::tempdir()?;
        let b = tempfile::tempdir()?;
        fixture(a.path())?;
        fixture(b.path())?;
        fs::remove_file(b.path().join("hardlink"))?;
        fs::write(b.path().join("hardlink"), b"content")?;
        fs::set_permissions(
            b.path().join("directory/file"),
            fs::Permissions::from_mode(0o600),
        )?;
        fs::remove_file(b.path().join("link"))?;
        symlink("other", b.path().join("link"))?;
        fs::remove_file(b.path().join("sparse"))?;
        let report = compare(a.path(), b.path(), Limits::default())?;
        for feature in ["hard-links", "mode", "symlink-target", "entry"] {
            assert!(
                report.findings.iter().any(|f| f.feature == feature),
                "{feature}: {report:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn limits_fail_closed_and_preserve_trees() -> io::Result<()> {
        let root = tempfile::tempdir()?;
        fixture(root.path())?;
        assert!(
            compare(
                root.path(),
                root.path(),
                Limits {
                    entries: 1,
                    ..Limits::default()
                }
            )
            .is_err()
        );
        assert!(
            compare(
                root.path(),
                root.path(),
                Limits {
                    depth: 0,
                    ..Limits::default()
                }
            )
            .is_err()
        );
        assert!(
            compare(
                root.path(),
                root.path(),
                Limits {
                    bytes: 0,
                    ..Limits::default()
                }
            )
            .is_err()
        );
        assert_eq!(fs::read(root.path().join("directory/file"))?, b"content");
        Ok(())
    }

    #[test]
    fn rejects_file_and_symlink_roots_on_both_sides() -> io::Result<()> {
        let parent = tempfile::tempdir()?;
        let directory = parent.path().join("dir");
        let file = parent.path().join("file");
        let link = parent.path().join("link");
        fs::create_dir(&directory)?;
        fs::write(&file, b"data")?;
        symlink(&directory, &link)?;
        for invalid in [&file, &link] {
            assert_eq!(
                compare(invalid, &directory, Limits::default())
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
            assert_eq!(
                compare(&directory, invalid, Limits::default())
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
        Ok(())
    }

    #[test]
    fn unmatched_entries_consume_global_budget_across_directories() -> io::Result<()> {
        let a = tempfile::tempdir()?;
        let b = tempfile::tempdir()?;
        for root in [a.path(), b.path()] {
            fs::create_dir(root.join("one"))?;
            fs::create_dir(root.join("two"))?;
        }
        fs::write(a.path().join("one/a"), "")?;
        fs::write(a.path().join("two/a"), "")?;
        fs::write(b.path().join("one/b"), "")?;
        fs::write(b.path().join("two/b"), "")?;
        assert!(
            compare(
                a.path(),
                b.path(),
                Limits {
                    entries: 6,
                    ..Limits::default()
                }
            )
            .is_err()
        );
        let report = compare(
            a.path(),
            b.path(),
            Limits {
                entries: 7,
                ..Limits::default()
            },
        )?;
        assert_eq!(
            report
                .findings
                .iter()
                .filter(|f| f.feature == "entry")
                .count(),
            4
        );
        Ok(())
    }

    #[test]
    fn reports_xattr_and_nanosecond_timestamp_differences() -> io::Result<()> {
        use std::os::fd::AsRawFd;
        let a = tempfile::tempdir()?;
        let b = tempfile::tempdir()?;
        fs::write(a.path().join("file"), b"content")?;
        fs::write(b.path().join("file"), b"content")?;
        let file = File::open(a.path().join("file"))?;
        let key = c"user.backwrap-test";
        let value = b"one";
        let result = unsafe {
            libc::fsetxattr(
                file.as_raw_fd(),
                key.as_ptr(),
                value.as_ptr().cast(),
                value.len(),
                0,
            )
        };
        if result == 0 {
            let report = compare(a.path(), b.path(), Limits::default())?;
            assert!(
                report
                    .findings
                    .iter()
                    .any(|f| f.feature == "xattrs" && !f.unsupported)
            );
        } else {
            let error = io::Error::last_os_error();
            assert!(matches!(
                error.raw_os_error(),
                Some(libc::EOPNOTSUPP) | Some(libc::EPERM)
            ));
        }
        let time = [libc::timespec {
            tv_sec: 1_600_000_000,
            tv_nsec: 123_456_789,
        }; 2];
        assert_eq!(
            unsafe { libc::futimens(file.as_raw_fd(), time.as_ptr()) },
            0
        );
        let report = compare(a.path(), b.path(), Limits::default())?;
        assert!(report.findings.iter().any(|f| f.feature == "mtime"));
        Ok(())
    }

    #[test]
    fn reports_sparse_difference_when_supported() -> io::Result<()> {
        let a = tempfile::tempdir()?;
        let b = tempfile::tempdir()?;
        let mut sparse = File::create(a.path().join("file"))?;
        sparse.set_len(65536)?;
        sparse.seek(SeekFrom::Start(65535))?;
        sparse.write_all(&[1])?;
        let mut dense = File::create(b.path().join("file"))?;
        dense.write_all(&vec![0; 65535])?;
        dense.write_all(&[1])?;
        let report = compare(a.path(), b.path(), Limits::default())?;
        assert!(report.findings.iter().any(|f| f.feature == "sparse-layout"));
        Ok(())
    }
}
