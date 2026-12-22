// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Publication of a caller-verified staged image, not image creation or export.
//!
//! The caller owns every path, verification step and recovery decision. This
//! module never removes transaction data and does not authorize rollback.

use std::ffi::CString;
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// A uniquely created, incomplete image that is never deleted automatically.
pub struct StagedImage {
    file: File,
    path: PathBuf,
}

impl StagedImage {
    /// Path of the incomplete image; preserve it on failure for inspection.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The open file used to populate the image; no verification is implied.
    pub fn file_mut(&mut self) -> &mut File {
        &mut self.file
    }

    /// Sync this incomplete file before closing for independent verification.
    /// On error the caller retains this handle and path for inspection.
    pub fn sync_for_reopen(&self) -> io::Result<()> {
        self.sync_with(|file| file.sync_all())
    }

    fn sync_with(&self, sync: impl FnOnce(&File) -> io::Result<()>) -> io::Result<()> {
        sync(&self.file)
    }
}

/// A reopened read-only handle; its contents have not yet been verified.
#[derive(Debug)]
pub struct ReopenedImage {
    file: File,
}

impl ReopenedImage {
    /// Access the read-only file for a separate verification step.
    pub fn file_mut(&mut self) -> &mut File {
        &mut self.file
    }
}

/// A reopened image associated with a matching, caller-supplied tree view.
/// This association is not kernel-verified and is not publication authority.
pub struct InspectedImage {
    image: ReopenedImage,
}

/// A failed inspection retains both the image and actionable failure detail.
#[derive(Debug)]
pub enum InspectionFailure {
    /// The comparison could not be completed.
    Io {
        image: ReopenedImage,
        error: io::Error,
    },
    /// The comparison found differences or unsupported observations.
    Findings {
        image: ReopenedImage,
        report: crate::export_fidelity::Report,
    },
}

impl InspectedImage {
    /// Access the same read-only handle used during inspection.
    pub fn file_mut(&mut self) -> &mut File {
        self.image.file_mut()
    }

    /// Publish only if the staged name still identifies this inspected file.
    ///
    /// # Safety
    /// The caller must uphold `publish_verified` requirements and keep the
    /// inspected image, its view, and all ancestors protected and quiescent
    /// throughout inspection and publication. The inspection does not prove
    /// full fidelity, image-view association, or absence of writable aliases.
    pub unsafe fn publish(
        &self,
        directory: &Path,
        staged_name: &str,
        result_name: &str,
    ) -> Result<(), PublishError> {
        publish_with_identity(
            directory,
            staged_name,
            result_name,
            Some(&self.image.file),
            &mut |_| Ok(()),
        )
    }
}

/// Compare a source tree against an image view and retain the image handle.
///
/// Any comparison finding, including unsupported metadata, rejects the image.
/// Matching covers only the comparator documented features and is not proof
/// of complete filesystem fidelity or a later publication of these bytes.
///
/// # Safety
/// The caller must exclusively protect the source, candidate and staged file
/// against changes, exclude nested mounts and writable aliases, and ensure the
/// candidate is a read-only mount of the filesystem in this exact image. The
/// association is not verified by this function. The caller must also meet
/// every requirement of `export_fidelity::compare` until inspection completes.
pub unsafe fn inspect_image_view(
    image: ReopenedImage,
    source: &Path,
    candidate: &Path,
    limits: crate::export_fidelity::Limits,
) -> Result<InspectedImage, InspectionFailure> {
    let report = match crate::export_fidelity::compare(source, candidate, limits) {
        Ok(report) => report,
        Err(error) => return Err(InspectionFailure::Io { image, error }),
    };
    if !report.is_match() {
        return Err(InspectionFailure::Findings { image, report });
    }
    Ok(InspectedImage { image })
}

/// Reopen an existing staging file without following its final symlink.
///
/// # Safety
/// The caller must exclusively protect the absolute directory, its ancestors,
/// and the named file from replacement and mutation, and ensure the file is
/// disjoint from transaction state and has no writable aliases. A successful
/// reopen is not verification of image contents, ownership or quiescence.
pub unsafe fn reopen_stage(directory: &Path, name: &str) -> io::Result<ReopenedImage> {
    if !directory.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "staging directory must be absolute",
        ));
    }
    let name = component(name)?;
    let dir = rustix::fs::openat2(
        rustix::fs::CWD,
        directory,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
        rustix::fs::ResolveFlags::NO_SYMLINKS,
    )
    .map_err(io::Error::from)?;
    let name = std::ffi::OsStr::from_bytes(name.as_bytes());
    let inspected = File::from(
        rustix::fs::openat(
            &dir,
            name,
            rustix::fs::OFlags::PATH | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(io::Error::from)?,
    );
    let prior = inspected.metadata()?;
    if !prior.is_file() || prior.nlink() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "staged image must be a regular file with one link",
        ));
    }
    let file = File::from(
        rustix::fs::openat(
            &dir,
            name,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::NONBLOCK
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(io::Error::from)?,
    );
    let actual = file.metadata()?;
    if !actual.is_file()
        || actual.nlink() != 1
        || (prior.dev(), prior.ino()) != (actual.dev(), actual.ino())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "staged image changed during inspection",
        ));
    }
    Ok(ReopenedImage { file })
}

/// Create a uniquely named private staging file without replacing any entry.
///
/// The returned file is incomplete and is deliberately retained on drop.
/// Its mode is at most 0600; a restrictive umask can make it inaccessible
/// after closing, in which case verification must fail until repaired.
/// A caller must separately finish, close, reopen and verify its contents
/// before considering publication. This does not create an image filesystem.
///
/// # Safety
/// The caller must exclusively protect the absolute directory and its ancestors
/// from replacement and untrusted writes, and ensure the directory is disjoint
/// from transaction state and the source view, including bind mount aliases.
/// It must preserve ambiguous prior publications and manage abandoned staging
/// files without deleting transaction data. These obligations are not checked.
pub unsafe fn create_stage(directory: &Path) -> io::Result<StagedImage> {
    if !directory.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "staging directory must be absolute",
        ));
    }
    let dir = rustix::fs::openat2(
        rustix::fs::CWD,
        directory,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
        rustix::fs::ResolveFlags::NO_SYMLINKS,
    )
    .map_err(io::Error::from)?;
    for _ in 0..128 {
        let mut random = [0_u8; 16];
        File::open("/dev/urandom")?.read_exact(&mut random)?;
        let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
        let name = format!(".backwrap-image-{suffix}.partial");
        match rustix::fs::openat(
            &dir,
            name.as_str(),
            rustix::fs::OFlags::RDWR
                | rustix::fs::OFlags::CREATE
                | rustix::fs::OFlags::EXCL
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        ) {
            Ok(file) => {
                return Ok(StagedImage {
                    file: File::from(file),
                    path: directory.join(name),
                });
            }
            Err(error) if error == rustix::io::Errno::EXIST => continue,
            Err(error) => return Err(io::Error::from(error)),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate a unique staging name",
    ))
}

/// A publication error classified by whether the final name became visible.
#[derive(Debug)]
pub enum PublishError {
    /// The final name was not published by this call.
    BeforePublication(io::Error),
    /// The final name exists but the containing directory did not sync.
    PublishedButNotDurable(io::Error),
}

impl std::fmt::Display for PublishError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BeforePublication(error) => write!(f, "image not published: {error}"),
            Self::PublishedButNotDurable(error) => write!(
                f,
                "image published but directory sync failed; preserve and inspect before retrying: {error}"
            ),
        }
    }
}

impl std::error::Error for PublishError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(match self {
            Self::BeforePublication(error) | Self::PublishedButNotDurable(error) => error,
        })
    }
}

impl From<io::Error> for PublishError {
    fn from(error: io::Error) -> Self {
        Self::BeforePublication(error)
    }
}

/// Publish one complete staged image without replacing an existing entry.
///
/// Both names must be distinct single components within the same protected,
/// absolute directory. This syncs the staged file before renaming and the
/// directory after renaming. Before publication failures leave the staged name
/// intact. A directory-sync failure leaves the result name, not the staged name.
///
/// # Safety
/// The caller must exclusively protect the directory, its ancestors and both
/// names from replacement or mutation until the operation ends. The staged
/// image must have been independently reopened and verified after construction;
/// it must be quiescent, complete, disjoint from transaction-owned state and
/// free of other writable aliases. The caller must resolve any earlier
/// ambiguous publication before calling. None of these properties is proved
/// here, and a successful sync is not proof of hardware power-loss durability.
pub unsafe fn publish_verified(
    directory: &Path,
    staged_name: &str,
    result_name: &str,
) -> Result<(), PublishError> {
    publish_with(directory, staged_name, result_name, &mut |_| Ok(()))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    FileSync,
    Publish,
    DirectorySync,
}

fn component(name: &str) -> io::Result<CString> {
    if name.is_empty() || name == "." || name == ".." || name.as_bytes().contains(&b'/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "image name must be one path component",
        ));
    }
    CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "image name contains NUL"))
}

fn publish_with(
    directory: &Path,
    staged_name: &str,
    result_name: &str,
    inject: &mut impl FnMut(Stage) -> io::Result<()>,
) -> Result<(), PublishError> {
    publish_with_identity(directory, staged_name, result_name, None, inject)
}

fn publish_with_identity(
    directory: &Path,
    staged_name: &str,
    result_name: &str,
    expected_image: Option<&File>,
    inject: &mut impl FnMut(Stage) -> io::Result<()>,
) -> Result<(), PublishError> {
    if !directory.is_absolute() || staged_name == result_name {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "image directory must be absolute and names distinct",
        )
        .into());
    }
    let staged_name = component(staged_name)?;
    let result_name = component(result_name)?;
    let dir = rustix::fs::openat2(
        rustix::fs::CWD,
        directory,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
        rustix::fs::ResolveFlags::NO_SYMLINKS,
    )
    .map_err(io::Error::from)?;
    let staged = std::ffi::OsStr::from_bytes(staged_name.as_bytes());
    let inspected = File::from(
        rustix::fs::openat(
            &dir,
            staged,
            rustix::fs::OFlags::PATH | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(io::Error::from)?,
    );
    let prior = inspected.metadata()?;
    if !prior.is_file() || prior.nlink() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "staged image must be a regular file with one link",
        )
        .into());
    }
    let file = File::from(
        rustix::fs::openat(
            &dir,
            staged,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::NONBLOCK
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(io::Error::from)?,
    );
    let actual = file.metadata()?;
    if !actual.is_file()
        || actual.nlink() != 1
        || (prior.dev(), prior.ino()) != (actual.dev(), actual.ino())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "staged image changed during inspection",
        )
        .into());
    }
    if let Some(inspected) = expected_image {
        let expected = inspected.metadata()?;
        if !expected.is_file()
            || expected.nlink() != 1
            || (expected.dev(), expected.ino()) != (actual.dev(), actual.ino())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "staged image does not match inspected file",
            )
            .into());
        }
    }
    inject(Stage::FileSync)?;
    file.sync_all()?;
    inject(Stage::Publish)?;
    // SAFETY: both names are valid C strings and dir is a live directory fd.
    let renamed = unsafe {
        libc::renameat2(
            dir.as_raw_fd(),
            staged_name.as_ptr(),
            dir.as_raw_fd(),
            result_name.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if renamed != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let directory = File::from(dir);
    inject(Stage::DirectorySync)
        .and_then(|()| directory.sync_all())
        .map_err(PublishError::PublishedButNotDurable)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Write;
    use std::os::unix::fs::symlink;

    fn stage(dir: &Path) {
        fs::write(dir.join("stage"), b"verified image").unwrap();
    }

    #[test]
    fn unique_staging_files_remain_after_drop() {
        let dir = tempfile::tempdir().unwrap();
        let mut first = unsafe { create_stage(dir.path()) }.unwrap();
        let second = unsafe { create_stage(dir.path()) }.unwrap();
        assert_ne!(first.path(), second.path());
        assert_eq!(first.file.metadata().unwrap().mode() & 0o177, 0);
        first.file_mut().write_all(b"partial").unwrap();
        let first_path = first.path().to_owned();
        let second_path = second.path().to_owned();
        drop(first);
        drop(second);
        assert_eq!(fs::read(first_path).unwrap(), b"partial");
        assert!(second_path.exists());
    }

    #[test]
    fn staging_rejects_relative_symlink_and_missing_directory() {
        let dir = tempfile::tempdir().unwrap();
        symlink(dir.path(), dir.path().join("alias")).unwrap();
        assert!(unsafe { create_stage(Path::new(".")) }.is_err());
        assert!(unsafe { create_stage(&dir.path().join("alias")) }.is_err());
        assert!(unsafe { create_stage(&dir.path().join("missing")) }.is_err());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn finished_stage_reopens_read_only_without_claiming_verification() {
        let dir = tempfile::tempdir().unwrap();
        let mut image = unsafe { create_stage(dir.path()) }.unwrap();
        image.file_mut().write_all(b"candidate").unwrap();
        image.sync_for_reopen().unwrap();
        let path = image.path().to_owned();
        drop(image);
        let name = path.file_name().unwrap().to_str().unwrap();
        let mut reopened = unsafe { reopen_stage(dir.path(), name) }.unwrap();
        let mut bytes = Vec::new();
        reopened.file_mut().read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"candidate");
        assert!(reopened.file_mut().write_all(b"changed").is_err());
        assert_eq!(fs::read(path).unwrap(), b"candidate");
    }

    #[test]
    fn failed_sync_retains_staging_handle_and_path() {
        let dir = tempfile::tempdir().unwrap();
        let mut image = unsafe { create_stage(dir.path()) }.unwrap();
        image.file_mut().write_all(b"partial").unwrap();
        assert!(
            image
                .sync_with(|_| Err(io::Error::other("injected sync failure")))
                .is_err()
        );
        assert_eq!(fs::read(image.path()).unwrap(), b"partial");
        image.file_mut().write_all(b" retained").unwrap();
        assert_eq!(fs::read(image.path()).unwrap(), b"partial retained");
    }

    #[test]
    fn reopen_rejects_invalid_entries_without_modifying_them() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("target"), b"keep").unwrap();
        symlink("target", dir.path().join("link")).unwrap();
        fs::hard_link(dir.path().join("target"), dir.path().join("hardlink")).unwrap();
        fs::create_dir(dir.path().join("directory")).unwrap();
        for name in [
            "",
            ".",
            "..",
            "a/b",
            "link",
            "hardlink",
            "directory",
            "missing",
        ] {
            assert!(unsafe { reopen_stage(dir.path(), name) }.is_err());
        }
        assert!(unsafe { reopen_stage(Path::new("."), "target") }.is_err());
        assert_eq!(fs::read(dir.path().join("target")).unwrap(), b"keep");
    }

    #[test]
    fn image_inspection_rejects_mismatch_and_unsupported() {
        let left = tempfile::tempdir().unwrap();
        let right = tempfile::tempdir().unwrap();
        let stage_dir = tempfile::tempdir().unwrap();
        let image = unsafe { create_stage(stage_dir.path()) }.unwrap();
        let path = image.path().to_owned();
        drop(image);
        let name = path.file_name().unwrap().to_str().unwrap();
        fs::write(left.path().join("file"), b"left").unwrap();
        fs::write(right.path().join("file"), b"right").unwrap();
        let image = unsafe { reopen_stage(stage_dir.path(), name) }.unwrap();
        match unsafe {
            inspect_image_view(
                image,
                left.path(),
                right.path(),
                crate::export_fidelity::Limits::default(),
            )
        } {
            Err(InspectionFailure::Findings { image, report }) => {
                assert!(report.findings.iter().any(
                    |finding| finding.path == Path::new("file") && finding.feature == "content"
                ));
                assert!(image.file.metadata().unwrap().is_file());
            }
            _ => panic!("expected retained image and mismatch findings"),
        }
        symlink("file", left.path().join("link")).unwrap();
        symlink("file", right.path().join("link")).unwrap();
        let image = unsafe { reopen_stage(stage_dir.path(), name) }.unwrap();
        match unsafe {
            inspect_image_view(
                image,
                left.path(),
                right.path(),
                crate::export_fidelity::Limits::default(),
            )
        } {
            Err(InspectionFailure::Findings { image, report }) => {
                assert!(
                    report
                        .findings
                        .iter()
                        .any(|finding| finding.path == Path::new("link") && finding.unsupported)
                );
                assert!(image.file.metadata().unwrap().is_file());
            }
            _ => panic!("expected retained image and unsupported findings"),
        }
        let image = unsafe { reopen_stage(stage_dir.path(), name) }.unwrap();
        match unsafe {
            inspect_image_view(
                image,
                left.path(),
                right.path(),
                crate::export_fidelity::Limits {
                    entries: 0,
                    depth: 1,
                    bytes: 1,
                },
            )
        } {
            Err(InspectionFailure::Io { image, error }) => {
                assert!(error.to_string().contains("limit"));
                assert!(image.file.metadata().unwrap().is_file());
            }
            _ => panic!("expected retained image and comparison error"),
        }
        assert!(path.exists());
    }

    #[test]
    fn synthetic_matching_view_retains_same_read_only_handle() {
        let root = tempfile::tempdir().unwrap();
        let image = unsafe { create_stage(root.path()) }.unwrap();
        let path = image.path().to_owned();
        drop(image);
        let name = path.file_name().unwrap().to_str().unwrap();
        let image = unsafe { reopen_stage(root.path(), name) }.unwrap();
        let mut inspected = unsafe {
            inspect_image_view(
                image,
                root.path(),
                root.path(),
                crate::export_fidelity::Limits::default(),
            )
        }
        .unwrap();
        assert!(inspected.file_mut().write_all(b"no").is_err());
    }

    #[test]
    fn inspected_publication_rejects_replaced_stage_and_preserves_both() {
        let root = tempfile::tempdir().unwrap();
        let image = unsafe { create_stage(root.path()) }.unwrap();
        let path = image.path().to_owned();
        drop(image);
        let name = path.file_name().unwrap().to_str().unwrap();
        let image = unsafe { reopen_stage(root.path(), name) }.unwrap();
        // Synthetic same-tree comparison tests only handle identity plumbing.
        let inspected = unsafe {
            inspect_image_view(
                image,
                root.path(),
                root.path(),
                crate::export_fidelity::Limits::default(),
            )
        }
        .unwrap();
        let original = root.path().join("original");
        fs::rename(&path, &original).unwrap();
        fs::write(&path, b"replacement").unwrap();
        assert!(unsafe { inspected.publish(root.path(), name, "result") }.is_err());
        assert_eq!(fs::read(&path).unwrap(), b"replacement");
        assert!(original.exists());
        assert!(!root.path().join("result").exists());
        fs::remove_file(&path).unwrap();
        fs::rename(&original, &path).unwrap();
        unsafe { inspected.publish(root.path(), name, "result") }.unwrap();
        assert!(root.path().join("result").exists());
        assert!(!path.exists());
    }

    #[test]
    fn restrictive_umask_is_preserved_in_child() {
        const CHILD: &str = "BACKWRAP_STAGE_UMASK_CHILD";
        if let Some(directory) = std::env::var_os(CHILD) {
            // SAFETY: this test runs in a dedicated child process.
            unsafe { libc::umask(0o777) };
            let image = unsafe { create_stage(Path::new(&directory)) }.unwrap();
            assert_eq!(image.file.metadata().unwrap().mode() & 0o777, 0);
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "result_image::tests::restrictive_umask_is_preserved_in_child",
            ])
            .env(CHILD, dir.path())
            .status()
            .unwrap();
        assert!(status.success());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn publishes_without_replacing_existing_output() {
        let dir = tempfile::tempdir().unwrap();
        stage(dir.path());
        unsafe { publish_verified(dir.path(), "stage", "result") }.unwrap();
        assert_eq!(
            fs::read(dir.path().join("result")).unwrap(),
            b"verified image"
        );
        assert!(!dir.path().join("stage").exists());
        stage(dir.path());
        assert!(matches!(
            unsafe { publish_verified(dir.path(), "stage", "result") },
            Err(PublishError::BeforePublication(_))
        ));
        assert_eq!(
            fs::read(dir.path().join("result")).unwrap(),
            b"verified image"
        );
        assert_eq!(
            fs::read(dir.path().join("stage")).unwrap(),
            b"verified image"
        );
    }

    #[test]
    fn distinguishes_errors_before_and_after_publication() {
        for fail in [Stage::FileSync, Stage::Publish, Stage::DirectorySync] {
            let dir = tempfile::tempdir().unwrap();
            stage(dir.path());
            let error = publish_with(dir.path(), "stage", "result", &mut |at| {
                if at == fail {
                    Err(io::Error::other("injected"))
                } else {
                    Ok(())
                }
            })
            .unwrap_err();
            if fail == Stage::DirectorySync {
                assert!(matches!(error, PublishError::PublishedButNotDurable(_)));
                assert!(!dir.path().join("stage").exists());
                assert_eq!(
                    fs::read(dir.path().join("result")).unwrap(),
                    b"verified image"
                );
            } else {
                assert!(matches!(error, PublishError::BeforePublication(_)));
                assert_eq!(
                    fs::read(dir.path().join("stage")).unwrap(),
                    b"verified image"
                );
                assert!(!dir.path().join("result").exists());
            }
        }
    }

    #[test]
    fn rejects_invalid_names_and_relative_directory() {
        let dir = tempfile::tempdir().unwrap();
        stage(dir.path());
        for name in ["", ".", "..", "a/b", "a\0b"] {
            assert!(unsafe { publish_verified(dir.path(), name, "result") }.is_err());
            assert!(unsafe { publish_verified(dir.path(), "stage", name) }.is_err());
        }
        assert!(unsafe { publish_verified(dir.path(), "stage", "stage") }.is_err());
        assert!(unsafe { publish_verified(Path::new("."), "stage", "result") }.is_err());
        assert_eq!(
            fs::read(dir.path().join("stage")).unwrap(),
            b"verified image"
        );
    }

    #[test]
    fn rejects_symlinks_nonregular_and_multiple_links() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("target"), b"untouched").unwrap();
        symlink("target", dir.path().join("stage")).unwrap();
        assert!(unsafe { publish_verified(dir.path(), "stage", "result") }.is_err());
        fs::remove_file(dir.path().join("stage")).unwrap();
        fs::create_dir(dir.path().join("stage")).unwrap();
        assert!(unsafe { publish_verified(dir.path(), "stage", "result") }.is_err());
        fs::remove_dir(dir.path().join("stage")).unwrap();
        fs::hard_link(dir.path().join("target"), dir.path().join("stage")).unwrap();
        assert!(unsafe { publish_verified(dir.path(), "stage", "result") }.is_err());
        assert_eq!(fs::read(dir.path().join("target")).unwrap(), b"untouched");
        assert!(!dir.path().join("result").exists());
    }

    #[test]
    fn refuses_symlink_directory_and_destination() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        fs::create_dir(&real).unwrap();
        stage(&real);
        symlink(&real, dir.path().join("alias")).unwrap();
        assert!(unsafe { publish_verified(&dir.path().join("alias"), "stage", "result") }.is_err());
        fs::write(real.join("other"), b"keep").unwrap();
        symlink("other", real.join("result")).unwrap();
        assert!(unsafe { publish_verified(&real, "stage", "result") }.is_err());
        assert_eq!(fs::read(real.join("other")).unwrap(), b"keep");
        assert_eq!(fs::read(real.join("stage")).unwrap(), b"verified image");
    }

    #[test]
    fn interrupted_publication_preserves_a_complete_named_file() {
        const CHILD: &str = "BACKWRAP_IMAGE_PUBLICATION_CHILD";
        if let Some(directory) = std::env::var_os(CHILD) {
            let stage = std::env::var("BACKWRAP_IMAGE_PUBLICATION_STAGE").unwrap();
            let _ = publish_with(Path::new(&directory), "stage", "result", &mut |at| {
                if (stage == "before" && at == Stage::Publish)
                    || (stage == "after" && at == Stage::DirectorySync)
                {
                    std::process::exit(42);
                }
                Ok(())
            });
            panic!("interruption point was not reached");
        }
        for stage_name in ["before", "after"] {
            let dir = tempfile::tempdir().unwrap();
            stage(dir.path());
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "result_image::tests::interrupted_publication_preserves_a_complete_named_file",
                ])
                .env(CHILD, dir.path())
                .env("BACKWRAP_IMAGE_PUBLICATION_STAGE", stage_name)
                .status()
                .unwrap();
            assert_eq!(status.code(), Some(42));
            let (present, absent) = if stage_name == "before" {
                ("stage", "result")
            } else {
                ("result", "stage")
            };
            assert_eq!(
                fs::read(dir.path().join(present)).unwrap(),
                b"verified image"
            );
            assert!(!dir.path().join(absent).exists());
        }
    }
}
