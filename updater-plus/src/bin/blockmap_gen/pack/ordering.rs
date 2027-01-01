use std::cmp::Ordering;
use std::path::Path;

/// Entry ordering strategy for deterministic archive packing and repacking.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum EntryOrder {
    /// Pure lexicographical path ordering.
    #[default]
    Lexicographic,
    /// Static resources first, metadata next, libraries/executables near the end, and code
    /// signatures last so binary/signature rebuilds do not shift leading static chunks.
    ChangingLast,
}

/// Volatility tier used by [`EntryOrder::ChangingLast`], ordered from most static (earliest) to
/// most frequently changing (latest).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum EntryTier {
    /// Explicit static resource trees (`Contents/Resources/**`, `usr/share/**`, `resources/**`).
    StaticResources = 0,
    /// Other unclassified static data files and directories.
    GeneralStatic = 1,
    /// Package/bundle manifests and configuration (`Contents/Info.plist`, `etc/**`, `*.plist`).
    Metadata = 2,
    /// Native shared libraries and frameworks (`Contents/Frameworks/**`, `usr/lib/**`, `*.so`, `*.dylib`, `*.dll`).
    Libraries = 3,
    /// Recompiled application executables (`Contents/MacOS/**`, `usr/bin/**`, `*.exe`, executable ELF files).
    Executables = 4,
    /// Bundle/detached code signatures (`Contents/_CodeSignature/**`, `Contents/CodeResources`, `*.sig`).
    Signatures = 5,
}

pub(crate) type SortableEntry<'a> = (&'a Path, bool, Option<u32>);

pub(crate) fn compare_changing_last(a: SortableEntry<'_>, b: SortableEntry<'_>) -> Ordering {
    let (path_a, is_regular_a, mode_a) = a;
    let (path_b, is_regular_b, mode_b) = b;
    let tier_a = classify_entry_tier(path_a, is_regular_a, mode_a);
    let tier_b = classify_entry_tier(path_b, is_regular_b, mode_b);
    tier_a
        .cmp(&tier_b)
        .then_with(|| normalized_sort_key(path_a).cmp(&normalized_sort_key(path_b)))
        .then_with(|| path_a.cmp(path_b))
}

pub(crate) fn classify_entry_tier(
    path: &Path,
    is_regular_file: bool,
    unix_mode: Option<u32>,
) -> EntryTier {
    let raw = normalized_sort_key(path);
    let norm = trim_archive_slashes(&raw);
    if norm.is_empty() {
        return EntryTier::GeneralStatic;
    }

    let bundle_rel = strip_outer_app_bundle(norm);
    let file_name = norm.rsplit('/').next().unwrap_or(norm);
    let file_name_lower = file_name.to_ascii_lowercase();

    // 1. Code signatures must always be placed at the very end because they hash preceding files.
    if is_signature_path(norm, bundle_rel, &file_name_lower) {
        return EntryTier::Signatures;
    }

    // 2. Primary executable directories and binary extensions sit right before signatures.
    if is_executable_path(norm, bundle_rel, &file_name_lower) {
        return EntryTier::Executables;
    }

    // 3. Shared libraries and frameworks sit after metadata/static assets and ahead of main binaries.
    if is_library_path(norm, bundle_rel, &file_name_lower) {
        return EntryTier::Libraries;
    }

    // 4. Explicit static resource directories are placed at the very front of the archive.
    if is_static_resource_path(norm, bundle_rel) {
        return EntryTier::StaticResources;
    }

    // 5. Versioned manifests, plists, and configuration trees sit after static assets.
    if is_metadata_path(norm, bundle_rel, &file_name_lower) {
        return EntryTier::Metadata;
    }

    // 6. Unclassified regular files with Unix executable bits (e.g. `opt/myapp/myapp` ELF binaries).
    if is_regular_file && unix_mode.is_some_and(|mode| (mode & 0o111) != 0) {
        return EntryTier::Executables;
    }

    EntryTier::GeneralStatic
}

fn normalized_sort_key(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn trim_archive_slashes(mut path: &str) -> &str {
    loop {
        if let Some(rest) = path.strip_prefix("./") {
            path = rest;
        } else if let Some(rest) = path.strip_prefix('/') {
            path = rest;
        } else {
            break;
        }
    }
    let trimmed = path.trim_end_matches('/');
    if trimmed == "." { "" } else { trimmed }
}

fn strip_outer_app_bundle(norm: &str) -> &str {
    let mut offset = 0usize;
    for segment in norm.split('/') {
        let next_offset = offset + segment.len();
        if segment.len() > 4 && segment[segment.len() - 4..].eq_ignore_ascii_case(".app") {
            if next_offset < norm.len() {
                return &norm[next_offset + 1..];
            }
            return "";
        }
        offset = next_offset + 1;
    }
    norm
}

fn has_prefix_dir(path: &str, dir_prefix: &str) -> bool {
    path.len() >= dir_prefix.len()
        && path[..dir_prefix.len()].eq_ignore_ascii_case(dir_prefix)
        && (path.len() == dir_prefix.len() || path.as_bytes()[dir_prefix.len()] == b'/')
}

fn has_any_prefix_dir(path: &str, prefixes: &[&str]) -> bool {
    prefixes.iter().any(|prefix| has_prefix_dir(path, prefix))
}

fn contains_dir_segment(path: &str, target: &str) -> bool {
    path.split('/').any(|seg| seg.eq_ignore_ascii_case(target))
}

fn is_signature_path(norm: &str, bundle_rel: &str, file_name_lower: &str) -> bool {
    contains_dir_segment(norm, "_CodeSignature")
        || bundle_rel.eq_ignore_ascii_case("Contents/CodeResources")
        || [".sig", ".minisig", ".codesig", ".asc"]
            .iter()
            .any(|ext| file_name_lower.ends_with(ext))
}

fn is_executable_path(norm: &str, bundle_rel: &str, file_name_lower: &str) -> bool {
    if has_any_prefix_dir(bundle_rel, &["Contents/MacOS", "Contents/Helpers"]) {
        return true;
    }
    // Catch nested helper `.app/Contents/MacOS/**` bundles inside `Contents/Frameworks/`.
    let norm_lower = norm.to_ascii_lowercase();
    if norm_lower.contains("/contents/macos/")
        || norm_lower.ends_with("/contents/macos")
        || norm_lower.contains("/contents/helpers/")
        || norm_lower.ends_with("/contents/helpers")
    {
        return true;
    }
    if has_any_prefix_dir(
        norm,
        &[
            "usr/bin",
            "usr/sbin",
            "usr/local/bin",
            "usr/local/sbin",
            "usr/games",
            "usr/libexec",
            "bin",
            "sbin",
            "libexec",
        ],
    ) {
        return true;
    }
    [".exe", ".msi", ".appimage", ".com"]
        .iter()
        .any(|ext| file_name_lower.ends_with(ext))
}

fn is_library_path(norm: &str, bundle_rel: &str, file_name_lower: &str) -> bool {
    if has_any_prefix_dir(
        bundle_rel,
        &[
            "Contents/Frameworks",
            "Contents/PlugIns",
            "Contents/XPCServices",
        ],
    ) {
        return true;
    }
    if has_any_prefix_dir(
        norm,
        &[
            "usr/lib",
            "usr/lib64",
            "usr/lib32",
            "usr/local/lib",
            "usr/local/lib64",
            "lib",
            "lib64",
            "lib32",
        ],
    ) {
        return true;
    }
    is_shared_library_filename(file_name_lower)
}

fn is_shared_library_filename(file_name_lower: &str) -> bool {
    if [".dll", ".dylib", ".so", ".node"]
        .iter()
        .any(|ext| file_name_lower.ends_with(ext))
    {
        return true;
    }
    if let Some((_, version_tail)) = file_name_lower.split_once(".so.") {
        return !version_tail.is_empty()
            && version_tail
                .bytes()
                .all(|b| b.is_ascii_digit() || b == b'.');
    }
    false
}

fn is_static_resource_path(norm: &str, bundle_rel: &str) -> bool {
    if has_prefix_dir(bundle_rel, "Contents/Resources") {
        return true;
    }
    if has_any_prefix_dir(
        norm,
        &[
            "usr/share",
            "usr/local/share",
            "share",
            "resources",
            "assets",
            "locales",
            "icons",
            "fonts",
        ],
    ) {
        return true;
    }
    // Support `/opt/<vendor_or_app>/resources/**` and `/opt/<app>/locales/**` in Linux `.deb` trees.
    if has_prefix_dir(norm, "opt") {
        return norm.split('/').skip(1).any(|seg| {
            ["resources", "assets", "locales", "icons", "fonts"]
                .iter()
                .any(|res| seg.eq_ignore_ascii_case(res))
        });
    }
    false
}

fn is_metadata_path(norm: &str, bundle_rel: &str, file_name_lower: &str) -> bool {
    bundle_rel.eq_ignore_ascii_case("Contents/Info.plist")
        || bundle_rel.eq_ignore_ascii_case("Contents/PkgInfo")
        || has_prefix_dir(norm, "etc")
        || file_name_lower == "pkginfo"
        || file_name_lower == "appxmanifest.xml"
        || file_name_lower.ends_with(".plist")
        || file_name_lower.ends_with(".manifest")
}
