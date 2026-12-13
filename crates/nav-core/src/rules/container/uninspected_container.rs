//! Containers the engine cannot look inside, or could not read in full
//! (§6.2, §10, §11.8).

use std::io;

use crate::engine::context::ScanContext;
use crate::engine::evaluate::{Rule, RuleOutcome};
use crate::formats::source::ByteSource;
use crate::model::{MatchedSignal, SignalCategory};
use crate::rules::helpers::container_kind::{
    disk_image_format, is_zip, probe_image_format, DISK_IMAGE_PREFIX, ENCRYPTED,
};
use crate::rules::helpers::zip_inspection::{self as zip_inspection, Listing};

/// Id of the signal [`UninspectedContainerRule`] emits.
pub const UNINSPECTED_CONTAINER_ID: &str = "uninspected-container";

/// The description of an unmounted disk image of `format`.
pub(super) fn disk_image_description(format: &str) -> String {
    let next = if format == ENCRYPTED {
        "unlock and mount it yourself, then scan the volume"
    } else {
        "mount it read-only and scan the volume"
    };
    format!("{DISK_IMAGE_PREFIX}{format}) not inspected — {next}")
}

/// True for the `uninspected-container` signal of an unmounted disk image
/// that `navctl scan` can mount: not a zip, a nested image or an encrypted one.
pub fn is_mountable_image_signal(signal: &MatchedSignal) -> bool {
    signal.id == UNINSPECTED_CONTAINER_ID
        && signal.description.starts_with(DISK_IMAGE_PREFIX)
        && !signal.description[DISK_IMAGE_PREFIX.len()..].starts_with(ENCRYPTED)
}

/// Flags a mountable disk image, or a zip not read in full, as not
/// inspected. Weight 0: it only marks the scan incomplete so the file never
/// reads as clean (§10, §11.8).
#[derive(Debug, Default, Clone, Copy)]
pub struct UninspectedContainerRule;

/// The disk-image format of the open `file`, as the `uninspected-container`
/// rule detects it, or `None` if it is not one. Errors if a probe cannot be
/// read.
pub fn disk_image_format_of_file(file: &std::fs::File) -> io::Result<Option<&'static str>> {
    use std::os::unix::fs::FileExt;
    let len = file.metadata()?.len();
    let mut err = None;
    let found = probe_image_format(len, |offset, n| {
        let mut buf = vec![0u8; n];
        match file.read_exact_at(&mut buf, offset) {
            Ok(()) => Some(buf),
            Err(e) => {
                err = Some(e);
                None
            }
        }
    });
    match (found, err) {
        (Some(format), _) => Ok(format),
        (None, Some(e)) => Err(e),
        (None, None) => Err(io::Error::other("disk-image probe failed")),
    }
}

/// Gaps shown in the description before the rest are counted.
const SHOWN_GAPS: usize = 3;

fn not_fully_inspected(gaps: &Listing) -> String {
    let shown = gaps.join(SHOWN_GAPS);
    format!("ZIP-format file not fully inspected ({shown}) — extract it and scan the files")
}

impl UninspectedContainerRule {
    fn signal(&self, ctx: &ScanContext, description: String) -> MatchedSignal {
        ctx.mark_incomplete(self.id());
        MatchedSignal {
            id: self.id().to_string(),
            weight: 0,
            description,
            category: self.category(),
        }
    }
}

impl Rule for UninspectedContainerRule {
    fn id(&self) -> &'static str {
        UNINSPECTED_CONTAINER_ID
    }

    fn category(&self) -> SignalCategory {
        SignalCategory::Informational
    }

    fn evaluate(&self, ctx: &ScanContext) -> Result<Option<MatchedSignal>, RuleOutcome> {
        if ctx.content.is_none() {
            return Err(RuleOutcome::NotApplicable);
        }
        // Truncated embedded content has no real end to probe.
        if ctx.truncated && !ctx.source_len_is_authoritative() {
            return Err(RuleOutcome::NotApplicable);
        }
        match disk_image_format(ctx) {
            None => Err(RuleOutcome::NotApplicable),
            Some(Some(format)) => Ok(Some(self.signal(ctx, disk_image_description(format)))),
            Some(None) => match is_zip(ctx) {
                None => Err(RuleOutcome::NotApplicable),
                Some(false) => Ok(None),
                Some(true) => match zip_inspection::inspection(ctx) {
                    None => Ok(Some(self.signal(
                        ctx,
                        "ZIP-format file (archive or document) over the read limit, not inspected — extract it and scan the files"
                            .to_string(),
                    ))),
                    Some(read) if read.gaps.is_empty() => Ok(None),
                    Some(read) => Ok(Some(self.signal(ctx, not_fully_inspected(&read.gaps)))),
                },
            },
        }
    }

    /// Reads the file's tail itself, so a truncated prefix does not matter.
    fn covers_truncation(&self, _ctx: &ScanContext) -> bool {
        true
    }
}
