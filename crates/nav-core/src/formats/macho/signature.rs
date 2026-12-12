use super::{
    CSMAGIC_BLOBWRAPPER, CSMAGIC_CODEDIRECTORY, CSMAGIC_EMBEDDED_DER_ENTITLEMENTS,
    CSMAGIC_EMBEDDED_ENTITLEMENTS, CSMAGIC_EMBEDDED_SIGNATURE, CSSLOT_ALTERNATE_CODEDIRECTORIES,
    CSSLOT_CODEDIRECTORY, CSSLOT_DER_ENTITLEMENTS, CSSLOT_ENTITLEMENTS, CSSLOT_SIGNATURESLOT,
    CS_HASH_PRIORITIES, MAX_ALTERNATE_CODEDIRECTORIES, MAX_CS_BLOBS,
};
use crate::formats::bytes::be_u32;

/// Facts recovered from a Mach-O's embedded code-signature SuperBlob in one
/// bounded walk — see [`extract_signature_facts_checked`].
#[derive(Default)]
pub(super) struct SignatureFacts {
    pub(super) entitlements: Option<Vec<u8>>,
    pub(super) der_entitlements: Option<Vec<u8>>,
    pub(super) code_directory_flags: Option<u32>,
    pub(super) has_cms_signature: bool,
}

/// True for the primary CodeDirectory slot (0) or any of the 5 alternate
/// CodeDirectory slots XNU also accepts (`CSSLOT_ALTERNATE_CODEDIRECTORIES`
/// through `+MAX_ALTERNATE_CODEDIRECTORIES-1`, cs_blobs.h).
fn is_codedirectory_slot(slot_type: u32) -> bool {
    slot_type == CSSLOT_CODEDIRECTORY
        || (CSSLOT_ALTERNATE_CODEDIRECTORIES
            ..CSSLOT_ALTERNATE_CODEDIRECTORIES + MAX_ALTERNATE_CODEDIRECTORIES)
            .contains(&slot_type)
}

/// Recover the XML and DER entitlements, the enforced CodeDirectory's `flags`, and
/// whether a non-empty CMS blob wrapper is present, in one bounded walk of the
/// SuperBlob's blob index. `dataoff`/`datasize` are the `LC_CODE_SIGNATURE`
/// fields; `base` is where the image begins in `data`. `None` if the region
/// isn't fully held or the SuperBlob is malformed; individual fields are
/// `None`/false when their blob is absent.
pub(super) fn extract_signature_facts_checked(
    data: &[u8],
    base: usize,
    dataoff: u32,
    datasize: u32,
) -> Option<SignatureFacts> {
    let sig_off = base.checked_add(dataoff as usize)?;
    let sig_end = sig_off.checked_add(datasize as usize)?;
    if sig_end > data.len() {
        return None; // signature region past the bytes we hold
    }
    if datasize < 12 {
        return None; // the SuperBlob header doesn't fit
    }
    if be_u32(data, sig_off)? != CSMAGIC_EMBEDDED_SIGNATURE {
        return None;
    }
    let count = be_u32(data, sig_off.checked_add(8)?)?;
    if count > MAX_CS_BLOBS || 12 + count as usize * 8 > datasize as usize {
        return None; // too many blobs, or the index doesn't fit the region
    }

    let mut facts = SignatureFacts::default();
    // (rank, flags) of the strongest usable CodeDirectory so far.
    let mut best_cd: Option<(usize, u32)> = None;

    for i in 0..count as usize {
        // CS_BlobIndex: type(4), offset(4) — offset relative to `sig_off`.
        let entry_off = sig_off.checked_add(12)?.checked_add(i.checked_mul(8)?)?;
        let slot_type = be_u32(data, entry_off)?;
        let rel_off = be_u32(data, entry_off.checked_add(4)?)?;
        let blob_off = sig_off.checked_add(rel_off as usize)?;
        if blob_off.checked_add(8)? > sig_end {
            return None; // index entry points outside the region
        }
        let magic = be_u32(data, blob_off)?;

        // The first usable entitlements blob of each kind wins (an empty one
        // doesn't count); xnu refuses a signature with two of either kind, so
        // precedence never matters (§5.2, #417).
        if slot_type == CSSLOT_ENTITLEMENTS
            && magic == CSMAGIC_EMBEDDED_ENTITLEMENTS
            && facts.entitlements.is_none()
        {
            facts.entitlements = extract_blob_payload(data, blob_off, sig_end);
        } else if slot_type == CSSLOT_DER_ENTITLEMENTS
            && magic == CSMAGIC_EMBEDDED_DER_ENTITLEMENTS
            && facts.der_entitlements.is_none()
        {
            facts.der_entitlements = extract_blob_payload(data, blob_off, sig_end);
        } else if is_codedirectory_slot(slot_type) && magic == CSMAGIC_CODEDIRECTORY {
            // CodeDirectory: flags(4)@12, hashType(1)@37. xnu enforces only the
            // strongest one's flags, so a weaker decoy can't add bits (#386).
            // An unusable one is skipped: xnu would reject the signature, and
            // treating it as unknown would lower entitlement scores.
            if let Some((rank, flags)) = code_directory_rank_flags(data, blob_off, sig_end) {
                if best_cd.is_none_or(|(best, _)| rank > best) {
                    best_cd = Some((rank, flags));
                }
            }
        } else if slot_type == CSSLOT_SIGNATURESLOT && magic == CSMAGIC_BLOBWRAPPER {
            // CS_GenericBlob: magic(4)@0, length(4)@4 (total incl. header).
            // length > 8 means a non-empty payload — a real identity's CMS
            // blob. An ad-hoc signature carries this wrapper too, but empty
            // (length exactly 8); a linker signature has no wrapper at all.
            if let Some(len) = be_u32(data, blob_off.checked_add(4)?) {
                if len > 8 {
                    facts.has_cms_signature = true;
                }
            }
        }
    }
    facts.code_directory_flags = best_cd.map(|(_, flags)| flags);
    Some(facts)
}

/// A CodeDirectory's hash-type rank (index into [`CS_HASH_PRIORITIES`]) and
/// `flags`. `None` if its declared length or the region ends before
/// `hashType`, or xnu rejects the type.
fn code_directory_rank_flags(data: &[u8], blob_off: usize, sig_end: usize) -> Option<(usize, u32)> {
    let declared_len = be_u32(data, blob_off.checked_add(4)?)? as usize;
    if declared_len < 38 || blob_off.checked_add(declared_len)? > sig_end {
        return None;
    }
    let hash_type = *data.get(blob_off + 37)?;
    let rank = CS_HASH_PRIORITIES.iter().position(|&t| t == hash_type)?;
    Some((rank, be_u32(data, blob_off + 12)?))
}

/// Read a `CS_GenericBlob`'s payload (magic(4), length(4, total incl.
/// header), payload) at `blob_off`, never past `sig_end`/the bytes held
/// (§11.12). `None` if the declared length is implausible or the payload is
/// empty.
fn extract_blob_payload(data: &[u8], blob_off: usize, sig_end: usize) -> Option<Vec<u8>> {
    let blob_len = be_u32(data, blob_off.checked_add(4)?)? as usize;
    if blob_len < 8 {
        return None;
    }
    let payload_len = blob_len - 8;
    let payload_start = blob_off.checked_add(8)?;
    let payload_end = payload_start
        .checked_add(payload_len)?
        .min(sig_end)
        .min(data.len());
    if payload_end <= payload_start {
        return None;
    }
    Some(data[payload_start..payload_end].to_vec())
}
