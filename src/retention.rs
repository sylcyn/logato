//! Tiered retention & compaction policy (`Hot -> Weekly/Monthly Cold Bundles -> Hard Expiry`
//! plus opt-in signed range thinning) for `logato`.

use std::collections::{BTreeMap, BTreeSet};

use crate::crypto::{SigningKey, VerifyingKey, same};
use crate::domain::{
    AuditBundle, AuditCheckpoint, PrunedRangeSummary, SignedAuditEntry, SignerRole, foreign_record,
    verify_audit_chain, verify_bundle_continuity,
};
use crate::error::LogatoError;
use crate::id::{KeyId, LogId};
use crate::sinks::{ColdBundleStore, HotAuditStore};

const MS_PER_DAY: u64 = 86_400_000;

/// A window with more than this is split over several bundles, so each one stays small enough for
/// [`crate::FileColdBundleStore`] to read back.
const MAX_BUNDLE_PAYLOAD: usize = 64 * 1024 * 1024;

/// How many of the first `aged` entries belong in the next bundle: those in the same time window,
/// up to about `max_bytes`. Always at least one.
fn bundle_len(aged: &[SignedAuditEntry], window_ms: u64, max_bytes: usize) -> usize {
    let window = aged.first().map(|e| e.timestamp_ms / window_ms);
    let mut bytes = 0usize;
    aged.iter()
        .take_while(|e| {
            let first = bytes == 0;
            // The rest of a stored entry takes less than 512 bytes.
            bytes = bytes.saturating_add(e.payload_bytes.len() + 512);
            first || (Some(e.timestamp_ms / window_ms) == window && bytes <= max_bytes)
        })
        .count()
}

/// Fluent builder for [`RetentionPolicy`].
#[derive(Debug, Clone, Copy)]
pub struct RetentionPolicyBuilder {
    min_hot_age_days: u32,
    bundle_window_days: u32,
    max_retention_days: u32,
    allow_signed_range_thinning: bool,
}

impl RetentionPolicyBuilder {
    /// Minimum age in days before hot entries become eligible for cold bundling (e.g., `1`, `30`, `90`).
    #[must_use]
    pub const fn min_hot_age_days(mut self, days: u32) -> Self {
        self.min_hot_age_days = days;
        self
    }

    /// Window size in days grouped into each compacted cold [`AuditBundle`] (e.g., `7` weekly, `30` monthly).
    #[must_use]
    pub const fn bundle_window_days(mut self, days: u32) -> Self {
        self.bundle_window_days = days;
        self
    }

    /// Hard retention ceiling in days after which cold bundles are permanently expired (e.g., `365` or `730`).
    #[must_use]
    pub const fn max_retention_days(mut self, days: u32) -> Self {
        self.max_retention_days = days;
        self
    }

    /// Opt-in policy permitting alternate aged cold bundles to be thinned while leaving signed
    /// [`PrunedRangeSummary`] attestations (`false` by default).
    #[must_use]
    pub const fn allow_signed_range_thinning(mut self, allow: bool) -> Self {
        self.allow_signed_range_thinning = allow;
        self
    }

    /// Finalizes the [`RetentionPolicy`].
    #[must_use]
    pub const fn build(self) -> RetentionPolicy {
        RetentionPolicy {
            min_hot_age_days: self.min_hot_age_days,
            bundle_window_days: if self.bundle_window_days == 0 {
                1
            } else {
                self.bundle_window_days
            },
            max_retention_days: self.max_retention_days,
            allow_signed_range_thinning: self.allow_signed_range_thinning,
        }
    }
}

/// Configurable tiered retention policy for `logato`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct RetentionPolicy {
    /// Minimum age (days) before entries leave hot storage.
    pub min_hot_age_days: u32,
    /// Size (days) of each compacted cold bundle window.
    pub bundle_window_days: u32,
    /// Hard maximum retention age (days) before cold bundles expire permanently.
    pub max_retention_days: u32,
    /// When `true`, allows thinning alternate aged cold bundles via signed [`PrunedRangeSummary`]s.
    pub allow_signed_range_thinning: bool,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self::builder().build()
    }
}

impl RetentionPolicy {
    /// Starts a fluent [`RetentionPolicyBuilder`] (defaults: 30d hot, 7d weekly bundles, 730d max, gap-free).
    #[must_use]
    pub const fn builder() -> RetentionPolicyBuilder {
        RetentionPolicyBuilder {
            min_hot_age_days: 30,
            bundle_window_days: 7,
            max_retention_days: 730,
            allow_signed_range_thinning: false,
        }
    }
}

/// Summary of actions performed by [`execute_retention`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct RetentionReport {
    /// Hot entries compacted into cold bundles and pruned from hot storage.
    pub bundled_entries: usize,
    /// New immutable cold [`AuditBundle`]s created.
    pub created_bundles: usize,
    /// Cold bundles permanently expired past `max_retention_days`.
    pub expired_bundles: usize,
    /// Aged cold bundles thinned via signed [`PrunedRangeSummary`] attestations (opt-in only).
    pub thinned_bundles: usize,
    /// Updated hot checkpoint anchor (if hot storage was compacted).
    pub updated_checkpoint: Option<AuditCheckpoint>,
    /// `bundle_hash` (as claimed by the stored copy) of every cold bundle that failed
    /// verification. Such bundles are left untouched: never expired, thinned, or attested.
    pub rejected_bundles: Vec<[u8; 32]>,
    /// Cold archive items that could not even be read as a bundle (left untouched).
    pub unreadable_bundles: usize,
    /// Hot entries at or below the existing checkpoint that an interrupted earlier run left
    /// behind and this run removed.
    pub recovered_hot_entries: usize,
    /// Set when the verified cold bundles remaining after this run do not form one unbroken chain
    /// up to the hot checkpoint: a bundle in the middle or at the end is missing or rejected, or
    /// the archive holds history that the database does not. A missing oldest bundle, or an empty
    /// archive, looks like normal expiry and is not reported, however many are missing.
    pub cold_continuity_error: Option<String>,
}

/// Cold archive contents split by verification outcome, returned by [`load_verified_bundles`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct VerifiedBundles {
    /// Bundles that passed [`AuditBundle::verify_with`], ordered by `from_seq`.
    pub bundles: Vec<AuditBundle>,
    /// `bundle_hash` (as claimed by the stored copy) of each bundle that failed verification.
    pub rejected: Vec<[u8; 32]>,
    /// Number of archive items that could not be read as a bundle at all.
    pub unreadable: usize,
}

/// Loads the cold bundles of `(log_id)` and verifies each one against `resolve_vk`,
/// returning only verified bundles in [`VerifiedBundles::bundles`]. A corrupt or forged bundle is
/// reported instead of failing the whole listing.
pub fn load_verified_bundles<C: ColdBundleStore + ?Sized>(
    cold: &C,
    log_id: LogId,
    resolve_vk: impl Fn(SignerRole, KeyId) -> Option<VerifyingKey>,
) -> Result<VerifiedBundles, LogatoError> {
    let (listed, unreadable) = cold.list_readable_bundles(log_id)?;
    let mut out = VerifiedBundles {
        unreadable,
        ..VerifiedBundles::default()
    };
    for bundle in listed {
        if bundle.verify_with(&resolve_vk).is_ok() {
            out.bundles.push(bundle);
        } else {
            out.rejected.push(bundle.bundle_hash);
        }
    }
    Ok(out)
}

/// Runs tiered compaction (`Hot -> Cold Bundles -> Hard Expiry` + optional signed thinning)
/// cleanly against `hot` and `cold` stores as of `now_ms`.
///
/// Only entries, checkpoints, and bundles signed by `signer` itself are accepted. When other
/// keys also sign entries (per-actor signatures, or a rotated authority key), use
/// [`execute_retention_with_keys`].
pub fn execute_retention<H: HotAuditStore, C: ColdBundleStore>(
    policy: RetentionPolicy,
    log_id: LogId,
    hot: &H,
    cold: &C,
    signer: &SigningKey,
    now_ms: u64,
) -> Result<RetentionReport, LogatoError> {
    execute_retention_with_keys(policy, log_id, hot, cold, signer, |_, _| None, now_ms)
}

/// Removes hot rows already covered by `checkpoint` (left behind when an earlier run stopped
/// between archiving and pruning), returning how many were removed.
fn recover_covered_hot_entries<H: HotAuditStore>(
    hot: &H,
    checkpoint: &AuditCheckpoint,
    hot_entries: &mut Vec<SignedAuditEntry>,
) -> Result<usize, LogatoError> {
    let covered = hot_entries
        .iter()
        .take_while(|e| e.seq <= checkpoint.end_seq)
        .count();
    if covered == 0 {
        return Ok(0);
    }
    if hot_entries[..covered]
        .iter()
        .any(|e| e.seq == checkpoint.end_seq && !same(&e.entry_hash, &checkpoint.end_hash))
    {
        return Err(LogatoError::ChainIntegrityViolation(format!(
            "hot entry {} conflicts with the signed checkpoint",
            checkpoint.end_seq
        )));
    }
    hot.delete_entries_up_to(checkpoint.log_id, checkpoint.end_seq)?;
    hot_entries.drain(..covered);
    Ok(covered)
}

/// The archives that hold nothing after entry `end_seq`.
fn up_to(bundles: &[AuditBundle], end_seq: u64) -> impl Iterator<Item = &AuditBundle> {
    bundles.iter().filter(move |b| b.to_seq <= end_seq)
}

fn hashes<'a>(bundles: impl Iterator<Item = &'a AuditBundle>) -> BTreeSet<[u8; 32]> {
    bundles
        .flat_map(|b| b.entries.iter().map(|e| e.entry_hash))
        .collect()
}

/// Like [`execute_retention`], but resolves entry, checkpoint, summary, and bundle signers
/// through `resolve_vk` in addition to `signer`'s own key, so logs containing entries signed via
/// `log_signed_by` or by a previous authority key can still be compacted. Return a key only for the
/// [`SignerRole`] that it may have.
///
/// Ages come from `now_ms`, so a clock that is far ahead archives and later deletes entries too
/// early. An archive is never deleted in the run that made it.
///
/// The run is safe to repeat after an interruption: cold bundles are written before the
/// checkpoint, the checkpoint and the hot prune are committed in one atomic store operation,
/// bundles left over from an interrupted run are reused or replaced, and hot rows already covered
/// by the checkpoint are removed before verification. A cold bundle that fails verification is
/// reported in [`RetentionReport::rejected_bundles`] and otherwise left alone.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn execute_retention_with_keys<H: HotAuditStore, C: ColdBundleStore>(
    policy: RetentionPolicy,
    log_id: LogId,
    hot: &H,
    cold: &C,
    signer: &SigningKey,
    resolve_vk: impl Fn(SignerRole, KeyId) -> Option<VerifyingKey>,
    now_ms: u64,
) -> Result<RetentionReport, LogatoError> {
    if policy.max_retention_days < policy.min_hot_age_days {
        return Err(LogatoError::Config(
            "max_retention_days must not be less than min_hot_age_days".to_owned(),
        ));
    }
    let mut report = RetentionReport::default();
    let own_vk = signer.verifying_key();
    let resolve = |role: SignerRole, kid: KeyId| {
        if kid == own_vk.key_id() {
            Some(own_vk)
        } else {
            resolve_vk(role, kid)
        }
    };
    let hot_cutoff = now_ms.saturating_sub(u64::from(policy.min_hot_age_days) * MS_PER_DAY);
    let window_ms = u64::from(policy.bundle_window_days).max(1) * MS_PER_DAY;

    let loaded = load_verified_bundles(cold, log_id, resolve)?;
    report.rejected_bundles = loaded.rejected;
    report.unreadable_bundles = loaded.unreadable;
    let mut bundles = loaded.bundles;
    bundles.sort_by_key(|b| b.from_seq);

    // 1. Collect contiguous prefix of hot entries strictly older than `min_hot_age_days`.
    //    Verify the hot chain against the existing checkpoint BEFORE bundling or signing a new
    //    checkpoint so tampered or gapped hot logs are never sealed as valid.
    let mut checkpoint = hot.latest_checkpoint(log_id)?;
    let mut hot_entries = hot.list_entries(log_id)?;
    if checkpoint.as_ref().is_some_and(|cp| cp.log_id != log_id)
        || hot_entries.iter().any(|e| e.log_id != log_id)
    {
        return Err(foreign_record());
    }
    if let Some(cp) = &checkpoint {
        let cp_vk = resolve(SignerRole::Authority, cp.signer_key_id).ok_or_else(|| {
            LogatoError::ChainIntegrityViolation("unknown checkpoint signing key".to_owned())
        })?;
        cp.verify(&cp_vk)?;
        report.recovered_hot_entries = recover_covered_hot_entries(hot, cp, &mut hot_entries)?;
    }
    if !hot_entries.is_empty() {
        let pruned_ranges = hot.list_pruned_summaries(log_id)?;
        verify_audit_chain(&hot_entries, checkpoint.as_ref(), &pruned_ranges, resolve)?;
    }
    let mut fresh = BTreeSet::new();
    let prefix_len = hot_entries
        .iter()
        .take_while(|e| e.timestamp_ms <= hot_cutoff)
        .count();

    if prefix_len > 0 {
        let aged = &hot_entries[..prefix_len];
        let mut cursor = 0usize;
        let mut sealed: Vec<AuditBundle> = Vec::new();

        while cursor < aged.len() {
            let end = cursor + bundle_len(&aged[cursor..], window_ms, MAX_BUNDLE_PAYLOAD);
            let slice: Vec<SignedAuditEntry> = aged[cursor..end].to_vec();
            let bundle = AuditBundle::seal_window(slice, signer)?;
            // Sealing is deterministic, so a bundle already archived by an interrupted run is
            // recognised by its hash and not written again.
            if !bundles.iter().any(|b| b.bundle_hash == bundle.bundle_hash) {
                cold.put_bundle(&bundle)?;
                report.rejected_bundles.retain(|h| *h != bundle.bundle_hash);
                report.created_bundles += 1;
            }
            report.bundled_entries += end - cursor;
            sealed.push(bundle);
            cursor = end;
        }

        if let Some(last) = sealed.last() {
            let (end_seq, end_hash, bundle_hash) = (last.to_seq, last.end_hash, last.bundle_hash);
            // An interrupted run can leave a partial window beyond the checkpoint. It is replaced
            // only if every entry in it was archived again above. Anything else holds history
            // that the database no longer has, for example after an old backup was restored, so
            // it is kept and the continuity check below reports it.
            let covered = checkpoint.as_ref().map_or(0, |cp| cp.end_seq);
            fresh.extend(sealed.iter().map(|s| s.bundle_hash));
            let archived = hashes(sealed.iter().chain(up_to(&bundles, covered)));
            let mut kept = Vec::with_capacity(bundles.len() + sealed.len());
            for b in bundles {
                let reproduced = sealed.iter().any(|s| s.bundle_hash == b.bundle_hash);
                if reproduced {
                    continue;
                }
                if b.to_seq > covered && b.entries.iter().all(|e| archived.contains(&e.entry_hash))
                {
                    cold.delete_bundle(b.bundle_hash)?;
                } else {
                    kept.push(b);
                }
            }
            kept.extend(sealed);
            kept.sort_by_key(|b| b.from_seq);
            bundles = kept;

            let cp = AuditCheckpoint::sign(
                log_id,
                end_seq,
                end_hash,
                now_ms,
                Some(bundle_hash),
                signer,
            )?;
            hot.commit_checkpoint(&cp)?;
            report.updated_checkpoint = Some(cp.clone());
            checkpoint = Some(cp);
        }
    }

    // 2. Hard expiry: only verified bundles are considered, and their age is read from the
    //    signed entries, so nothing is deleted on the strength of an unauthenticated header.
    //    Only the oldest part of the archive expires: expiry stops at the first bundle that is
    //    still within retention, so out-of-order timestamps can never open a gap mid-chain.
    //    An archive outlives the run that made it, so one run with a wrong clock cannot take entries
    //    out of the database and delete them too.
    let expiry_cutoff = now_ms.saturating_sub(u64::from(policy.max_retention_days) * MS_PER_DAY);
    let mut surviving = Vec::new();
    for b in bundles {
        if surviving.is_empty()
            && b.newest_timestamp_ms() < expiry_cutoff
            && !fresh.contains(&b.bundle_hash)
        {
            cold.delete_bundle(b.bundle_hash)?;
            report.expired_bundles += 1;
        } else {
            surviving.push(b);
        }
    }

    // 3. Opt-in signed thinning: thin alternate aged cold bundles while preserving signed
    //    `PrunedRangeSummary` attestations so chain verifiers distinguish policy thinning from tampering.
    //    Bundles are grouped by their first entry's timestamp into fixed cells of two windows;
    //    the window of each cell's first bundle in chain order is kept and other windows in that
    //    cell are thinned.
    //    The choice depends only on the bundles' own timestamps, so repeating a run with the
    //    same policy never thins further.
    let mut remaining = Vec::with_capacity(surviving.len());
    let thin = policy.allow_signed_range_thinning && surviving.len() >= 3;
    let thin_cutoff =
        now_ms.saturating_sub(u64::from(policy.min_hot_age_days.saturating_mul(2)) * MS_PER_DAY);
    let mut kept_window_per_cell = BTreeMap::new();
    for b in surviving {
        let start_ms = b.entries.first().map_or(0, |e| e.timestamp_ms);
        let window = start_ms / window_ms;
        let kept_window = *kept_window_per_cell.entry(window / 2).or_insert(window);
        if thin && window != kept_window && b.newest_timestamp_ms() < thin_cutoff {
            let summary = PrunedRangeSummary::from_bundle_with(&b, now_ms, signer, resolve)?;
            hot.save_pruned_summary(&summary)?;
            cold.delete_bundle(b.bundle_hash)?;
            report.thinned_bundles += 1;
        } else {
            remaining.push(b);
        }
    }

    // 4. Continuity: a missing or rejected bundle is reported rather than aborting the run.
    let pruned_ranges = hot.list_pruned_summaries(log_id)?;
    report.cold_continuity_error = connected(
        remaining,
        &pruned_ranges,
        checkpoint.as_ref(),
        &hot_entries,
        resolve,
    )
    .err()
    .map(|err| err.to_string());

    Ok(report)
}

/// Checks that verified `bundles` lead up to the checkpoint without a gap, and returns those that do.
///
/// A bundle past the checkpoint is fine if its entries are all in the database or in other archives: an
/// interrupted run left it, and a later run will use or remove it. Any other one holds history that the
/// database has lost.
pub(crate) fn connected(
    mut bundles: Vec<AuditBundle>,
    pruned_ranges: &[PrunedRangeSummary],
    checkpoint: Option<&AuditCheckpoint>,
    hot_entries: &[SignedAuditEntry],
    resolve_vk: impl Fn(SignerRole, KeyId) -> Option<VerifyingKey>,
) -> Result<Vec<AuditBundle>, LogatoError> {
    let end_seq = checkpoint.map_or(0, |cp| cp.end_seq);
    let mut kept_elsewhere = hashes(up_to(&bundles, end_seq));
    kept_elsewhere.extend(hot_entries.iter().map(|e| e.entry_hash));
    bundles.retain(|b| {
        b.to_seq <= end_seq
            || !b
                .entries
                .iter()
                .all(|e| kept_elsewhere.contains(&e.entry_hash))
    });
    if checkpoint.is_none() && !bundles.is_empty() {
        return Err(LogatoError::ChainIntegrityViolation(
            "the archive holds entries that the database does not".to_owned(),
        ));
    }
    verify_bundle_continuity(&bundles, pruned_ranges, checkpoint, resolve_vk)?;
    Ok(bundles)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::AuditEvent;

    #[test]
    fn a_large_window_is_split() -> Result<(), LogatoError> {
        let signer = SigningKey::from_seed([1; 32])?;
        let log = LogId::from_bytes([1; 32]);
        let entries = [10, 11, 12, 25]
            .map(|time| {
                let event = AuditEvent::info("a");
                SignedAuditEntry::create(1, log, time, [0; 32], &event, None, &signer)
            })
            .into_iter()
            .collect::<Result<Vec<_>, _>>()?;
        let one = entries[0].payload_bytes.len() + 512;
        assert!(entries[0].to_canonical_bytes()?.len() < one);
        assert_eq!(bundle_len(&entries, 10, usize::MAX), 3);
        assert_eq!(bundle_len(&entries, 10, 2 * one), 2);
        assert_eq!(bundle_len(&entries, 10, 0), 1);
        assert_eq!(bundle_len(&entries[3..], 10, one), 1);
        assert_eq!(bundle_len(&[], 10, one), 0);
        Ok(())
    }
}
