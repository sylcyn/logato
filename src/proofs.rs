//! Machine-checked proofs. Run them with `cargo kani`. An ordinary build leaves them out.
//!
//! Each proof covers every possible input up to the sizes it names, not a sample. The proofs
//! treat hashes and signatures as given: they show that Logato signs and compares the right
//! things, not that `BLAKE3` or `Ed25519` are secure.

use core::mem::ManuallyDrop;

use crate::codec::{Malformed, WireDecoder, WireEncoder};
use crate::crypto::VerifyingKey;
use crate::domain::{
    AuditBundle, AuditCheckpoint, AuditPayloadMode, AuditSeverity, PrunedRangeSummary,
    SignedAuditEntry, SignerRole, bridge_pruned, checkpoint_message, entry_message, pruned_message,
    verify_audit_chain,
};
use crate::error::LogatoError;
use crate::id::{KeyId, LogId};

type Checked = Result<(), LogatoError>;
type Read = Result<(), Malformed>;

const KEY: KeyId = KeyId::from_bytes([1; 16]);

// Stand-ins. Each one removes work that a proof does not depend on.

fn entry_is_signed(_: &SignedAuditEntry, _: &VerifyingKey) -> Checked {
    Ok(())
}

fn checkpoint_is_signed(_: &AuditCheckpoint, _: &VerifyingKey) -> Checked {
    Ok(())
}

fn range_is_signed(_: &PrunedRangeSummary, _: &VerifyingKey) -> Checked {
    Ok(())
}

/// The same answer as the constant-time comparison.
fn equal(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let halves = |x: &[u8; 32]| {
        let (a, b) = x.split_at(16);
        let half = |h: &[u8]| h.try_into().map_or(0, u128::from_be_bytes);
        (half(a), half(b))
    };
    halves(a) == halves(b)
}

/// Error wording.
fn no_text(_: core::fmt::Arguments<'_>) -> String {
    String::new()
}

fn resolve(_: SignerRole, _: KeyId) -> Option<VerifyingKey> {
    Some(VerifyingKey::from_bytes([1; 32]))
}

/// Up to `N` arbitrary bytes.
fn any_bytes<const N: usize>(all: &[u8; N]) -> &[u8] {
    let len: usize = kani::any();
    kani::assume(len <= N);
    &all[..len]
}

fn any_severity() -> AuditSeverity {
    let severity = AuditSeverity::from_u8(kani::any());
    kani::assume(severity.is_ok());
    severity.unwrap_or(AuditSeverity::Info)
}

fn any_mode() -> AuditPayloadMode {
    if kani::any() {
        AuditPayloadMode::Encrypted
    } else {
        AuditPayloadMode::PlaintextOptIn
    }
}

/// Any three reads, in any order, of up to 24 arbitrary bytes never crash or run past the end.
#[kani::proof]
#[kani::unwind(18)]
fn reading_arbitrary_bytes_never_crashes() {
    let all: [u8; 24] = kani::any();
    let input = any_bytes(&all);
    let mut dec = WireDecoder::new(input);
    for _ in 0..3 {
        let before = dec.remaining();
        match kani::any::<u8>() {
            0 => drop(dec.read_bool()),
            1 => drop(dec.read_u8()),
            2 => drop(dec.read_u64()),
            3 => drop(dec.read_bytes()),
            4 => drop(dec.read_id16()),
            5 => drop(dec.enter_array()),
            6 => drop(dec.read_i128()),
            _ => dec.exit_array(),
        }
        assert!(dec.remaining() <= before);
    }
}

/// Whatever a read accepts is exactly what Logato writes for that value, so no value has a
/// second spelling.
macro_rules! one_spelling {
    ($($name:ident: $size:literal, $read:expr, $write:expr;)*) => {$(
        #[kani::proof]
        #[kani::unwind(20)]
        fn $name() {
            let input: [u8; $size] = kani::any();
            let mut dec = WireDecoder::new(&input);
            if let Ok(value) = ($read)(&mut dec) {
                let mut enc = WireEncoder::new();
                ($write)(&mut enc, value);
                same_bytes(&enc.finish(), &input[..$size - dec.remaining()]);
            }
        }
    )*};
}

one_spelling! {
    a_bool_has_one_spelling: 4, WireDecoder::read_bool, WireEncoder::write_bool;
    a_u8_has_one_spelling: 4, WireDecoder::read_u8, WireEncoder::write_u8;
    a_u64_has_one_spelling: 12, WireDecoder::read_u64, WireEncoder::write_u64;
    an_i128_has_one_spelling: 20, WireDecoder::read_i128, WireEncoder::write_i128;
    an_id_has_one_spelling: 20, WireDecoder::read_id16, |e: &mut WireEncoder, v| e.write_id16(&v);
    a_count_has_one_spelling: 12, WireDecoder::enter_array, WireEncoder::write_array_header;
}

/// Compares at one arbitrary position, which covers all of them.
fn same_bytes(a: &[u8], b: &[u8]) {
    assert!(a.len() == b.len());
    let at: usize = kani::any();
    if at < a.len() {
        assert!(a[at] == b[at]);
    }
}

/// The same for bytes of every length up to 8.
#[kani::proof]
#[kani::unwind(10)]
fn bytes_have_one_spelling() {
    let input: [u8; 14] = kani::any();
    let mut dec = WireDecoder::new(&input);
    if let Ok(value) = dec.read_bytes() {
        for len in 0..=8 {
            if value.len() == len {
                let mut enc = WireEncoder::new();
                assert!(enc.write_bytes(&input[5..5 + len]).is_ok());
                same_bytes(value, &input[5..5 + len]);
                same_bytes(&enc.finish(), &input[..5 + len]);
            }
        }
    }
}

/// The same for text of up to 4 bytes, which must also be valid UTF-8.
#[kani::proof]
#[kani::unwind(6)]
fn text_has_one_spelling() {
    let input: [u8; 10] = kani::any();
    let mut dec = WireDecoder::new(&input);
    if let Ok(value) = dec.read_str() {
        for len in 0..=4 {
            if value.len() == len {
                let mut enc = WireEncoder::new();
                assert!(enc.write_str(value).is_ok());
                same_bytes(&enc.finish(), &input[..5 + len]);
            }
        }
    }
}

/// The next field holds exactly these bytes.
fn next_is(dec: &mut WireDecoder<'_>, expected: &[u8]) -> Read {
    same_bytes(dec.read_bytes()?, expected);
    Ok(())
}

/// Every field can be read back out of the message an entry's hash covers, so changing any field
/// changes what is hashed. Payloads of 0, 1 and 8 bytes.
#[kani::proof]
#[kani::unwind(34)]
fn an_entry_hash_covers_every_field() -> Read {
    let payload: [u8; 8] = kani::any();
    for len in [0, 1, 8] {
        entry_message_reads_back(&payload[..len])?;
    }
    Ok(())
}

fn entry_message_reads_back(payload: &[u8]) -> Read {
    let (seq, time): (u64, u64) = kani::any();
    let (log, prev): ([u8; 32], [u8; 32]) = kani::any();
    let signer: [u8; 16] = kani::any();
    let (severity, mode) = (any_severity(), any_mode());
    let message = entry_message(
        seq,
        LogId::from_bytes(log),
        time,
        severity,
        mode,
        &prev,
        KeyId::from_bytes(signer),
        payload,
    )?;
    let mut dec = WireDecoder::new(&message);
    next_is(&mut dec, b"logato.v1.entry-hash\0")?;
    assert!(dec.read_u64()? == seq);
    next_is(&mut dec, &log)?;
    assert!(dec.read_u64()? == time);
    assert!(dec.read_u8()? == severity as u8);
    assert!(dec.read_u8()? == mode as u8);
    next_is(&mut dec, &prev)?;
    assert!(dec.read_id16()? == signer);
    next_is(&mut dec, payload)?;
    assert!(dec.finish().is_ok());
    Ok(())
}

/// The same for a checkpoint.
#[kani::proof]
#[kani::unwind(34)]
fn a_checkpoint_signature_covers_every_field() -> Read {
    checkpoint_message_reads_back(None)?;
    checkpoint_message_reads_back(Some(kani::any()))
}

fn checkpoint_message_reads_back(bundle: Option<[u8; 32]>) -> Read {
    let (seq, time): (u64, u64) = kani::any();
    let (log, end): ([u8; 32], [u8; 32]) = kani::any();
    let signer: [u8; 16] = kani::any();
    let message = checkpoint_message(
        LogId::from_bytes(log),
        seq,
        &end,
        time,
        bundle.as_ref(),
        KeyId::from_bytes(signer),
    )?;
    let mut dec = WireDecoder::new(&message);
    next_is(&mut dec, b"logato.v1.checkpoint\0")?;
    next_is(&mut dec, &log)?;
    assert!(dec.read_u64()? == seq);
    next_is(&mut dec, &end)?;
    assert!(dec.read_u64()? == time);
    assert!(dec.read_bool()? == bundle.is_some());
    if let Some(bundle) = bundle {
        next_is(&mut dec, &bundle)?;
    }
    assert!(dec.read_id16()? == signer);
    assert!(dec.finish().is_ok());
    Ok(())
}

/// The same for the record of a removed range.
#[kani::proof]
#[kani::unwind(34)]
fn a_removed_range_signature_covers_every_field() -> Read {
    let (from, to, count, time): (u64, u64, u64, u64) = kani::any();
    let (log, prev, end, bundle): ([u8; 32], [u8; 32], [u8; 32], [u8; 32]) = kani::any();
    let signer: [u8; 16] = kani::any();
    let message = pruned_message(
        LogId::from_bytes(log),
        from,
        to,
        &prev,
        &end,
        count,
        &bundle,
        time,
        KeyId::from_bytes(signer),
    )?;
    let mut dec = WireDecoder::new(&message);
    next_is(&mut dec, b"logato.v1.pruned-range\0")?;
    next_is(&mut dec, &log)?;
    assert!(dec.read_u64()? == from);
    assert!(dec.read_u64()? == to);
    next_is(&mut dec, &prev)?;
    next_is(&mut dec, &end)?;
    assert!(dec.read_u64()? == count);
    next_is(&mut dec, &bundle)?;
    assert!(dec.read_u64()? == time);
    assert!(dec.read_id16()? == signer);
    assert!(dec.finish().is_ok());
    Ok(())
}

/// Any stored entry with a 4-byte payload reads back exactly as it was written.
#[kani::proof]
#[kani::unwind(66)]
fn a_stored_entry_reads_back_the_same() {
    let payload: [u8; 4] = kani::any();
    let entry = SignedAuditEntry {
        payload_bytes: payload.to_vec(),
        severity: any_severity(),
        payload_mode: any_mode(),
        signature: kani::any(),
        ..any_entry()
    };
    let bytes = ManuallyDrop::new(entry.to_canonical_bytes());
    let read = bytes
        .as_ref()
        .map(|b| SignedAuditEntry::from_canonical_bytes(b));
    let read = ManuallyDrop::new(read);
    assert!(matches!(&*read, Ok(Ok(read)) if *read == entry));
}

/// The message an archive's signature covers holds every header field and every entry's hash. Two
/// entries.
#[kani::proof]
#[kani::unwind(34)]
fn an_archive_signature_covers_every_field() -> Read {
    let bundle = AuditBundle {
        log_id: LogId::from_bytes(kani::any()),
        from_seq: kani::any(),
        to_seq: kani::any(),
        first_timestamp_ms: kani::any(),
        last_timestamp_ms: kani::any(),
        prev_hash: kani::any(),
        end_hash: kani::any(),
        entries: vec![any_entry(), any_entry()],
        bundle_hash: [0; 32],
        signer_key_id: KeyId::from_bytes(kani::any()),
        signature: [0; 64],
    };
    let message = bundle.message()?;
    let mut dec = WireDecoder::new(&message);
    next_is(&mut dec, b"logato.v1.bundle\0")?;
    next_is(&mut dec, bundle.log_id.as_bytes())?;
    assert!(dec.read_u64()? == bundle.from_seq);
    assert!(dec.read_u64()? == bundle.to_seq);
    assert!(dec.read_u64()? == bundle.first_timestamp_ms);
    assert!(dec.read_u64()? == bundle.last_timestamp_ms);
    next_is(&mut dec, &bundle.prev_hash)?;
    next_is(&mut dec, &bundle.end_hash)?;
    assert!(dec.read_id16()? == *bundle.signer_key_id.as_bytes());
    for entry in &bundle.entries {
        next_is(&mut dec, &entry.entry_hash)?;
    }
    assert!(dec.finish().is_ok());
    Ok(())
}

fn any_entry() -> SignedAuditEntry {
    SignedAuditEntry {
        seq: kani::any(),
        log_id: LogId::from_bytes(kani::any()),
        timestamp_ms: kani::any(),
        severity: AuditSeverity::Info,
        payload_mode: AuditPayloadMode::Encrypted,
        prev_hash: kani::any(),
        signer_key_id: KEY,
        payload_bytes: Vec::new(),
        entry_hash: kani::any(),
        signature: [0; 64],
    }
}

fn any_checkpoint() -> AuditCheckpoint {
    AuditCheckpoint {
        log_id: LogId::from_bytes(kani::any()),
        end_seq: kani::any(),
        end_hash: kani::any(),
        created_at_ms: 0,
        bundle_hash: None,
        signer_key_id: KEY,
        signature: [0; 64],
    }
}

fn any_range() -> PrunedRangeSummary {
    PrunedRangeSummary {
        log_id: LogId::from_bytes(kani::any()),
        from_seq: kani::any(),
        to_seq: kani::any(),
        prev_hash: kani::any(),
        end_hash: kani::any(),
        entry_count: 0,
        bundle_hash: [0; 32],
        pruned_at_ms: 0,
        signer_key_id: KEY,
        signature: [0; 64],
    }
}

/// A log that verifies has no gap, no repeat, no reordering and no foreign entry: each entry
/// follows the one before it, starting from the checkpoint or from nothing. Three entries.
#[kani::proof]
#[kani::unwind(34)]
#[kani::stub(SignedAuditEntry::verify, entry_is_signed)]
#[kani::stub(AuditCheckpoint::verify, checkpoint_is_signed)]
#[kani::stub(crate::crypto::same, equal)]
#[kani::stub(std::fmt::format, no_text)]
fn a_verified_log_is_unbroken() {
    let entries = [any_entry(), any_entry(), any_entry()];
    let anchor = kani::any::<bool>().then(any_checkpoint);
    let checked = ManuallyDrop::new(verify_audit_chain(&entries, anchor.as_ref(), &[], resolve));
    kani::cover!(checked.is_ok(), "some log passes");
    if let Ok(tip) = &*checked {
        let start = anchor
            .as_ref()
            .map_or((0, [0; 32]), |a| (a.end_seq, a.end_hash));
        let (mut seq, mut hash) = start;
        for entry in &entries {
            assert!(entry.seq > seq && entry.seq - seq == 1);
            assert!(equal(&entry.prev_hash, &hash));
            assert!(entry.log_id == entries[0].log_id);
            (seq, hash) = (entry.seq, entry.entry_hash);
        }
        assert!(anchor.is_none_or(|a| a.log_id == entries[0].log_id));
        assert!((tip.tip_seq, tip.tip_hash) == (seq, hash));
    }
}

/// Following removed ranges always ends, and only ever moves along signed ranges that join up
/// exactly, with no gap and no step backwards. Three ranges.
#[kani::proof]
#[kani::unwind(5)]
#[kani::stub(crate::crypto::same, equal)]
#[kani::stub(std::fmt::format, no_text)]
fn removed_ranges_join_up() {
    let ranges = [any_range(), any_range(), any_range()];
    let (start, first, target): (u64, [u8; 32], u64) = kani::any();
    let (mut seq, mut hash) = (start, first);
    let followed = ManuallyDrop::new(bridge_pruned(&mut seq, &mut hash, target, &ranges));
    kani::cover!(followed.is_ok() && seq > start, "some range is followed");
    if followed.is_ok() {
        // Walk the same steps independently. Each one must be a range that begins where the
        // last one ended.
        let (mut at, mut link) = (start, first);
        for _ in 0..3 {
            if at < target
                && let Some(range) = ranges.iter().find(|r| {
                    r.from_seq == at && r.from_seq <= r.to_seq && equal(&r.prev_hash, &link)
                })
            {
                assert!(range.to_seq < u64::MAX);
                (at, link) = (range.to_seq + 1, range.end_hash);
            }
        }
        assert!(at == seq && equal(&link, &hash));
        assert!(seq >= start);
    }
}

/// A gap in a log passes only if a signed range of the same log covers all of it. One entry and one
/// range.
#[kani::proof]
#[kani::unwind(34)]
#[kani::stub(SignedAuditEntry::verify, entry_is_signed)]
#[kani::stub(AuditCheckpoint::verify, checkpoint_is_signed)]
#[kani::stub(PrunedRangeSummary::verify, range_is_signed)]
#[kani::stub(crate::crypto::same, equal)]
#[kani::stub(std::fmt::format, no_text)]
fn a_gap_needs_a_signed_range() {
    let (start, entries, ranges) = (any_checkpoint(), [any_entry()], [any_range()]);
    let checked = ManuallyDrop::new(verify_audit_chain(&entries, Some(&start), &ranges, resolve));
    if checked.is_ok() {
        let (entry, range) = (&entries[0], &ranges[0]);
        assert!(range.log_id == entry.log_id && start.log_id == entry.log_id);
        let follows = |seq: u64, hash: &[u8; 32], next: u64, prev: &[u8; 32]| {
            next > seq && next - seq == 1 && equal(hash, prev)
        };
        let direct = follows(start.end_seq, &start.end_hash, entry.seq, &entry.prev_hash);
        let covered = follows(
            start.end_seq,
            &start.end_hash,
            range.from_seq,
            &range.prev_hash,
        ) && range.from_seq <= range.to_seq
            && follows(range.to_seq, &range.end_hash, entry.seq, &entry.prev_hash);
        kani::cover!(direct, "an unbroken log passes");
        kani::cover!(covered, "a covered gap passes");
        assert!(direct || covered);
    }
}
