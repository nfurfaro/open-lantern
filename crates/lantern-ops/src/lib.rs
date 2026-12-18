//! Pure deterministic core, 32B salted anti-entropy sync digests, self-signed ops wire codecs,
//! encrypted white-noise `.bfferry` bundles, and WAL snapshot MAC for Blackfeather v2
//! Neighborhood Blackout Operations (`lantern-ops`, Spine 5).
//!
//! Strictly pure and deterministic:
//! - `#![forbid(unsafe_code)]`
//! - Zero `HashMap`/`HashSet` (`BTreeMap`/`BTreeSet` only)
//! - Zero wall-clock (`SystemTime`/`Instant`) and zero ambient RNG (`OsRng`/`thread_rng`)
//! - Zero upward or sideways crate dependencies

#![forbid(unsafe_code)]

pub mod codebook;
pub mod engine;
pub mod fountain;
pub mod roster;
pub mod snapshot;
pub mod sync;
pub mod types;
pub mod wire;

pub use codebook::QCode;
pub use engine::{
    CommittedOpsStore, OpsConfig, OpsState, StagedOpsDelta, pair_gt_u32, pair_gt_u64, pair_lt_u32,
    pair_lt_u64, project_clock, project_view, select_author_post_slot, select_hub_guest_slot,
    select_hub_guest_slot_live, sidelined_peers, slot_reuse_priority, split_by_standing, step,
};
pub use fountain::{
    DEFAULT_FOUNTAIN_CHUNK_SIZE, DOMAIN_V2_OPS_FOUNTAIN_DEGREE, DOMAIN_V2_OPS_FOUNTAIN_INDEX,
    DOMAIN_V2_OPS_FOUNTAIN_TAG, FOUNTAIN_DROPLET_HEADER_LEN, FOUNTAIN_DROPLET_TAG_V1,
    FountainDecoder, FountainDropletV1, FountainEncoder, FountainError, MAX_FOUNTAIN_BUNDLE_LEN,
    MAX_FOUNTAIN_CHUNK_SIZE, MAX_FOUNTAIN_DROPLET_LEN, derive_soliton_degree,
    derive_soliton_indices, fountain_bundle_tag4, fountain_chunk_count,
};
pub use roster::{
    EffectiveRoster, MAX_ROSTER_VOUCHES_PER_VOUCHER, MAX_SELF_BURN_COMMITS_PER_PEER,
    RosterVouchEdges, SelfBurnCommits, VouchRejection, compute_effective_roster,
};
pub use snapshot::{
    MAX_SNAPSHOT_PAYLOAD_LEN, SNAPSHOT_HEADER_LEN, SNAPSHOT_MAC_LEN, SNAPSHOT_MAGIC, SnapshotError,
    open_snapshot, seal_committed_snapshot, seal_pending_snapshot,
};
pub use sync::{
    bucket_contribution, bucket_index, compact_op_log, compute_repair_ops, compute_repair_pq_burns,
    compute_sub_bucket_repair_ops, compute_sub_bucket_repair_pq_burns, compute_sync_digest,
    compute_sync_sub_digest, pq_burn_op_hash, sub_bucket_index,
};
pub use types::{
    BlobHash, BlobPinEntry, BlobPinRecord, BlobPinView, BoardKey, BulletinRecord, BulletinView,
    ChannelAuthMode, CheckInRecord, CheckInView, ClearQuarantineAction, ClockBadge,
    DEFAULT_MAX_BLOBS_PER_MEMBER, DEFAULT_MAX_EPOCH_STEP_DAYS, DEFAULT_MAX_GUESTS_PER_HUB,
    DEFAULT_MAX_POST_SLOTS, DEFAULT_MAX_TEAMS_PER_HUB, DOMAIN_V2_OPS_FERRY_KEY,
    DOMAIN_V2_OPS_FLOCK, DOMAIN_V2_OPS_STATE_MAC, DOMAIN_V2_OPS_SYNC_BUCKET, DOMAIN_V2_OPS_TX_ID,
    DOMAIN_V2_OPS_TX_SIG, FlockTag, GeoPoint, MAX_ASSIGNED_UNIT_LEN, MAX_BLOB_FILENAME_LEN,
    MAX_BULLETIN_LEN, MAX_GUEST_HANDLE_LEN, MAX_GUEST_NOTE_LEN, MAX_MEMBER_NOTE_LEN,
    MAX_POST_BODY_LEN, MAX_POST_CONTACT_LEN, MAX_POST_PLACE_LEN, MAX_TEAM_CALLSIGN_LEN,
    MAX_TEAM_SECTOR_LEN, MAX_TX_ATOMS, MAX_WIRE_GUEST_SLOT, OpHash, OpsAlarmReason, OpsAtom,
    OpsEffect, OpsEvent, PeerId, PostAssignmentRecord, PostKind, PostLifecycleView, PostSlotRecord,
    PostVersion, PostView, ProjectedView, RowVersion, SubjectKey, TaskState, TeamCheckInRecord,
    TeamKey, TeamView, TrustBadge, Urgency, ValidationError, WelfareStatus, team_overdue_minutes,
};
pub use wire::{
    ATOM_TAG_ASSIGN_POST, ATOM_TAG_CLOSE_POST, ATOM_TAG_DISMISS_QUARANTINED,
    ATOM_TAG_GUEST_CHECKIN, ATOM_TAG_GUEST_DISPOSITION_V2, ATOM_TAG_MARK_ANSWERED,
    ATOM_TAG_MEMBER_CHECKIN, ATOM_TAG_OPEN_POST, ATOM_TAG_OPEN_POST_V2, ATOM_TAG_PIN_BLOB,
    ATOM_TAG_SET_BULLETIN, ATOM_TAG_TEAM_CHECKIN, AtomStanding, DEFAULT_MAX_HALF_SLOTS,
    DOMAIN_V2_OPS_HUB_BEACON, DOMAIN_V2_OPS_HUB_LINK_GRANT, DOMAIN_V2_OPS_HUB_SAS,
    DOMAIN_V2_OPS_ROSTER_VOUCH, FERRY_SALT_LEN, FERRY_TAG_LEN, FerryBundleContents,
    GUEST_DISPOSITION_V2_ATOM_LEN, HUB_LINK_GRANT_V1_LEN, HubBeaconV1, HubLinkGrantV1,
    MAX_FERRY_BURN_COUNT, MAX_FERRY_DECOMPRESSED_LEN, MAX_FERRY_TX_COUNT, MAX_HUB_PETNAME_LEN,
    MAX_WIRE_POST_SLOT, MAX_WIRE_TEAM_SLOT, OPS_TAG_HUB_BEACON_V1, OPS_TAG_HUB_LINK_GRANT_V1,
    OPS_TAG_PQ_AUTH_V1, OPS_TAG_PQ_BURN_V1, OPS_TAG_RAW_HALF_V1, OPS_TAG_ROSTER_VOUCH_V1,
    OPS_TAG_SIGNED_TX_V1, OPS_TAG_SYNC_DIGEST_V1, OPS_TAG_SYNC_SUB_DIGEST_V1, OpsAtomWire,
    OpsHalfReassembler, OpsTxHalfV1, OpsWireFrame, PQ_AUTH_OVERHEAD_LEN, PQ_BURN_V1_LEN,
    PQ_BURN_V1_VERSION, PqBurnRevocationV1, RAW_HALF_HEADER_LEN, ROSTER_VOUCH_FLAG_HAS_PQ_COMMIT,
    ROSTER_VOUCH_FLAG_IS_COORD, ROSTER_VOUCH_FLAG_IS_HUB, ROSTER_VOUCH_V1_MAX_LEN,
    ROSTER_VOUCH_V1_MIN_LEN, RosterVouchV1, SIGNED_TX_HEADER_LEN, SIGNED_TX_MAX_ATOMS_BYTES,
    SIGNED_TX_MAX_LEN, SIGNED_TX_SIG_LEN, SYNC_DIGEST_V1_LEN, SYNC_SUB_DIGEST_V1_LEN,
    SignedOpsTxV1, SyncDigestV1, SyncSubDigestV1, WireError, decode_wire_frame_with_auth,
    deterministic_link_winner, deterministic_link_winner_with_peers, encode_tx_for_mtu,
    encode_tx_for_mtu_pq, hub_sas_words, open_ferry_bundle, open_ferry_bundle_with_burns,
    open_pq_auth_frame, seal_ferry_bundle, seal_ferry_bundle_with_burns,
    seal_ferry_bundle_with_burns_and_salt, seal_ferry_bundle_with_salt, seal_pq_auth_frame,
};
