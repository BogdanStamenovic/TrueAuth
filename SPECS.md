# TrueAuth Draft Specification and Capability Roadmap

> **Document status:** design draft; no conforming implementation exists.
>
> **Draft protocol identifier:** `trueauth/1`

This document defines the proposed TrueAuth security model, canonical data
formats, release history, human-fingerprint construction, peer evidence model,
network protocols, local application behavior, known friction points, and
unordered capability roadmap.

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHOULD**, **SHOULD NOT**,
and **MAY** are to be interpreted as normative requirements for a future
`trueauth/1` implementation.

Nothing in this document claims that peer observation proves code safety. A
TrueAuth observation means only that a peer states it saw a particular
content-addressed record.

## 1. Goals and security boundaries

### 1.1 Goals

TrueAuth is intended to:

1. Preserve a project-specific append-only history across independently operated
   user devices.
2. Detect rollback, same-version replacement, equivocation, unexpected policy
   changes, local immutable-file drift, and competing successor releases.
3. Remain useful after all configured publisher signing keys and the project's
   repository, DNS, and download hosting are compromised.
4. Give users transparent evidence about how widely and how long a release has
   been observed.
5. Provide a deterministic, independently reproducible human fingerprint linked
   to cited physical measurements when exact matches are available.
6. Operate per project without requiring a global TrueAuth blockchain or global
   release ordering.
7. Discover peers on local networks, the clearnet, and Tor while authenticating
   records independently of discovery.

### 1.2 Non-goals

TrueAuth does not and MUST NOT claim to:

- prove that code is correct, reviewed, reproducibly built, or non-malicious;
- infer a real-world human identity from a peer key;
- know the size or majority of an open network;
- make a six-digit number collision-resistant;
- defeat a global network adversary, complete eclipse, or sufficiently funded
  Sybil population;
- secure initial enrollment when all sources are already malicious;
- repair a compromised TrueAuth binary, kernel, filesystem, or second device;
- act as a package manager or install updates in version 1;
- establish scientific consensus merely because a number occurs in a dataset.

### 1.3 Core threat model

The principal attacker MAY control:

- every publisher private key;
- all project repository and release-hosting accounts;
- project DNS and normal web infrastructure;
- an arbitrary number of peers, subject only to the selected peer-work floor;
- some discovery seeds and relays;
- newly generated releases and believable source changes.

The design assumes that before this compromise a meaningful population enrolled,
retained authentic history, and remained capable of reaching at least some
honest peers. Existing clients also retain their own highest pinned checkpoint.

If that assumption fails, TrueAuth can display evidence but cannot establish an
authentic starting history.

### 1.4 Security interpretation

A future UI MUST distinguish these properties:

- **Cryptographically valid:** encoding, hashes, lineage constraints, and
  configured publisher signatures validate.
- **Locally consistent:** the statement does not contradict retained local state.
- **Observed:** one or more qualified peers signed observations of the statement.
- **Evidence grade:** configured observation, time, continuity, and diversity
  requirements are met.
- **Reviewed/safe:** outside TrueAuth's protocol and never inferred.

## 2. Cryptographic and encoding profile

### 2.1 Algorithm suite

The initial `trueauth/1` suite MUST use:

| Purpose | Algorithm |
| --- | --- |
| Record identifiers | SHA-256 |
| Merkle leaves/nodes | SHA-256 with domain separation |
| Publisher signatures | Ed25519 |
| Peer signatures | Ed25519 |
| Peer admission work | SHA-256 Hashcash-style nonce search |
| Canonical record encoding | Deterministic CBOR |

Every record MUST carry a `suite` field equal to `trueauth-sha256-ed25519-cbor-1`.
Unknown suites MUST be rejected unless a later compatibility specification
explicitly defines them. Algorithm names MUST NOT be inferred from key length.

### 2.2 Canonical CBOR

Records MUST be encoded with deterministic CBOR using the following profile:

- maps use integer field labels defined by the protocol schema;
- map keys use deterministic CBOR ordering;
- indefinite-length items, floating-point values, CBOR tags, duplicate keys, and
  non-shortest integer encodings are forbidden;
- protocol text fields MUST be valid UTF-8 in NFC form;
- filesystem paths and symlink targets MUST be CBOR byte strings;
- decoders MUST reject trailing bytes after one top-level item;
- signing and hashing MUST use the exact canonical bytes, never decoded objects
  serialized by an implementation-specific encoder.

Golden canonical byte fixtures MUST accompany the eventual specification. A
decoder MUST round-trip a valid record to byte-identical canonical CBOR.

### 2.3 Domain-separated hashing

`H(label, payload...)` is defined as:

```text
SHA256(
  uint16_be(len("trueauth/1/" || label)) ||
  "trueauth/1/" || label ||
  uint64_be(len(payload_0)) || payload_0 ||
  ...
)
```

The required initial labels are:

```text
genesis-record       policy-update       release-core
release-statement    fact-entry          peer-identity
peer-work            observation         peer-receipt
file-leaf            symlink-leaf        merkle-node
empty-tree           manifest-blob       source-snapshot
human-fingerprint    discovery-document
```

An implementation MUST NOT reuse a digest computed under one label as though it
were computed under another label.

### 2.4 Identifiers

- `project_id = H("genesis-record", canonical_genesis_record)`.
- `policy_id = H("policy-update", canonical_policy_update_body)`.
- `release_core_id = H("release-core", canonical_release_core)`.
- `release_statement_id = H("release-statement", canonical_statement_body)`;
  signatures are excluded from the ID but sign this ID.
- `fact_id = H("fact-entry", canonical_fact_entry)`.
- `peer_id = H("peer-identity", project_id, peer_public_key)`.
- Other record IDs follow the matching label and canonical unsigned body.

IDs MUST be rendered as lowercase, unpadded base32 in user-facing protocol
locations. The CLI MAY additionally show hexadecimal SHA-256 for conventional
tool interoperability. Parsers MUST reject mixed case and non-canonical padding.

## 3. Record envelope and limits

Every top-level record MUST contain:

| Field | Meaning |
| --- | --- |
| `record_type` | One of the record types defined below |
| `protocol` | Exact string `trueauth/1` |
| `suite` | Exact initial suite identifier |
| `project_id` | Omitted only in `GenesisRecord`; otherwise 32 bytes |
| `body` | Type-specific canonical map |
| `signatures` | Type-specific canonical signature array, possibly empty |

Unless a smaller type limit applies:

- a single record MUST NOT exceed 1 MiB;
- a single text field MUST NOT exceed 16 KiB;
- an address MUST NOT exceed 512 bytes;
- a signature array MUST NOT contain more than 64 entries;
- unknown required fields MUST cause rejection;
- unknown explicitly extension-scoped fields MUST be retained when forwarding
  but MUST NOT affect version 1 validation;
- duplicate logical keys, signatures, file paths, or signer IDs MUST be rejected.

Large file manifests and source evidence are content-addressed blobs, not inline
record fields. Their uncompressed size MUST be declared before transfer.

## 4. Core record types

### 4.1 `GenesisRecord`

`GenesisRecord` creates a project and has no `project_id` field because its
canonical hash becomes the project ID.

Required body fields:

| Field | Validation |
| --- | --- |
| `project_name` | UTF-8 NFC, 1–128 bytes |
| `created_at` | Informational RFC 3339 UTC timestamp; not trusted time |
| `publisher_keys` | 1–64 unique Ed25519 public keys with stable key labels |
| `publisher_threshold` | Integer from 1 through key count |
| `tree_profile` | Canonical Linux tree profile and exclusions |
| `bootstrap_hints` | 0–64 typed addresses/origins |
| `recommended_peer_work_bits` | Integer 0–255 |
| `fact_source_policy` | Allowlisted source connector IDs and versions |
| `default_network_profile` | `clearnet`, `tor`, or `hybrid`; default `hybrid` |
| `default_evidence_profile` | Default `medium` |

Genesis MUST be signed by at least its declared publisher threshold. This
signature is useful evidence but does not solve malicious first enrollment.

### 4.2 `PolicyUpdate`

A policy update modifies future publisher keys, threshold, bootstrap hints,
recommended work, fact connectors, or defaults.

Required body fields:

- `sequence`, beginning at 1 and increasing exactly by one;
- `previous_policy_id`, or the `project_id` for the first update;
- `effective_after_release`, naming a release on the currently pinned branch;
- a complete replacement policy rather than a partial merge;
- `reason`, informational and limited to 4 KiB.

The update MUST satisfy the publisher threshold active immediately before it.
Clients MUST retain old policies and MUST display publisher-key or threshold
changes. A project update MUST NOT lower a user's local peer-work or evidence
minimum. Competing valid policy updates MUST be retained as a policy fork.

### 4.3 `ReleaseCore`

Required fields:

| Field | Validation |
| --- | --- |
| `sequence` | Unsigned 64-bit integer; genesis release is 0 |
| `version_label` | Informational UTF-8 NFC string, 1–128 bytes |
| `previous_release_core_id` | Null only at sequence 0; otherwise exactly one known predecessor |
| `policy_id` | Policy that authorizes the statement |
| `tree_root` | 32-byte canonical Merkle root |
| `manifest_blob_id` | Hash of the canonical file manifest blob |
| `manifest_uncompressed_size` | Maximum 256 MiB in version 1 |
| `release_notes` | Publisher claim, UTF-8, maximum 64 KiB |
| `created_at` | Informational UTC timestamp; not authoritative |

Sequence MUST equal predecessor sequence plus one. Two cores with the same
predecessor are competing successors even if their version labels differ. Two
different cores using the same version label MUST trigger a same-version
conflict warning.

### 4.4 `ReleaseStatement`

The statement body MUST contain:

- the complete canonical `ReleaseCore` or its ID plus independently available
  canonical bytes;
- `fingerprint_mode`: `short`, `standard`, or `strong`;
- one, three, or seven ordered `fingerprint_bindings` respectively;
- an optional publisher metadata map limited to 16 KiB.

Each binding MUST be either:

- `fact`: derived number, `fact_id`, and committed `FactEntry`; or
- `raw`: derived number and an explicit `no_exact_fact` reason code.

The statement ID MUST be signed by the active M-of-N Ed25519 publisher threshold.
Signatures MUST be sorted by publisher key ID, unique, and exactly 64 bytes. Extra
valid signatures MAY be added without changing the statement ID.

### 4.5 `FactEntry`

Required fields:

| Field | Purpose |
| --- | --- |
| `connector_id` / `connector_version` | Deterministic ingestion implementation |
| `source_uri` | Stable HTTPS or dataset identifier |
| `source_version` | Dataset release/version identifier |
| `source_title` | Human-readable source name |
| `retrieved_at` | Informational retrieval time |
| `source_snapshot_id` | Domain-separated digest of retained source evidence |
| `quantity_name` | What was measured |
| `value_text` | Exact source representation |
| `normalized_integer` | Canonical unsigned integer used for matching |
| `unit` | Exact source unit; MUST NOT be inferred |
| `conditions` | Location, time, population, uncertainty, and method as available |
| `citation` | DOI, standards reference, or dataset row identifier |
| `license` | Source reuse terms or `unknown` |

Version 1 exact matching compares the derived integer with
`normalized_integer`. A connector MUST NOT manufacture matches through unit
conversion, rounding, truncation, removal of a decimal point, or changing
significant figures. Only an integer explicitly represented by the source, after
removing permitted visual digit grouping separators and leading plus signs, is
eligible. Negative numbers and non-integers are ineligible in version 1.

Automatic ingestion adds entries only to the developer's candidate index. A
publisher chooses and commits the entry. Peers verify canonical consistency and
the committed snapshot digest; they cannot infer scientific truth from this.

### 4.6 `PeerIdentityStamp`

Required fields:

- `peer_public_key`: project-specific Ed25519 public key;
- `work_nonce`: unsigned 64-bit integer;
- `work_bits_claimed`: unsigned integer;
- `created_at`: informational only;
- optional reachable multiaddresses, maximum 32.

Work digest:

```text
work_digest = H(
  "peer-work",
  project_id,
  peer_public_key,
  uint64_be(work_nonce)
)
```

`work_bits_claimed` MUST equal the number of leading zero bits in `work_digest`.
A peer qualifies locally only if this value meets the user's effective minimum.
The effective minimum is the maximum of the user's configured floor and the
project recommendation accepted at enrollment. Later project updates cannot
reduce it without explicit user approval.

Additional work MUST be displayed but MUST NOT give additional vote weight.

### 4.7 `ObservationRecord`

An observation body MUST contain:

- `peer_id`;
- `observed_record_id` and its record type;
- `peer_observation_sequence`, increasing exactly by one;
- `previous_observation_id`, null only for sequence zero;
- `peer_reported_at`, informational and untrusted;
- the observer's currently known release branch tips;
- one Ed25519 signature by that project-specific peer identity.

An observation asserts existence/receipt only. It MUST NOT contain or imply
`approved`, `reviewed`, `safe`, or equivalent protocol semantics.

### 4.8 `PeerReceipt`

A receipt provides corroboration that one peer saw another peer's signed state.
It MUST contain:

- issuing `peer_id` and subject `peer_id`;
- subject `ObservationRecord` ID;
- issuer's local receipt time, explicitly non-authoritative;
- issuer's previous receipt-chain ID;
- one issuer signature.

Receipts from non-qualified identities MUST NOT count toward evidence grades.
Mutually signing Sybil identities remains possible; continuity is a cost and
diversity signal, not proof of human independence.

## 5. Canonical Linux file tree

### 5.1 Enrollment root and rules

The local installation root is user configuration and is not part of a project
record. `tree_profile` declares included relative paths and explicit exclusions.
Matching MUST operate on raw Linux path bytes. Patterns MUST use a versioned
TrueAuth matcher rather than host shell glob semantics.

Paths MUST:

- be relative and non-empty;
- use `/` as separator;
- contain no NUL, empty component, `.` component, or `..` component;
- be unique as raw byte strings;
- be sorted by unsigned bytewise lexical order.

### 5.2 Supported entries

Version 1 supports:

- regular files, committing raw content, size, and whether any executable bit is
  set;
- symbolic links, committing the raw link target bytes;
- directories, represented implicitly by child paths.

Ownership, timestamps, non-executable permission bits, ACLs, extended
attributes, sparse layout, and filesystem inode numbers are not committed in
version 1.

Sockets, FIFOs, devices, hard-link identity, mount crossings, path races, and
entries changing while scanned MUST cause verification failure. Implementations
SHOULD use descriptor-relative, no-follow filesystem operations and MUST detect
changes between metadata and content reads.

### 5.3 Leaf and node construction

Regular-file leaf:

```text
H(
  "file-leaf",
  path_bytes,
  executable_byte,
  uint64_be(file_size),
  SHA256(file_bytes)
)
```

Symlink leaf:

```text
H("symlink-leaf", path_bytes, target_bytes)
```

Leaves are sorted by path. Parent levels pair adjacent nodes:

```text
H("merkle-node", left_digest, right_digest)
```

An unpaired final node MUST be promoted unchanged. The empty tree root is
`H("empty-tree", empty)`. File manifests MUST include type, path, executable
state, size, content digest or symlink target, and leaf digest.

### 5.4 Verified diffs

Two valid manifests permit deterministic path-level comparison:

- path only in old manifest: removed;
- path only in new manifest: added;
- same path with different type or leaf digest: changed;
- same leaf digest: unchanged.

Release notes MUST be labeled publisher claims. Full line-level diffs require
artifact contents and are outside the version 1 core protocol.

## 6. Human physical-fact fingerprint

### 6.1 Dependency ordering

The fingerprint MUST be derived from `release_core_id`, which excludes the fact
binding and signatures. The selected binding is then included in the
`ReleaseStatement`, whose ID is signed. This ordering prevents a circular hash.

### 6.2 Exact formula

For zero-based chunk index `i`:

```text
chunk_digest = H(
  "human-fingerprint",
  release_core_id,
  uint32_be(i)
)

fingerprint_number = OS2IP-BE(chunk_digest) mod 1_000_000
display = six-digit, zero-padded decimal
```

Required chunk counts:

- `short`: 1, default;
- `standard`: 3;
- `strong`: 7.

The numbers MUST be independently derived; a fact match MUST NOT influence the
release core or the number. If multiple eligible facts match, the publisher MAY
choose one, but that exact choice is committed and signed.

### 6.3 Verification

A verifier MUST:

1. Recompute the canonical release core and its ID.
2. Recompute every required number.
3. Verify that binding numbers equal recomputed numbers.
4. For `fact`, validate `FactEntry`, its ID, snapshot digest, and exact integer
   equality.
5. For `raw`, confirm the number and display the fallback honestly.
6. Verify the release statement ID and publisher threshold signatures.

The full release core ID MUST remain available beside the mnemonic. A UI MUST
warn that Short mode is deliberately grindable and MUST NOT call it secure on
its own.

### 6.4 Independent checking

The project MUST publish algorithm prose, canonical fixtures, and test vectors
that do not require the main daemon. A minimal offline verifier SHOULD be
implemented independently from the daemon code path. Manual fact lookup SHOULD
use a separately obtained source or device; checking the fact in the same
potentially compromised UI is not independent.

## 7. Release, policy, and fork behavior

### 7.1 Valid release lineage

A release statement is cryptographically valid only if:

- all canonical and size rules pass;
- its project, policy, predecessor, and sequence are consistent;
- its tree and manifest commitments validate;
- all fingerprint bindings validate;
- the active publisher threshold signs its statement ID.

Validity does not imply local acceptance.

### 7.2 Local checkpointing and rollback

Each client MUST atomically retain:

- its pinned branch tip;
- the highest sequence seen on that branch;
- every known competing branch tip;
- the accepted policy tip;
- local first-seen monotonic and wall-clock data;
- peer evidence used for displayed grades.

A statement below the pinned sequence MUST generate `ROLLBACK`. A different
release at an already known sequence or version label MUST generate `CONFLICT`.
Network unavailability MUST NOT delete or weaken retained checkpoints.

### 7.3 Fork handling

Every independently valid successor MUST be stored subject to resource limits.
The UI MUST show evidence separately for each branch. It MUST NOT automatically
switch the pinned branch based on publisher signatures, peer count, or evidence
grade. `fork pin` requires an explicit user action naming the target release ID
and displaying the discarded continuity assumptions.

### 7.4 Key compromise and rotation

Threshold signing reduces ordinary compromise probability but the security model
assumes all keys may be stolen. Key rotation is therefore a visible policy event,
not proof of recovery. A client MUST warn when keys or thresholds change and show
how long the new policy has been observed.

## 8. Peer evidence and grades

### 8.1 Sampling terminology

TrueAuth MUST say `sampled peers`, never `the network`, when displaying ratios.
The denominator is the set of distinct, work-qualified peer identities that
responded to the relevant randomized sampling window. Multiple addresses for the
same peer ID count once.

An observation can count only if the peer identity and work stamp validate and
the observation chain has no equivocation at the same sequence.

### 8.2 Time semantics

Remote timestamps are untrusted. A local observation delay begins when the local
daemon first validates the record and MUST use a monotonic clock where possible.
Restart-safe wall-clock data MAY supplement it but MUST NOT move first-seen time
backward after clock changes.

Corroborated continuity is the span between valid signed observations/receipts
retained across qualified peers. It is shown as community evidence. Strong-grade
local waiting periods cannot be bypassed by remote old timestamps.

### 8.3 Built-in profiles

The version 1 presets are:

| Profile | Qualified observers | Sample ratio | Local delay | Corroborated continuity | Bootstrap origins |
| --- | ---: | ---: | ---: | --- | ---: |
| Extra Low | 1 | none | none | none | 1 |
| Low | 3 | greater than 1/2 | 24 hours | none | 1 |
| Medium | 10 | at least 2/3 | 72 hours | 5 peers spanning at least 30 days | 2 |
| High | 25 | at least 3/4 | 7 days | 15 peers spanning at least 90 days | 3 |

Medium is the default. Projects MAY recommend a profile but MUST NOT silently
weaken local configuration.

A bootstrap origin is a separately configured starting source, not necessarily
an independent operator. Examples include distinct manifest seeds, DNS/well-known
origins, onion seeds, and user-imported peer addresses. Implementations MUST show
the origins counted.

### 8.4 Conflict override

If the client knows two valid successors of the same predecessor, both branches
receive evidence breakdowns but the project state is `CONFLICT`. The normal grade
MUST NOT conceal or replace that state.

### 8.5 Required evidence display

The UI and local API MUST expose:

- total sampled and qualifying identities;
- exact sample ratio and sampling window;
- required and observed work bits for every counted peer;
- local first-seen time and remaining delay;
- corroborated continuity inputs;
- counted bootstrap origins and network profile;
- conflicting records and branch tips;
- every unmet condition for the selected profile.

No percentage called `trust`, `safety`, or `probability safe` may be computed.

## 9. Networking and discovery

### 9.1 General rules

Each project forms a separate logical overlay keyed by `project_id`. Transport
infrastructure MAY be shared, but release histories, peer identities, work, and
scores MUST remain project-specific.

Discovery is untrusted. A discovered address MUST NOT authorize a project,
record, peer identity, or branch. All exchanges MUST use authenticated libp2p
sessions and validate content-addressed records.

### 9.2 libp2p protocol identifiers

Version 1 reserves:

```text
/trueauth/1/hello
/trueauth/1/heads
/trueauth/1/records
/trueauth/1/blobs
/trueauth/1/observations
```

The project ID MUST be included in the first request and response. A peer MUST
close a stream that attempts to mix projects or exceeds negotiated resource
limits.

### 9.3 Framing and messages

Streams use unsigned-varint length-prefixed canonical CBOR frames. The maximum
frame is 1 MiB. Blob chunks are at most 256 KiB and MUST declare blob ID, total
size, offset, and chunk digest.

Required message families:

- `Hello`: protocol/suite list, project ID, peer stamp, limits, and capabilities;
- `HeadsRequest/Response`: known release, policy, observation, and receipt tips;
- `GetRecords/Records`: bounded content-ID request and canonical records;
- `GetBlob/BlobChunk`: range-based manifest/source/artifact retrieval;
- `Announce`: bounded list of newly available content IDs;
- `Error`: stable code and non-sensitive detail.

Unknown messages MUST be rejected without disconnecting unrelated projects.
Peers MUST apply request budgets, timeouts, concurrency limits, and duplicate
suppression.

### 9.4 Clearnet discovery

The clearnet profile SHOULD support:

- mDNS for the project-specific service namespace on local networks;
- a Kademlia rendezvous key derived as
  `H("discovery-document", project_id, "kad-rendezvous")`;
- signed manifest bootstrap multiaddresses;
- DNS SRV `_trueauth._tcp.<domain>` and TXT `_trueauth.<domain>` hints;
- HTTPS `/.well-known/trueauth/<project_id>.cbor` discovery documents;
- libp2p Identify, AutoNAT, circuit relay reservations, and direct connection
  upgrade/hole punching where supported.

DNSSEC and HTTPS increase transport assurance but do not replace record
authentication. Old bootstrap hints SHOULD remain available locally after a
policy update so a compromised project cannot instantly erase all prior routes.

### 9.5 Tor discovery

The Tor profile MUST use a separately installed system Tor daemon in version 1.
The daemon connects outbound through SOCKS and uses the authenticated Tor control
interface to create a v3 onion service for each enrolled, seeding project.

- Onion identity keys MUST be project-specific and stored with user-only
  permissions.
- The onion service exists while the TrueAuth user daemon runs.
- Manifest onion seeds start discovery; authenticated peer exchange supplies
  additional onion multiaddresses.
- Tor transport uses TCP streams. Implementations MUST NOT attempt UDP hole
  punching over Tor.
- Failure to access Tor MUST be reported and MUST NOT silently downgrade a
  Tor-only profile to clearnet.

Onion addresses are self-authenticating service locators but do not authorize a
TrueAuth peer until its project-specific peer handshake succeeds.

### 9.6 Hybrid and peer deduplication

Hybrid runs both profiles and is the proposed default. One project peer ID seen
through clearnet and onion addresses counts once. The address set MAY be merged
locally, but implementations SHOULD avoid advertising a clearnet/onion linkage
unless the peer explicitly enables cross-network address publication.

## 10. Local application contract

### 10.1 Process model

The planned reference implementation uses:

- one Go CLI named `trueauth`;
- one per-user systemd service running the same binary in daemon mode;
- one SQLite database in the user's state directory using WAL mode;
- project-specific key material in the user's data directory;
- one Unix socket with user-only filesystem permissions.

The daemon MUST run without root. Enrollments requiring unreadable system files
must fail clearly rather than request persistent privilege.

### 10.2 Local API

The CLI communicates with a versioned JSON request/response API over the Unix
socket. The local API is not the P2P wire format. It MUST include:

- API version and request ID;
- stable error codes;
- project/release/peer IDs as canonical base32 strings;
- evidence components rather than a single opaque score;
- pagination and explicit maximum result counts;
- no private keys, Tor credentials, or raw peer IP history in default output.

Future GUI clients SHOULD use the same API.

### 10.3 Planned CLI surface

The planned commands are:

```text
trueauth project init
trueauth facts sync|search|show
trueauth release create|sign|publish
trueauth enroll
trueauth verify
trueauth status
trueauth releases
trueauth diff
trueauth peers
trueauth fork show|pin
trueauth fingerprint
trueauth inspect-fact
trueauth config get|set
trueauth daemon
```

These interfaces are not implemented. The eventual CLI MUST make destructive or
trust-changing operations explicit and non-interactive only with a specific
release/project ID.

### 10.4 Polling and notifications

New-release discovery defaults to twice per week. Each run MUST apply stable
per-installation random jitter so a project population does not synchronize.
The daemon serves retained records continuously while the user service is active.

Notifications MUST cover:

- new release and its evidence breakdown;
- insufficient evidence and missing conditions;
- local immutable-file drift;
- rollback or same-version replacement;
- competing release or policy fork;
- publisher-key/threshold change;
- Tor-only connectivity failure;
- storage/resource exhaustion affecting evidence.

Desktop notifications SHOULD contain a short summary and direct users to the CLI
for full IDs and evidence. They MUST NOT say `safe update`.

### 10.5 Retention tiers

| Tier | Required retained data |
| --- | --- |
| Records (default minimum) | Genesis, policies, releases, observations, receipts, file manifests, and fact entries |
| Evidence mirror | Records plus retained scientific source evidence |
| Artifact mirror | Evidence mirror plus configured source/binary artifacts |

Compact authenticated history MUST NOT be silently pruned. Optional artifacts
MAY use a declared LRU/storage cap. Any missing historical material MUST remain
represented by its content ID and availability status.

### 10.6 Seeding consent

Enrollment proposes seeding as default-on, but MUST disclose:

- clearnet address visibility;
- possible project-membership inference;
- Tor metadata limitations;
- storage, bandwidth, and initial work cost;
- how to disable serving without deleting local verification state.

## 11. Resource safety and denial-of-service controls

Implementations MUST enforce:

- canonical decoding before signature work where safe;
- strict record, frame, blob, manifest, path, and collection limits;
- per-peer request, byte, CPU, and concurrent-stream budgets;
- timeouts and cancellation for hashing, database, network, and Tor operations;
- content-ID deduplication before storing or forwarding;
- bounded orphan/fork storage with explicit quarantine status;
- validation before gossip amplification;
- database transactions for checkpoint and branch updates;
- crash-safe key and state writes;
- no execution of downloaded files, source evidence, release notes, or URLs;
- safe decompression with declared size and expansion-ratio limits;
- private logging defaults that redact addresses and credentials.

Invalid publisher signatures or insufficient peer work MUST be cheap to reject.
Fact-source ingestion MUST use sandboxable, source-specific parsers and MUST NOT
execute active webpage content.

## 12. Privacy and metadata

Project-specific peer identities prevent automatic cross-project reputation and
reduce correlation. Implementations MUST NOT reuse peer keys or onion identity
keys across projects by default.

TrueAuth cannot hide all metadata:

- clearnet peers see network addresses;
- bootstrap and relay operators may see participation timing;
- onion peers may infer project participation;
- hybrid advertising can link onion and clearnet presence;
- observation records reveal that a peer identity saw a release;
- long-lived continuity deliberately creates a project-scoped pseudonymous
  history.

Telemetry MUST be off by default. Logs MUST provide an address-redacted mode.
Exporting diagnostics MUST require an explicit preview of included peer data.

## 13. Compatibility and protocol evolution

- A record's protocol and suite are immutable.
- Version 1 implementations MUST reject unknown required semantics.
- New optional capabilities MUST be negotiated in `Hello` and cannot alter
  version 1 record meaning.
- A future suite transition requires a signed policy update containing both old
  and new identifiers, plus explicit local user acceptance when the old suite no
  longer validates the new history.
- Old records and their canonical bytes MUST remain verifiable indefinitely.
- Discovery and local APIs may evolve independently from canonical record types.
- Protocol fixtures MUST include valid and invalid examples for every record,
  hash domain, signature threshold, tree shape, fingerprint mode, and fork case.

## 14. Friction and risk register

| Friction or risk | Consequence | Proposed mitigation / honest limitation |
| --- | --- | --- |
| Trust on first use | A new user can enroll an attacker-created history | Mark genesis/checkpoint provisional, show network age/evidence, encourage independent fingerprint acquisition; no claim that TOFU is solved |
| Small initial network | A few Sybils can appear to be a majority | Extra Low/Low warnings, project-bound work, raw sample display, and assumption that protection strengthens only after honest adoption |
| Total publisher-key compromise | Attacker can sign a plausible next release and key rotation | Preserve earlier history, warn on policy changes, expose observation delay and forks; never infer safety from valid signatures |
| Short fingerprint grinding | A six-digit collision is cheap using inert metadata changes | Treat Short as mnemonic only, always expose SHA-256, offer 3/7-fact modes, publish collision warning |
| Compromised local verifier | UI can lie about hashes, peers, and facts | Independent algorithm, fixtures, minimal verifier, second device/source; cannot be solved by the same compromised machine |
| Scientific ambiguity | Same number may describe incompatible quantities | Exact source representation, units, conditions, connector version, committed citation; do not label scientific consensus automatically |
| Source poisoning or disappearance | New index entries may be false and old links may vanish | Allowlisted authoritative connectors, source-content digests, optional snapshots, immutable committed FactEntry, raw fallback |
| Source licensing | Mirroring datasets/pages may violate terms | Record license metadata, retain minimal permitted evidence, make full snapshots an optional tier |
| Unit conversion and rounding | Publisher can manufacture a desired match | Version 1 permits only explicitly represented unsigned integers; no conversion, rounding, decimal removal, or significant-figure change |
| Missing exact fact | Most random six-digit values may not exist in curated sources | Deterministic raw-number fallback; availability of a fact never affects validity or grade |
| Sybil identities | Attacker can inflate observer counts | Project-bound peer work, local difficulty floor, one vote per qualifying key, raw counts; still vulnerable to funded attackers |
| Proof-of-work inequality | Fast hardware makes identities cheaper and penalizes weak devices | Configurable project recommendation/local floor, threshold-only rather than linear weighting, clear resource disclosure |
| Eclipse attack | Client samples only malicious peers | Multiple retained bootstrap origins, clearnet/Tor/hybrid paths, old hints, local checkpointing; global eclipse remains unsolved |
| Unknown global membership | Sample majority may be mistaken for global consensus | Always say sampled peers, publish denominator and collection window, prohibit global-majority claims |
| Fabricated peer age | Sybils cross-sign fake historical timestamps | Local waiting periods cannot use remote timestamps; corroborated continuity is shown only as a limited signal |
| Unreliable clocks | Clock rollback can bypass delays | Monotonic local time, persisted first-seen floor, warnings on clock discontinuity |
| Sparse peer availability | Strong grades remain unreachable for niche projects | Always surface releases with unmet evidence details; profiles warn rather than hide or install |
| Score gaming | Attackers optimize visible inputs | Conjunctive transparent requirements, one qualified identity/one count, conflict override, no opaque percentage |
| Canonical-tree portability | Packaging or filesystem differences yield false drift | Linux-only versioned tree profile, raw path rules, explicit exclusions, canonical fixtures; package adapters deferred |
| Mutable application data | Normal operation changes the tree | Projects must isolate/exclude configuration, caches, logs, and user data; bad manifests are visible developer errors |
| Filesystem races | Files change during hashing | Descriptor-relative no-follow reads, before/after metadata checks, fail closed and retry |
| Large manifests | Metadata storage and transfer grow with project size | Content-addressed compressed blobs, declared limits, range transfer, optional artifact tiers |
| Gossip flooding | Malicious peers consume CPU/storage/bandwidth | Work gate, validation-before-forwarding, budgets, deduplication, bounded orphan quarantine |
| Malicious CBOR/compression | Parser bugs or decompression bombs | Deterministic restricted CBOR, fuzzing, strict lengths, expansion limits, no active content |
| DNS/bootstrap compromise | Client receives only attacker addresses | Treat discovery as hints, authenticate all records, retain older hints, support manual/onion/mDNS/DHT origins |
| NAT or relay failure | Clearnet peers are unreachable | AutoNAT, circuit relays, hole punching, Tor alternative, explicit reachability state |
| Tor setup friction | Control authentication or onion creation fails | Detect system Tor, provide diagnostics, never silently downgrade Tor-only mode |
| Onion availability | User services are intermittent and discovery is sparse | Multiple onion seeds, peer exchange, compact replication, continuous serving while daemon runs |
| Cross-network correlation | Hybrid mode links clearnet and onion presence | Project-specific keys and opt-in cross-address advertising; disclose residual timing correlation |
| Fork fatigue | Users cannot meaningfully choose among many branches | Preserve all valid forks, summarize exact differences/evidence, require explicit pin, never choose by popularity automatically |
| Misleading trust labels | Users interpret High as safe code | Call it evidence grade, show components, prohibit safety language, keep `CONFLICT` separate |
| Project-policy downgrade | Stolen keys publish weaker work/grade settings | Local minimums cannot be silently lowered; display and retain every policy change |
| Key-rotation ambiguity | Legitimate recovery and attacker rotation look cryptographically alike | Treat rotation as observable event, apply delay/evidence, require user branch decision when conflicting |
| Developer adoption | Complex release process discourages integration | Deterministic CLI, clear manifests, offline signing, actionable validation, examples after protocol stabilization |
| Independent implementations | Ambiguous prose causes consensus splits | Normative schemas, canonical bytes, test vectors, cross-language interoperability suite |
| Security audit cost | Custom protocol errors remain undiscovered | Protocol-first development, threat-model review, fuzzing, adversarial simulation, external cryptographic/protocol audit before stable release |
| Protocol migration | New algorithms can split or rewrite history | Explicit suites, append-only policy transitions, cross-signing, preserved old validators, local acceptance for weakening changes |

## 15. Unordered capability roadmap

The following is a capability inventory, **not an implementation order or time
commitment**.

### Specification and governance

- [ ] Publish normative integer-key CBOR schemas for every record.
- [ ] Publish hash-domain and signature test vectors.
- [ ] Publish valid/invalid tree, release, policy, observation, and fork fixtures.
- [ ] Define extension allocation and protocol-change governance.
- [ ] Establish private security reporting and coordinated disclosure policy.
- [ ] Review terminology with usable-security researchers.

### Cryptographic core

- [ ] Deterministic CBOR encoder/strict decoder.
- [ ] Domain-separated SHA-256 ID library.
- [ ] Canonical file-tree scanner and Merkle implementation.
- [ ] Ed25519 M-of-N signing and offline key workflow.
- [ ] Project-bound peer-work miner and verifier.
- [ ] Independent minimal fingerprint/record verifier.

### Release and history engine

- [ ] Genesis and policy validation.
- [ ] Release creation, threshold signature collection, and publication.
- [ ] Atomic local checkpoints and rollback detection.
- [ ] Same-version conflict and competing-successor preservation.
- [ ] File-level manifest diff.
- [ ] Explicit fork inspection and pinning.

### CLI and daemon

- [ ] Go CLI command surface documented in this specification.
- [ ] Per-user systemd unit and lifecycle commands.
- [ ] SQLite/WAL schema, migrations, backups, and corruption recovery.
- [ ] Versioned JSON-over-Unix-socket API.
- [ ] Twice-weekly jittered discovery scheduler.
- [ ] Desktop and journal notifications with evidence-safe wording.
- [ ] Seeding disclosure, opt-out, and storage-tier controls.

### Clearnet networking

- [ ] Authenticated libp2p host with project-specific identities.
- [ ] Framed canonical-CBOR protocols and bounded blob transfer.
- [ ] mDNS project discovery.
- [ ] Project-derived Kademlia rendezvous.
- [ ] DNS TXT/SRV and HTTPS well-known discovery documents.
- [ ] AutoNAT, circuit relay, and direct hole punching.
- [ ] Bootstrap-origin accounting and peer sampling instrumentation.

### Tor networking

- [ ] System Tor SOCKS/control detection and authentication.
- [ ] Per-project persistent v3 onion identity management.
- [ ] Onion service creation/removal tied to daemon lifecycle.
- [ ] Onion bootstrap and authenticated peer address exchange.
- [ ] Tor-only no-downgrade enforcement.
- [ ] Hybrid deduplication and cross-address privacy controls.

### Physical-fact indexing

- [ ] Connector interface for versioned authoritative datasets.
- [ ] Sandboxed deterministic source parsers.
- [ ] Exact unsigned-integer normalization and rejection rules.
- [ ] Local candidate index and search.
- [ ] FactEntry/source-evidence creation and validation.
- [ ] Short, Standard, Strong, and raw-fallback UI.
- [ ] Citation availability and license diagnostics.

### Packaging and project adoption

- [ ] Reproducible Linux builds of the TrueAuth reference client.
- [ ] User-level installation and uninstall scripts/packages.
- [ ] Example project manifest with mutable-data exclusions.
- [ ] Offline publisher signing guide.
- [ ] Project migration and key-rotation guide.
- [ ] Optional artifact-mirror integrations without auto-installation.

### Interoperability and verification

- [ ] At least one independent record/fingerprint implementation.
- [ ] Cross-language canonical CBOR and Merkle tests.
- [ ] Multi-version compatibility harness.
- [ ] DNS/well-known/onion discovery fixtures.
- [ ] Import/export format for offline checkpoints and printed fingerprints.

### Adversarial and reliability testing

- [ ] Total publisher-key and hosting compromise simulation.
- [ ] Rollback, same-version replacement, policy fork, and release fork tests.
- [ ] Sybil populations above and below work thresholds.
- [ ] Eclipse and poisoned-bootstrap recovery tests.
- [ ] Clock rollback and fabricated continuity tests.
- [ ] NAT, relay, hole-punch, Tor-only, and hybrid integration tests.
- [ ] Malformed CBOR, path, signature, manifest, compression, and gossip fuzzing.
- [ ] Crash-consistency, database-corruption, and partial-download tests.
- [ ] Large-project resource and long-history benchmarks.

### External review

- [ ] Cryptographic construction review.
- [ ] Distributed-systems and eclipse/Sybil review.
- [ ] Tor privacy and metadata review.
- [ ] Filesystem canonicalization review.
- [ ] Scientific-data normalization and citation review.
- [ ] Usable-security study of fingerprints, warnings, grades, and fork choice.

## 16. Required acceptance scenarios

A future implementation is not `trueauth/1`-ready until automated tests prove:

1. Identical canonical trees produce identical roots across clean machines.
2. One immutable-file byte, executable-state, path, or symlink-target change
   changes the committed root and appears in the verified path diff.
3. A mutable excluded file does not alter the root.
4. A valid older release cannot replace the retained local branch tip.
5. Two hashes under one version label and two successors of one predecessor enter
   `CONFLICT` without automatic branch switching.
6. A release signed with every stolen publisher key is reported as
   cryptographically valid but receives only the observation evidence it earned.
7. Peer identities below the local work floor contribute zero to grade counts.
8. Remote timestamps cannot satisfy local observation delays.
9. One peer reached through multiple transports counts once.
10. Tor-only failure never leaks discovery onto clearnet.
11. Dead or changed scientific sources do not change an already committed fact
    entry, number, release ID, or historical validation result.
12. Missing exact facts produce the specified raw binding deterministically.
13. Every grade exposes the underlying counts and unmet requirements.
14. Malformed or oversized network data is rejected within fixed resource limits.
15. Restart or network loss preserves the pinned checkpoint and known conflicts.

## 17. Design references

TrueAuth should reuse established ideas rather than inventing every component:

- [Sigsum](https://www.sigsum.org/) for key-usage transparency, append-only logs,
  monitoring, and witness-based split-view resistance.
- [The Update Framework](https://theupdateframework.io/docs/metadata/) for signed
  roles, threshold keys, rollback/freeze thinking, and metadata separation.
- [libp2p](https://docs.libp2p.io/) for authenticated peer identities, discovery,
  relays, AutoNAT, and hole punching.
- [Tor onion-service specifications](https://spec.torproject.org/rend-spec/) for
  v3 onion naming, descriptor lookup, introduction, and rendezvous behavior.
- [Hash Visualization](https://users.ece.cmu.edu/~adrian/projects/validation/)
  research for the benefits and human-factor limitations of visual fingerprints.

These references do not endorse this draft, and compatibility with them must be
validated rather than assumed.
