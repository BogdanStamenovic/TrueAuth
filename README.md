# TrueAuth

> **Status: design stage.** TrueAuth is not implemented yet. Every command and
> workflow shown in this README is a proposed interface, not working software.

TrueAuth is a proposed, per-project release-transparency network designed for a
particularly difficult failure: an attacker has obtained all of a project's
release keys and control of its source-code and download hosting.

Ordinary signature verification cannot distinguish the attacker's correctly
signed release from the maintainer's correctly signed release. TrueAuth does not
try to replace hashes or signatures. It adds independently retained history,
peer observations, fork detection, and a human-checkable fingerprint so that a
quiet rewrite is much harder to hide.

**TrueAuth reports evidence that a release was observed. It does not prove that
the code is safe, reviewed, non-malicious, or approved by the community.**

The complete proposed protocol and security contract are in [SPECS.md](SPECS.md).

## The problem

Imagine that version `4.2.0` of an application was released with hash `A` and
distributed to thousands of users. Months later, an attacker steals every
publisher key and takes over the Git repository, release page, DNS, and download
server. The attacker can now:

- publish malicious version `4.2.1` with valid signatures;
- replace `4.2.0` with different bytes while keeping the same label;
- hide later releases and offer an older, vulnerable version;
- rotate signing keys and make the rotation look official;
- show a newly installed user a history that never existed.

A valid signature only proves that a configured key signed something. Once all
of those keys are stolen, it no longer proves that the intended maintainers
authorized it.

TrueAuth gives each project its own append-only release lineage. Enrolled users
retain signed records and checkpoints, exchange observations over a small P2P
network, and keep conflicting branches rather than silently choosing one. A
client that already saw hash `A` cannot be quietly convinced that version
`4.2.0` always had hash `B`.

This helps most when an honest population enrolled **before** the compromise.
It cannot make an already-compromised first download trustworthy.

## What TrueAuth is intended to provide

- A stable project identity derived from a genesis record.
- A signed, predecessor-linked history of releases and policy changes.
- Canonical hashing of a project's declared immutable Linux file tree.
- Local rollback, same-version replacement, file-drift, and fork detection.
- Project-specific peer identities with a configurable proof-of-work floor.
- Signed statements that a peer observed a release—not that it reviewed it.
- Transparent evidence grades based on qualified peers, locally observed time,
  corroborated continuity, and bootstrap diversity.
- Clearnet, Tor-only, and hybrid discovery profiles.
- A short physical-fact fingerprint for independent human checking, while the
  full SHA-256 release ID remains authoritative.
- Verified file-level summaries of added, removed, and changed paths.

## What TrueAuth does not provide

TrueAuth does not:

- determine whether source code is malicious or correct;
- turn popularity into proof of safety;
- know the membership or true majority of an open P2P network;
- prevent a sufficiently strong Sybil or eclipse attack;
- repair a compromised local verifier or operating system;
- secure trust-on-first-use when every initial source is already controlled;
- guarantee that scientific web sources remain correct or available;
- automatically download, install, approve, or block software updates;
- replace independent code review, reproducible builds, TUF, Sigsum, or normal
  release signatures.

## Intended user workflow

The commands in this section are **planned and unimplemented**.

### 1. Enroll an installed project

```console
# Planned command; not implemented.
trueauth enroll ./trueauth-project.cbor --root /opt/example-app
```

Enrollment imports the project's genesis and current release statement, records
the first local checkpoint, and hashes the manifest-declared immutable files.
The first checkpoint is marked **provisional (trust on first use)**.

The enrollment screen is intended to disclose that P2P seeding is enabled by
default, may reveal the user's IP address in clearnet mode or participation in a
project in Tor mode, and consumes storage, bandwidth, and CPU. Users can opt out
of serving while continuing to verify locally.

### 2. Choose a network profile

```console
# Planned commands; not implemented.
trueauth config set network hybrid
trueauth config set network clearnet
trueauth config set network tor
```

| Profile | Proposed behavior | Main trade-off |
| --- | --- | --- |
| `clearnet` | mDNS, DNS/well-known hints, Kademlia rendezvous, direct connections, relays, and hole punching | Best reachability; exposes network addresses to peers |
| `tor` | System Tor SOCKS/control connection, per-project v3 onion service, onion seeds, and peer exchange | Better address privacy; slower and dependent on Tor configuration |
| `hybrid` | Runs clearnet and Tor discovery and gossips the same authenticated records across both | Best resilience; largest metadata and resource footprint |

Hybrid is the proposed default. Discovery addresses are hints only: every
record still has to pass project-ID, signature, hash-chain, and peer-identity
validation.

### 3. Verify the installed version

```console
# Planned commands; not implemented.
trueauth verify
trueauth status --details
trueauth diff --from installed --to latest
```

TrueAuth compares the installed immutable file tree with the committed file
manifest. Mutable configuration, caches, logs, and user data must be explicitly
excluded by the project definition. A release notification can therefore show
verified added, removed, and changed paths without claiming that publisher
release notes are independently true.

### 4. Inspect conflicting history

```console
# Planned commands; not implemented.
trueauth releases --all-branches
trueauth fork show
trueauth fork pin <release-id>
```

TrueAuth never silently resolves two validly signed successors. Both branches
remain visible, each receives its own observation breakdown, and the user must
explicitly pin a different lineage.

### 5. Check the fingerprint independently

```console
# Planned commands; not implemented.
trueauth fingerprint <release-record.cbor>
trueauth inspect-fact <release-id>
```

The default human fingerprint is one zero-padded six-digit number. The release
statement may bind that number to an exact numeric value in a versioned,
authoritative scientific dataset—for example, a measured physical quantity
with its unit, conditions, and citation. If no eligible exact match exists, the
number is displayed directly.

The mapping is a mnemonic and manual alarm, not a cryptographic replacement.
A short number is cheap for an attacker to grind. The full SHA-256 release ID,
signatures, lineage, and retained observations carry the security properties.

Three display lengths are proposed:

| Mode | Display | Intended use |
| --- | --- | --- |
| Short (default) | 1 six-digit number/fact | Quick independent comparison; weak collision resistance |
| Standard | 3 independently derived numbers/facts | More deliberate manual verification |
| Strong | 7 independently derived numbers/facts | Higher collision resistance at a substantial usability cost |

## Evidence grades

Evidence grades describe how broadly and how long a release has been observed.
They are not code-safety ratings. Projects may recommend settings, but they
cannot silently weaken a user's local minimums.

| Grade | Built-in proposed requirements |
| --- | --- |
| Extra Low | 1 proof-of-work-qualified observer; no waiting period |
| Low | 3 qualified observers, a sampled majority reporting the release, and 24 hours of local observation |
| Medium (default) | 10 qualified observers, at least two-thirds of the qualified sample, 72 hours of local observation, 5 identities with 30-day corroborated continuity, and 2 bootstrap origins |
| High | 25 qualified observers, at least three-quarters of the qualified sample, 7 days of local observation, 15 identities with 90-day corroborated continuity, and 3 bootstrap origins |

Any valid competing successor produces a separate `CONFLICT` state. The UI must
show raw counts, sample size, qualifying-work status, local age, corroborated
age, discovery origins, and missing requirements. It must never claim to know a
global network majority.

## Intended project-developer workflow

All commands below are **planned and unimplemented**.

### Create a project identity

```console
# Planned command; not implemented.
trueauth project init \
  --name example-app \
  --root ./dist \
  --signers keys/alice.pub,keys/bob.pub,keys/carol.pub \
  --threshold 2
```

The genesis record defines the permanent project ID, initial Ed25519 publisher
keys, M-of-N threshold, immutable-tree rules, exclusions, bootstrap hints,
recommended peer-work difficulty, and allowed authoritative fact sources.

### Build the local fact index

```console
# Planned command; not implemented.
trueauth facts sync
trueauth facts search 483921
```

Developer mode is intended to ingest only configured, versioned authoritative
datasets. A candidate fact records its exact source text/value, normalized
numeric token, unit, conditions, citation, source version, retrieval time, and
source-content digest. Automatic admission into a developer's candidate index
does not make a fact cryptographically trusted.

### Create, sign, and publish a release

```console
# Planned commands; not implemented.
trueauth release create --version 1.2.0 --root ./dist
trueauth release sign ./release-1.2.0.cbor --key keys/alice
trueauth release sign ./release-1.2.0.cbor --key keys/bob
trueauth release publish ./release-1.2.0.cbor
```

The release core commits the predecessor, sequence, canonical file-tree root,
file manifest, and metadata. Its ID determines the fingerprint number. The
separate release statement adds the exact fact binding or raw fallback and is
then signed by the configured threshold. This ordering avoids a circular hash.

## High-level architecture

```text
project files -> canonical file manifest -> Merkle root
                                             |
                                             v
previous release -> ReleaseCore ----------> release_core_id
                                             |
                              fingerprint number/fact binding
                                             |
                                             v
publisher keys ----------------------> ReleaseStatement
                                             |
                  +--------------------------+------------------+
                  |                          |                  |
              local state             clearnet peers       onion peers
                  |                          |                  |
                  +------ observations, receipts, forks -------+
                                             |
                                             v
                                  evidence breakdown + warning
```

The planned Linux implementation is a Go CLI plus a per-user systemd daemon,
SQLite state, a versioned JSON API over a Unix socket, go-libp2p networking, and
integration with a separately installed system Tor daemon.

## Polling, seeding, and storage

- New-release discovery runs twice weekly by default with randomized jitter.
- The daemon serves retained compact records whenever the user service runs.
- Seeding is proposed as default-on with clear enrollment disclosure and opt-out.
- Every participating node retains compact records, proofs, file manifests, and
  fact bindings for its enrolled projects.
- Optional mirror tiers may retain source archives, binary artifacts, or larger
  scientific-source snapshots.
- TrueAuth verifies and notifies only; it does not install releases.

## Security reporting

There is no production security contact yet because the project is still at the
design stage. Until a private reporting channel is published, do not include
live credentials, private keys, personal peer data, or an undisclosed working
exploit in a public issue. The future repository security policy must define a
private reporting path before executable releases are distributed.

## Terminology

- **Project ID:** SHA-256-derived identity of the canonical genesis record.
- **Release core:** Unsigned canonical release content from which the release
  core ID and human fingerprint are derived.
- **Release statement:** Release core plus fact binding and threshold publisher
  signatures.
- **Observation:** A peer's signed claim that it saw a particular record.
- **Qualified peer:** A project-specific identity meeting the user's local
  proof-of-work minimum.
- **Corroborated continuity:** Evidence that other peers retained observations
  of the same identity over time; not a proof of one human identity.
- **Bootstrap origin:** A separately configured discovery starting point. It is
  a diversity signal, not proof that operators are independent.
- **Pinned branch:** The release lineage selected in local state.
- **Physical fact:** A cited numeric measurement used as a human-readable label.

## Further reading

- [TrueAuth complete design and draft protocol](SPECS.md)
- [Sigsum key-usage transparency](https://www.sigsum.org/)
- [The Update Framework metadata model](https://theupdateframework.io/docs/metadata/)
- [libp2p discovery and NAT traversal](https://docs.libp2p.io/)
- [Tor onion-service specifications](https://spec.torproject.org/rend-spec/)
