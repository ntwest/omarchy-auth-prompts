# Remote approval: the race (slice 7) and onward logins (slice 10) — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `approve-pam` sends one challenge to every qualifying seat at once and takes the first
good signature; and an `ssh` from B onward to another host can log in with the seat's key, each
login with its own card and touch.

**Architecture:** `seat-locator` returns a list of seats. A new `race` crate runs `seat::ask`
against each in its own thread, accepts the first signature the caller's check passes, and shuts
the other connections, which closes their cards because the proxy now watches its connection while
a card is up. Every request goes through the race, so one seat is a race of one and live tests of
one seat exercise it. For logins, `classify` parses SSH user-authentication data and matches it to
a verified session-bind on the same connection; the proxy keeps every bind on a connection and
shows a login card through the same queue, card, key and finish path as an approval.

**Tech Stack:** Rust 2024 workspace `/mnt/work/projects/remote-approval` (`just check-all`).

**Spec:** `/mnt/work/projects/omarchy-auth-prompts/docs/superpowers/specs/2026-11-22-remote-approval-design.md`
("Choosing the seat" step 5 and the race; "Classifying signing requests"; "Limits and deadlines").

## Global Constraints

- Race (spec): "The same challenge goes to every seat at once. The first signature that `trust`
  accepts wins, and the other seats are told to close their cards. A seat that cannot answer drops
  out and the others keep going. Escape at a seat ends the race and the request. A plain refusal
  counts as dropping out."
- `race` depends on `seat`, not on `trust`: the caller passes the acceptance check.
- Login (spec): "the bytes parse exactly as SSH user-authentication data, and the connection has a
  session-bind record whose signature the proxy verified itself, whose session id equals the one
  in the data. The card says 'Log in to <destination> as <user>, asked from <first hop>', naming
  the destination's host key from the seat's `known_hosts` or showing it as unverified."
- Unchanged: the approval wire format, the PAM lines, the card protocol, `approve-pam`'s 25 s
  deadline, the proxy's `Limits`, Escape = `REFUSED_BY_OWNER` (28), and `approve-pam` silent on
  stdout and stderr.
- No zbus edge into a light crate (`race`, `classify`, `seat`); check with `cargo tree`.
- Never run `ssh`, `ykman`, `fido2-*` or `ssh-keygen -K` while a `pkexec` may be waiting.

## Review Focus

1. A losing seat whose touch lands after another seat won: its signature must never be used, and
   its card must close (Task 2 `late_signature_after_a_win_is_ignored`, Task 4
   `a_withdrawn_request_closes_its_card`).
2. A seat that hangs without answering must not delay a winner (Task 2
   `a_silent_seat_does_not_hold_the_winner`).
3. A login signature for a session bound with `is_forwarding` (the seat's own hop to B, which B
   knows the id of) must be refused, as OpenSSH's agent does (Task 5
   `a_login_for_a_forwarding_bind_is_refused`).
4. A connection flooding session-binds must not grow without bound: at most 8 per connection, the
   rest answered `FAILURE` (Task 6 `binds_past_eight_are_refused`).
5. A destination whose host key is not `ssh-ed25519` gets no verified bind, so its login is
   refused with a log line naming why, never a card claiming a host (Task 6
   `a_login_to_a_non_ed25519_host_is_refused_without_a_card`).

---

### Task 1: `seat-locator` returns every qualifying seat

**Files:** `crates/seat-locator/src/lib.rs`, `crates/seat-locator/tests/locate.rs`,
`crates/approve-pam/src/lib.rs` (compile fix only: use `located.seats[0]` until Task 3).

**Interfaces:** Produces `Located { seats: Vec<String>, source: Source }` (never empty, sorted,
deduplicated); `NoSeat::SeveralSeats` is removed; `Source::Desktop`'s doc says "every seat
connected over SSH".

- [ ] Test `desktop_request_while_locked_races_every_connected_seat`: sessions from `main` and
  `laptop`, host locked → `seats == ["laptop", "main"]`, `source == Source::Desktop`. Existing
  tests change `seat == "x"` to `seats == ["x"]`. Run: fails to compile. Implement, run
  `cargo test -p seat-locator`, commit `feat(seat-locator): every connected seat for a desktop
  request`.

### Task 2: the `race` crate

**Files:** create `crates/race/{Cargo.toml,src/lib.rs,tests/race.rs}`; move
`crates/seat/tests/support/fake_agent.rs` behind a `testkit` feature of `seat`
(`seat::testkit::FakeAgent`) so both crates' tests use it.

**Interfaces:**
- Consumes `seat::{ask, Outcome}`.
- Produces:
  - `pub struct Contender { pub seat: String, pub stream: UnixStream }`
  - `pub enum Finish { Won { seat: String, signer: ssh_key::PublicKey, signature: Vec<u8> }, Refused { seat: String }, NoneAnswered(Vec<(String, &'static str)>) }`
  - `pub fn race(contenders: Vec<Contender>, trusted: &[TrustedCredential], challenge: &[u8], deadline: Instant, accept: &(dyn Fn(&ssh_key::PublicKey, &[u8]) -> bool + Sync)) -> Finish`
- One scoped thread per contender. The first `Signed` that `accept` passes wins, and a `Refused`
  ends the race. Either way every other stream gets `shutdown(Both)` and `race` returns without
  waiting for those threads' answers. A signature `accept` rejects drops that seat with "bad
  signature". `NoneAnswered` lists each seat's reason, and a seat still asking at the deadline
  gets "deadline".

- [ ] Tests:
  - `first_valid_signature_wins_and_others_are_closed`: the fast seat wins, and the slow seat's
    fake agent reads EOF.
  - `a_bad_signature_drops_out_and_others_continue`
  - `escape_at_one_seat_ends_the_race`: `Refused { seat }`.
  - `every_seat_cannot_answer_lists_each_reason`
  - `a_silent_seat_does_not_hold_the_winner`: the winner is back in under 1 s, while the other
    seat never answers.
  - `late_signature_after_a_win_is_ignored`
  - `a_race_of_one_is_seat_ask`

  Run them and watch them fail. Implement, run `cargo test -p race -p seat`, then `cargo tree -p
  race` (no zbus). Commit `feat(race): run one challenge against several seats`.

### Task 3: `approve-pam` races every request

**Files:** `crates/approve-pam/{Cargo.toml,src/lib.rs,tests/run.rs}`.

**Interfaces:**
- Consumes `Located.seats` (Task 1) and `race::{race, Contender, Finish}` (Task 2).
- Each seat is resolved with `resolve_from`. A seat with no session is left out with a log line
  `seat <name>: no session`. With none left, step aside with `no session from seat(s) <names>`.
- It logs `racing <a, b>`. `Won` is verified again with `trust::verify` and logs `verified by
  <seat>`. `Refused` becomes `Ended::Refused`. `NoneAnswered` steps aside with `no seat answered
  (<seat>: <reason>, …)`.
- `accept` is `trust::verify(...).is_ok()` over the issued challenge.

- [ ] Tests in `run.rs`:
  - `desktop_request_races_two_seats_and_the_signer_wins`: two fake sessions and sockets, one
    signs → `Approved`.
  - `escape_at_either_seat_refuses`
  - `a_seat_without_a_session_is_left_out`

  Every existing `run.rs` test passes unchanged. Implement, run `cargo test -p approve-pam`,
  commit `feat(approve-pam): race every qualifying seat`.

### Task 4: the proxy closes a card whose request is withdrawn

**Files:** `crates/seat-agent-proxy/src/conn.rs`, `crates/seat-agent-proxy/tests/proxy.rs`.

**Interfaces:**
- `fn peer_gone(stream: &UnixStream) -> bool`: true when a `recv` with `MSG_PEEK | MSG_DONTWAIT`
  returns 0 or an error other than `EAGAIN`.
- `sign` takes the stream. Its `shown.wait` predicates stop when `peer_gone`. It then closes the
  card, ends a sign still at the key with `end_stuck_sign`, logs `refused: request withdrawn` and
  answers `FAILURE`.

- [ ] Tests:
  - `a_withdrawn_request_closes_its_card`: the client sends a sign and waits for the card to show.
    It then drops the connection. The fake shell sees the close within 1 s, and nothing is signed.
  - `a_withdrawn_request_at_the_key_resets_the_signer`

  Every existing proxy test passes. Commit `feat(seat-agent-proxy): close the card when the
  request goes away`.

### Task 5: `classify` recognizes onward logins

**Files:** `crates/classify/src/{lib.rs,login.rs,testkit.rs}`, `crates/classify/tests/classify.rs`.

**Interfaces:**
- Produces:
  - `Kind::Login(Box<Login>)`
  - `pub struct Login { pub session_id: Vec<u8>, pub user: String, pub key_blob: Vec<u8>, pub host_bound: Option<ssh_key::PublicKey> }`
  - `pub struct Target { pub destination: ssh_key::PublicKey, pub first_hop: Option<ssh_key::PublicKey> }`
  - `pub fn login_target(login: &Login, binds: &[Bound]) -> Result<Target, &'static str>`
  - testkit `pub fn userauth(session_id: &[u8], user: &str, key_blob: &[u8], host_bound: Option<&[u8]>) -> Vec<u8>`
- Parsing is exact:
  - string session id, then byte 50, then string user, then string `ssh-connection`
  - then the method `publickey` or `publickey-hostbound-v00@openssh.com`, then bool 1, then
    string algorithm, then string key blob
  - for the hostbound method, a string host key comes next
  - nothing may follow
- A near miss stays `Refuse("SSH login data that does not parse")`.
- `login_target` takes the bind with the same session id and `forwarding == false`. Without one
  it fails with "no verified host for this login". With only a forwarding bind it fails with
  "login for a forwarded session". A hostbound key that differs from the bind's fails with "host
  key does not match the session". `first_hop` is `binds[0]`'s key when that bind is not the
  matched one.

- [ ] Tests:
  - `plain_and_hostbound_logins_parse`
  - `login_with_trailing_bytes_or_wrong_service_is_refused`
  - `a_login_needs_a_verified_bind_for_its_session`
  - `a_login_for_a_forwarding_bind_is_refused`
  - `hostbound_key_must_match_the_bind`
  - `first_hop_is_the_first_bind`

  The existing `SSHSIG` and approval tests pass. Commit `feat(classify): recognize onward SSH
  logins`.

### Task 6: the proxy shows and signs login cards

**Files:** `crates/seat-agent-proxy/src/{conn.rs,card.rs}`, `crates/seat-agent-proxy/tests/proxy.rs`,
`crates/classify/src/lib.rs` (module doc).

**Interfaces:**
- Consumes Task 5.
- `handle` keeps `binds: Vec<Bound>`, at most 8, and answers `FAILURE` to a ninth. Approval cards
  keep using `binds.first()` as today.
- `sign` works on `enum Request { Approval(Box<Challenge>), Login(Box<Login>, Target) }`, with
  `card::build(&Request, …)` and `card::label(&Request)`.
- A login runs the same lock, pending, queue, card, key and finish path, with deadline
  `Limits.card_secs`.
- The login card:
  - title `Log in to <destination> as <user>`
  - subtitle `asked from <first hop>`, where the first hop is `known_hosts`' name for
    `first_hop`, else its fingerprint, else `this seat`
  - command `ssh <user>@<destination>`
  - rows Destination, Destination key, User, Key, First hop, Via
- Destination is Trusted when `known_hosts` names the destination's fingerprint. Otherwise it
  is a Warning, `unverified host key <fp>`.

- [ ] Tests:
  - `an_onward_login_shows_a_login_card_and_signs_on_touch`: the title is `Log in to laptop as
    ntw`, and the sign reaches the fake signer.
  - `a_login_without_a_bind_is_refused_without_a_card`
  - `escape_on_a_login_card_answers_28`
  - `a_login_to_an_unknown_host_warns`
  - `binds_past_eight_are_refused`
  - `a_login_to_a_non_ed25519_host_is_refused_without_a_card`: the log names it.

  Commit `feat(seat-agent-proxy): cards for onward logins`.

### Task 7: spec, reinstall and live checks

**Files:** the spec (module table: `race` built; step 5 and the race text; "Classifying signing
requests" logins built), `classify`'s module doc. Findings go to
`/mnt/scratch/omarchy-auth-prompts/remote-approval-slice4/findings.md`.

- [ ] Run `just check-all`. Reinstall the seat on main and the target on the Legion, then run
  these checks from an SSH shell on main:
  - `APPROVE-race-of-one`: approve it with a touch.
  - `PRESS-ESCAPE-do-not-touch`: press Escape. It ends at once.
  - `DONT-TOUCH-withdrawn` under `timeout 6`: main's card closes when pkexec ends.
  - Check first whether main accepts the key for onward logins: `ssh laptop 'ssh -G main'` and
    main's `authorized_keys`.
  - If it does, an onward login from the Legion to main: `ssh laptop 'ssh -o BatchMode=yes main
    true'`. Touch it once (it succeeds) and press Escape once (it fails).
  - A live two-seat race needs slice 8 or a second seat machine. Record that, don't fake it.
  - Commit `docs(remote-approval): slices 7 and 10 built`.
