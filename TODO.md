# TODO

## Active: optimize playback preparation in direct Go

- [ ] Replace the remaining interpreted licensing hotspots with tested Go algorithms. Directly compiling obfuscated
  arithmetic is an intermediate optimization, not completion of this item.
- [ ] Measure complete request generation and licensed playback on Windows and Linux; preserve output equivalence and
  cancellation behavior.

## Complete idiomatic Go rewrite

- [x] Extract MT19937 seed, state update, and output tempering into an independent Go package; validate guarded caller
  adapters against the original operations. Offline SPC exercises state update and tempering; seed initialization still
  needs real-path coverage.
- [x] Replace the second obfuscated MT19937 state-update caller with the same independent generator. Prove the three
  arithmetic identities for all 32-bit inputs and validate 128 replacements in each of 18 complete offline SPC requests.
- [x] Replace the table generator's 623-iteration seed expansion with the independent MT19937 seed algorithm. Validate
  complete CPU/memory state, guards, observation boundaries and one accepted replacement in each of 18 complete offline
  requests.
- [x] Replace the table generator's changing-key initialization with independent Go state mixing. Validate 64 randomized
  complete CPU/vector/memory boundaries, guards and stops, and one accepted replacement in each of 18 complete offline
  requests.
- [x] Replace the complete 128-word table-generation loop with independent Go state updates, tempering and dependent
  output masks. Validate 64 complete CPU/vector/memory boundaries and byte-for-byte equality in 18 complete offline
  requests, with one accepted replacement per request.
- [x] Replace the two-word table suffix with independent state updates and tempering. Prove the word transformations for
  all inputs; validate 64 complete CPU/vector/memory boundaries, guards and stops, and one accepted replacement in each
  of 18 complete offline requests.
- [ ] Establish real-path coverage for the second seed expansion at `0x1946c4`; synthetic boundary checks alone do not
  establish request coverage.
- [x] Extract the byte mask and Sattolo word permutation into an independent slice transform. Validate original
  CPU/memory boundaries and 1,024 replacements in each of 18 complete offline SPC requests.
- [x] Extract the larger table representation operation: eight dependent lookups, byte transform, pointer permutation
  and polynomial masks. Validate full CPU/memory state and 1,024 replacements per complete offline request.
- [x] Replace the scratch-wiping loop with Go `clear`; validate full boundary state, overlap guards, stop/observation
  behavior and 1,026 replacements per complete offline request.
- [ ] Recover the surrounding table-generation caller and remove its temporary transform and generator adapters.
- [x] Replace initialized nonzero padding generation with independent Go state updates and byte filling. All 13 calls in
  each of 18 complete offline requests use the replacement and preserve exact request bytes. Validate complete
  CPU/vector/memory state over 20 lengths, 64 state/index/counter cases and 64 stack destinations with varied
  overwritten registers; reject overlapping regions and preserve hooks, stops and scheduling. Evidence:
  `../tmp/padding-integrated.json` and `../tmp/padding-expansion.json`.
- [x] Replace padding's changing-key initialization with independent Go state mixing, including fresh and expired
  counters. Validate 80 randomized complete CPU/vector/memory boundaries, guards and algorithm comparisons, and one
  accepted replacement in each of 18 complete offline requests. Evidence: `../tmp/padding-key-validation.json`.
- [x] Recover the complete padding generator stream and its initialization contract in independent Go. Validate 36
  stream scenarios, including 24 complete offline SPC requests, counter rollover, failed clocks, state/index rollover
  and lengths through 65,535 bytes. Verify 96 complete machine-state expiry cases and reject unavailable reseeding
  without committing output or state. Evidence: `../tmp/padding-stream-validation.log`.
- [ ] Recover the remaining random-generator initialization and callers, then remove their temporary machine adapters.
- [x] Extract complete Montgomery squaring into independent Go limb arithmetic; verify raw results, interpreter boundary
  state, scheduling and randomized mathematical reference cases. Offline SPC covers 64-word operands.
- [x] Extract Montgomery multiplication into the same independent package; validate unreduced math/big results, caller
  state and scheduling. Complete offline SPC requests match the reference.
- [x] Extract the Montgomery word inverse using five Newton steps; validate mathematical results, caller state, aliasing
  and scheduling. Four replacements run per complete offline SPC request.
- [x] Extract modular input/output byte conversion, including the adjusted input path, partial words, padding and
  truncation. Compare accepted calls in complete offline SPC requests against original CPU/memory state; keep validation
  fixtures outside the client tree.
- [x] Replace the complete validated 2048-bit public-exponent caller with `math/big.Exp`, including byte output
  precedence and status copying. All four calls in 18 varied offline SPC requests use it and match the reference.
  Unsupported inputs and instruction observation retain the reference path.
- [ ] Recover remaining modular-arithmetic callers and remove their machine adapters after all supported paths have
  direct replacements.
- [x] Replace the generated ALAC hot loop with standard-library AES-128-CBC. Validate 64 sample comparisons across eight
  licensed contexts and a complete 2,154-sample encrypted-file replay. New workers and context exports retain only the
  key and IV; legacy exports migrate without executing instructions.
- [x] Replace ALAC license setup with direct registry decoding, deadline checks and AES material recovery. Compare two
  complete licensed samples and clock-worker transitions against the original runtime, with zero interpreted setup
  instructions.
- [x] Replace playback's nine storeapi packet wrappers with direct Go marshaling and load only CoreLSKD. Compare 18
  complete offline SPC requests, malformed CKC handling and licensed-context validation/disposal against the original
  wrappers.
- [x] Validate fresh successful CKC exchanges with the reduced playback image set. Two isolated Linux downloads each
  produced 40,872,225 bytes and 2,154 ALAC samples; production session/device state was copied into private temporary
  storage.
- [x] Replace SAP's five storeapi packet wrappers with direct Go marshaling. Validate malformed requests, cancellation,
  session disposal and live setup/signing on Windows and Linux. Controlled comparisons reproduce exact setup traffic and
  signatures when the remaining CoreFP dispatcher's stack address is held constant. Initialization and cryptographic
  dispatch remain interpreted.
- [x] Remove CoreADI loading from SAP. Validate exact setup/signature comparisons and independent live probes on Windows
  and Linux using synthetic identities. SAP still loads storeapi and CoreFP.
- [x] Replace SAP's library-loading wrapper with direct Go export binding and lock initialization. Validate exact
  setup/signature comparisons with reference allocation/stack layout and independent Windows/Linux live probes using the
  smaller production layout. Reject missing exports and repeated initialization. Bootstrap, identity setup and CoreFP
  cryptography remain interpreted.
- [x] Replace SAP's identity and hardware wrappers with direct compact-packet encoding, masking and response validation.
  Preserve bootstrap error codes and cancellation, clear request scratch data, and validate malformed packets and
  sequence rollover. The full Windows suite and Linux live signing pass; controlled comparisons match setup traffic and
  signatures for seven message sizes. The bootstrap and CoreFP dispatcher remain interpreted. Evidence:
  `../tmp/movie-id-research/identity-differential.log`, `../tmp/movie-id-research/identity-production-linux.log`, and
  `../tmp/client-port-identity-tests.log`.
- [x] Replace SAP's storeapi bootstrap with Go certificate verification, AES-CBC packet exchange, random padding and
  session-state derivation. SAP now loads only CoreFP. Correct the primary mask capacity to 21 bytes and keep masks and
  sequence in their decoded Go representation. Validate 22 differential state cases, request/response cipher
  comparisons, 27 bootstrap success/failure cases, cancellation, buffer cleanup, the complete Windows suite and live
  Linux signing. Evidence: `../tmp/movie-id-research/bootstrap-state-validation.log`,
  `../tmp/movie-id-research/bootstrap-state-unmasked-validation.log`,
  `../tmp/movie-id-research/bootstrap-production-linux.log`, and `../tmp/client-port-bootstrap-tests.log`.
- [x] Replace the complete SAP handshake and signature cipher with independent Go algorithms. Remove the CoreFP image,
  interpreter adapters and obsolete bootstrap certificates. Validate independent handshake/cipher/signature vectors and
  live signature acceptance with unsigned/corrupted controls; platform 66 preserves the Android signature field.
- [ ] Replace the APK-derived instruction interpreter and translated routines with direct, idiomatic Go implementations
  across authentication, provisioning, SPC generation and CKC processing.
- [ ] Identify which static tables are still necessary and document their purpose; embedding translated instructions as
  Go arrays does not count as completing the rewrite.
- [ ] Remove `internal/apkgo` and its `.ir.gz` assets once all callers have replacements.
- [ ] Preserve the public client API and session behavior; validate correctness, end-to-end behavior, and performance on
  Windows and Linux with `CGO_ENABLED=0` before removing the existing implementation.

## Queued after Tunly validation and deployment

- [ ] Preserve validation evidence outside the client repository, then remove all client test files and testdata as
  requested.
- [ ] Audit Git history and staged content for account credentials and reusable session tokens.
- [ ] Consolidate related files and storage helpers, retaining private atomic saves and process ownership.
- [ ] Remove package header comments, update README and checks, and commit the cleanup.
- [ ] Notify the user through Telegram after deployment and again after client cleanup.
