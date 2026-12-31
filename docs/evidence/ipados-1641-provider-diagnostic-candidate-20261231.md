# V3 provider-observation candidate: offline validation only

31 December 2026, Europe/Zagreb. Preparation began on 30 December after the
manual/immediate v2 comparison. This pass creates a separately identified
**Presentation Diagnostic 3**, bundle `dev.macws.presentationcompare.diagnostic3`,
version 3, schema `macws.presentation-comparison.v3`. No new app is signed,
installed or run on the iPad. No original runtime is patched. The original
MacWS freeze and actual callback-provider identity remain unresolved.

## FACT — implemented narrow observation

The [new source profile](../../misc/presentation_lifecycle_v3_preview/README.md)
preserves the original rendering, exact frame samples and submission/lifecycle/
Stop/positive-time guards. Thirteen copied guard methods and the full Metal
setup method retain v2 bytes. Acquisition adds a single device drawable-ID read,
metadata and a scalar address-comparison token. Its callback reads the original
timestamp then ID before extra metadata and never retains its acquired drawable
in its own handler. No address is exported or later dereferenced.

Provider fields contain concrete class, existing method ABI, normal implementation
image basename/loaded UUID, lookup status and an independent observation span.
A bounded method-list walk avoids dynamic resolution. Ambiguous duplicate
selectors and missing metadata remain unknown. No getter is called for lookup,
no instruction byte is read and no pointer-authentication masking or hook exists.
The Simulator branch records null acquisition ID and calls no device-only ID or
presentation getter.

These extra operations perturb timing. Metadata sampled after callback getters
cannot prove which implementation served an earlier read during concurrent
runtime mutation. Address equality is not persistent object-generation identity.
Normal own-image header lookup is not a general arbitrary-address validator or
file/signature attestation. These limits are retained in the README.

## FACT — offline validation

- 121 focused Python methods pass in each repository, including all 96 prior
  methods and 25 v3 methods. Real copied-controller code passes 30 device-API
  and 25 Simulator-API synthetic cases. The metadata-only harness passes 23
  cases with zero getter and dynamic-resolver invocations.
- Cases preserve callback getter order, false address matches, callback-owned
  IDs, absence of drawable self-retention, two submissions, Stop/stale callbacks,
  explicit unknown metadata, wrong ABI refusal and bounded malformed UUID inputs.
  These are Mac Foundation stand-ins, not iPad or GPU executions.
- Both full suites finish: Guide 1,600 and companion 1,596 tests. Each retains
  exactly the same 43 historical Metal failure records, zero errors and no new
  failure identity. The suites are not green. Runtime-switch audits and C
  protocol build/run pass in both repositories.
- Full-Xcode iOS arm64 build/analyze and Simulator arm64/x86_64 compilation
  succeed. Final logs have no app-source compiler warnings. Xcode emits host
  Simulator-service/destination diagnostics; compilation is not device acceptance.
- Unsigned device executable: 184,808 bytes, SHA-256
  `76788962e98a53f6aafc7087854b1c7d0e0bb49f3cafa67c62dfe4a80b670a27`,
  UUID `B9845094-B7DE-3856-ABB2-BDCF76BC4A76`. The unsigned IPA is 42,403 bytes,
  SHA-256 `40212f215ed8b8696b9f8031d6a95cd23eae3d8eafef6a7b5505b8952b31cf87`.
  ZIP CRC, exact entry bytes and executable mode are checked.

Initial rejected checks are preserved: a Simulator compile exposed that the new
acquisition ID getter is device-only; it is now absent on that branch. One
negative test incorrectly reversed the existing ID-advance order and correctly
failed; the test was corrected and explicitly retains that guard. The first
protocol compile omitted a matching SDK; the explicit full-Xcode SDK build
succeeds with unchanged protocol source. No failed attempt is relabeled success.

## FACT — checker boundary

The v3 checker pins the unchanged v2 checker, validates new metadata/linkage and
reuses its existing guards through an internal-only format bridge. Input hash
is always the original v3 bytes. No normalized report is written. Unknown
providers stay unknown; class names or UUIDs grant no acceptance. Zero or
non-advancing presentation time/ID and failed outcomes remain refused. V1/v2
reports/checkers are preserved separately.

Independent review covers the helper, metadata harness and callback ownership/
ordering. The new checker is root-implemented and tested; no independent
checker review is claimed. Installed-code verification and finite device
acceptance remain pending. The user's VNC-first milestone is separate: this
diagnostic is not a prerequisite for preparing the VNC path.

[Machine-readable evidence and source fingerprints](ipados-1641-provider-diagnostic-candidate-20261231.json)
