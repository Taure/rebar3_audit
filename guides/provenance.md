# Provenance

`rebar3 audit --provenance` checks that the Hex tarballs in `rebar.lock` were
built by the CI of the repository they claim to come from.

## What is checked

`rebar.lock` records two checksums per package. The outer one, under
`pkg_hash_ext`, is the sha256 of the tarball. For each Hex dependency the
plugin:

1. Works out the package's repository. A release published with Hex Workload
   Identity records the GitHub repository it was published from; that is used
   first. Otherwise the first GitHub link in the package metadata is used.
2. Asks GitHub for the [artifact attestations](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations)
   stored in that repository for the tarball's sha256.
3. Verifies each attestation with `public_key` and `crypto`, against the
   [Sigstore](https://www.sigstore.dev) public-good trusted root shipped in
   the plugin's `priv/`:
   - the Rekor signed entry timestamp, inclusion proof and checkpoint
   - that the log entry is for this envelope, signature and certificate
   - the certificate chain to a Fulcio root, at the time Rekor logged the entry
   - the DSSE signature with the certificate's key
   - that the statement is SLSA provenance v1 for the tarball's sha256
   - that GitHub Actions issued the certificate for the package's repository

## Results

| Status | Meaning | Fails the audit |
|--------|---------|-----------------|
| verified | An attestation verified. The report shows the workflow that signed it | no |
| unattested | No attestation for this checksum, or no GitHub repository to look in | no |
| invalid | An attestation exists and none verifies | yes |
| unchecked | Hex or GitHub could not be reached, or the attestation is in a format this version cannot verify (for example Rekor v2 entries) | no |

An unattested dependency is the normal case today and is only listed. An
invalid one means the tarball, the attestation or the repository do not match,
which is worth stopping for.

A malformed attestation counts as invalid for that one dependency; it never
aborts the audit.

`--format json` adds a `provenance` list with `package`, `version`, `status`,
`repository`, `repository_source` (`pinned`, `hex_publish`, `package_link` or
`null`) and `detail` for each dependency.

## Pinning packages

For dependencies that matter, name the repository yourself instead of trusting
what Hex says. In `rebar.config`:

```erlang
{rebar3_audit, [
    {provenance, [
        {cowboy, "ninenines/cowboy"},
        {kura, #{
            repository => "Taure/kura",
            signer => "Taure/erlang-ci/.github/workflows/hex-provenance.yml"
        }}
    ]}
]}.
```

A pinned package must have an attestation that verifies in that repository,
signed by that workflow if `signer` is given (any ref). Anything else makes it
`invalid` and fails the audit: no attestation, an attestation from another
repository or workflow, a format this version cannot verify, or a lookup that
failed. Pins turn the provenance check on by themselves, without
`--provenance`, so they cannot be skipped by a missing flag. A pin for a
package that is not a Hex dependency is reported as a warning.

## Limits

- **Unpinned, the repository comes from Hex.** A verified result proves the tarball was
  built in the repository Hex names for the package. It does not prove that
  repository is the right one. Check the repository in the report. One named
  only by the package's links is marked as such: anyone who can edit the
  package metadata chooses it.
- **Unattested does not fail unless pinned.** A maintainer account that
  publishes an unattested release, or points the package at a repository
  without attestations, gets `unattested`, even if earlier versions verified.
  Pin the packages where that matters.
- **The ref is not checked.** Without a `signer` pin any workflow in the
  repository counts, and even with one, a run on any branch can sign.
- **Older releases may not be attestable.** A tarball's metadata depends on
  the rebar3_hex version that built it, so a release published with an older
  rebar3_hex can rebuild with a different sha256 and get no attestation.
- **Certificate transparency is not checked.** The signed certificate
  timestamps in the Fulcio certificate are not verified; the Rekor entry is.
- **The trusted root is a snapshot.** It is the Sigstore public-good root at
  the time of the release. If Sigstore rotates a key, attestations signed with
  the new one fail as invalid until the plugin is upgraded.
- **GitHub only.** Attestations are read from GitHub, and only certificates
  issued to GitHub Actions are accepted.

Without a token GitHub allows 60 requests an hour per IP address, and every
dependency with a GitHub repository costs one. Set `GITHUB_TOKEN` or pass
`--token` in CI.

## Attesting your own packages

[erlang-ci](https://github.com/Taure/erlang-ci)'s `hex-provenance.yml`
rebuilds a released tarball from its tag and attests it only when the sha256
equals the one Hex serves. Hex tarballs hold source, not compiled code, so the
rebuild is byte-identical.
