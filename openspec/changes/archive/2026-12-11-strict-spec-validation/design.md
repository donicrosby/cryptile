# Design: strict-spec-validation

## Alternatives considered

- **Reword each requirement to fit under 500 characters.** Discarded. Nine
  normative texts would have been paraphrased by hand, and nothing could prove
  a meaning had not drifted.
- **Raise or configure the limit.** Discarded. The pinned CLI has no option for
  it, and loosening the rule would defeat the check for future requirements.
- **Leave every scenario on the requirement it started under.** The archive
  tool has no split operation: a `MODIFIED` requirement must keep every
  scenario it already has. Taken at face value that yields a clean archive and
  twenty scenario blocks that exist twice. Discarded: three specs carrying
  duplicate acceptance examples.
- **Remove each requirement and re-add its parts under new names.** A removal
  is the one operation that drops scenarios, and a removed name cannot be
  re-added in the same delta. Discarded: nine long-standing requirement names
  would change, and source comments refer to them by name.
- **Edit the compiled specs in place and skip the spec update at archive.**
  Discarded: the archive would then record nothing about how the specs changed.
- **Keep validating non-strict.** Discarded. That is what let twelve findings
  accumulate.

## Decisions

- **Cut at sentence boundaries only.** Each origin text is divided into
  consecutive spans that together cover it completely, and each new requirement
  is a regrouping of whole spans. Nothing can be dropped by accident.
- **Scenarios follow their sentences.** Every existing scenario block moves,
  byte for byte, to the requirement holding the sentence it tests. One
  sentence had no scenario of its own and gains one restating it.
- **Apply through the archive, then take out the duplicates.** Because a
  `MODIFIED` block may not drop a scenario, the delta gives the origin every
  scenario it has and gives each split-off requirement an exact copy of the
  scenarios that belong to it. `openspec validate` and `openspec archive`
  then apply the change with no refusal. After archiving, the copy left under
  each origin requirement is removed. Net effect: every scenario appears
  exactly once, unchanged, under the requirement that states its behavior.
- **Split-off requirements sit next to their origin.** The archive appends
  added requirements at the end of a spec. After archiving, each split-off
  requirement is moved to directly follow the requirement it came from, so
  related requirements read in order. The move changes order only.
- **Proof, not review, for the wording.** For every spec the finished text is
  compared with the pre-change text:
  - the multiset of words over all requirement texts is unchanged, apart from
    the declared edits;
  - every changed requirement equals its intended text character for
    character, whitespace aside;
  - every requirement the change does not touch is identical before and after;
  - every pre-change scenario block appears exactly once, and the only added
    block is the declared scenario.
  Deliberate corruptions of the finished text (a changed word, a
  punctuation-only change, a change in an untouched requirement, an altered
  scenario line, a duplicated requirement, a renamed requirement, an altered
  scenario in an untouched spec) are each rejected by the same comparison.
