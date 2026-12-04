# ADR-0023: A record states what holds now, and narrowed wording moves below it

**Status:** accepted, 2026-09-18
The Decision's paragraph on where superseded wording moves, with the Consequences' count of the narrowings, was amended when issue #139 was decided: an issue's decision may now amend an accepted record without a record of its own. The wording it replaced is recorded under "Superseded wording" below.
The Decision's paragraph licensing edits to accepted records was amended when issue #199 was decided: the text under "Superseded wording" that says what holds instead is live, and is corrected in place with a Status note, moving nothing. The wording it replaced is recorded under "Superseded wording" below.
The Decision's paragraph on edits that only add text, with the Consequences bullet on them, was added when issue #220 was decided: such an edit takes a Status note and moves nothing. Nothing moved.
The Decision's paragraph on respelling a record in American English, with the Consequences bullet on it, was added when issue #284 was decided, and this record's spelling outside `## Context` and quoted text was made American under it: no wording changed. Nothing moved.
**Evidence:** n/a, structural — see `docs/evidence.md`

## Context

The corpus is append-only. `docs/adr/TEMPLATE.md` handles a correction by
leaving the old text exactly where it is and adding a line under the target's
Status saying which clause a later record narrowed. That is the right instinct
for provenance: it makes the history of what was claimed readable, and it stops
a record being quietly rewritten into agreement with whatever came later.

It reads badly, though, and it reads worst in the sections written to be
quoted. A reader meets the superseded sentence first, in `## Decision` or
`## Consequences`, and the correction second — or not at all, if they quote the
sentence without scrolling back to the Status block. Eight clauses across seven
records are in that state.

The live exhibit was ADR-0004. Its Decision described the install as gated on
root plus an explicit authorization flag, which ADR-0021 had removed. A reader
who reached that Decision and stopped there had read a command that no longer
existed, in the section most likely to be copied.

This was raised on the pull request that removed the flag. Both moves available
at the time were bad: preserve the sentence verbatim, and a reader's first
encounter with the install command is a command that fails; or edit it in place,
which the convention forbids and which an earlier governance round had already
caught. That pull request settled one file — ADR-0008, where the superseded
command spelling was corrected and the old spelling recorded under Status — but
a per-file patch is not a rule, and the next narrowing recreates the problem.

Four alternatives were considered.

**Move superseded records to a `docs/adr/deprecated/` directory**, leaving the
live directory showing only what holds. Its strongest form is that a reader
scanning a directory should not have to open a file to learn it is historical.
It was rejected on the evidence: every narrowing in this corpus is clause-level,
and no record is wholly superseded. Externalising would retire seven records
that are substantially current because one clause in each was narrowed, and it
would break the dense numbering the corpus relies on.

**Leave the convention and keep patching per file**, as the flag-removal pull
request did. Its strongest form is that eight clauses is a small number and a
rule generalised from one case is a rule invented ahead of its evidence. It was
rejected because the cost is paid by every future narrowing, and because the
inconsistency is itself the defect: ADR-0008 already carries its superseded
wording in one shape while seven other records carry theirs in another.

**Replace `Narrows:` with a "superseded by" block inside the record it applies
to**, dropping the pointer from the narrowing record. Its strongest form is that
one mechanism is simpler than two. It was rejected because `Narrows:` is what
makes a narrowing discoverable from the record that performed it; deleting it
would mean a reader of the new decision cannot see what it changed without
searching the whole corpus.

**Reverse the corpus so the newest record is met first.** Rejected: later
records build on earlier ones, so ascending order is how the corpus actually
reads, and reversing it churns the reading-order prose without touching the
per-record problem this record exists to fix.

## Decision

A record's `## Decision` and `## Consequences` state what holds now. Where a
later record narrowed a clause there, or an issue's decision amended one with no
record of its own, the superseded wording moves verbatim into a
`## Superseded wording` section, placed after `## Site config touched` and
before the closing paragraph where a record has one, and tagged with the record
that narrowed it or with the issue whose decision amended it ("Amended when
issue #N was decided."). An amendment on an issue decision has no `Narrows:`
line to point back at it, so the amended record's Status block carries one line
in its place, naming the clause, the issue, and that the wording it replaced is
recorded under "Superseded wording" below. The clause does not stay behind in
the section it came from.

`## Context` is exempt. It is defined as what was true when the decision was
necessary, and its value is precisely that it was not updated; a Context a
reader cannot date is worth less than a Context carrying a sentence a later
record refined. A narrowed clause that lives in Context stays where it is, and
the Status note carries the correction.

A narrowing that clarifies how a clause should be read, rather than replacing
what it says, moves nothing. ADR-0012 narrows ADR-0004 by recording that "none
of it writable by the account being monitored" is kept in full, and that an
inference about readability was never part of it; the clause still states what
holds, so it stays where it is and the Status note carries the refinement.
Filing such a clause under superseded wording would tell a reader that a live
clause is dead.

`Narrows:` survives, and so does the reciprocal note under the target's Status.
The quote in a `Narrows:` line resolves against the target's
`## Superseded wording` section, not against its Decision or Consequences, and
`tests/test_adr_conventions.py` is what holds that to be true. The two
exemptions above — a Context-resident clause, and a clause a narrowing kept in
full — are a named list of narrowing pairs in that test, each with its reason,
so that an exemption is countable and has to be argued for rather than
absorbed by a looser matcher.

This record is the license for editing the bodies of accepted records, and it
exists before any of them is edited. Each such edit is a verbatim move of the
superseded wording plus the minimal correction that makes the vacated sentence
true, and nothing else — no rewording, no re-wrapping, no tidying in passing.
One edit moves nothing. The text under `## Superseded wording` that says what
holds instead of a quote is in the present tense, so it is live, and when it
stops being true it is corrected in place, by the same minimal correction. The
quotes above it are never touched, and the Status block gains one line naming
the entry, the issue the correction answers, and that nothing moved. The test
reads that line, not the edit, so review alone catches a correction made
without one, or with one the test cannot read: worded without "corrected", or
placed outside the Status block.

The license covers one edit more, which is neither a move nor a correction:
an edit that only adds text to a record's `## Decision` or `## Consequences`
— a new sentence or bullet, with nothing in the record replaced. It moves
nothing, because nothing is superseded. It is still an edit to an accepted
record, so the Status block gains one line naming what was added, the issue or
pull request it came from, and that nothing moved. That line says
neither "was amended when issue #N was decided", which promises moved wording,
nor "corrected", which is reserved for the note above.

The license covers a third edit, which changes spelling and nothing else:
respelling a record in American English. Each British-only spelling is
replaced by its American form, word for word, with no other change to the
wording, the wrapping or the punctuation. `## Context`, every quoted line,
every `Narrows:` quote and every file name stay as written: Context for the
reason above, the quotes because they are verbatim by definition, and the file
names because links resolve against them. An accepted American variant, such
as labelled or judgement, is not a British-only spelling and is not changed.
The Status block gains one line naming the issue and that nothing moved, and
like the note on an addition it says neither "was amended when issue #N was
decided" nor "corrected".

## Consequences

- **ADR-0018 rejected "edit ADR-0015's Decision in place" and that ground still
  holds.** It cited `docs/adr/TEMPLATE.md`, and the reason underneath it — that
  the history of what was claimed stays readable — is honored here rather than
  overturned. What changes is where that history lives: a named section in the
  same file instead of the sentence's original position. ADR-0018 is not
  narrowed by this record and its own wording is unchanged.
- **The narrows test stops being satisfiable by doing nothing.** It previously
  resolved a `Narrows:` quote anywhere after `## Context`, so it passed whether
  or not the clause had moved, and a record could carry the quote in two places
  at once. Resolving it inside `## Superseded wording` makes the assertion mean
  what its name says. Context-resident clauses are exempt by a named constant
  rather than by a loosened matcher, so the exemption is countable.
- **A reader of the one Context-resident clause still meets it before the
  correction.** That is the cost of the exemption above, accepted deliberately.
  It is not a defect awaiting a fix, and a later reviewer who re-raises it
  should be answered with this paragraph.
- **Not every narrowing moves wording, and not every section answers a
  narrowing.** This is worth stating because a reviewer counting `Narrows:`
  lines against sections will otherwise find a discrepancy and read it as an
  omission. A narrowing exempted above leaves its clause where it stands.
  ADR-0008 and ADR-0022 carry superseded wording with no `Narrows:` line
  pointing at them, and an amendment on an issue's decision has none either,
  which is why the section is keyed on a record holding superseded wording
  rather than on something narrowing it. The tests, not a count kept here,
  say which records carry the section.
- **A "verbatim" move is not checkable by the test.** The comparison normalizes
  whitespace and strips emphasis and code spans, so a move that silently
  re-wraps a line or drops a backtick passes. Review is the only thing that
  catches it, which is why the move is specified as verbatim rather than as
  faithful.
- **An addition is seen only by its note.** No test reads an added sentence:
  the checks read moved wording and the notes that point at it. A Status note
  left off an addition is caught by review alone.
- **A respelling is seen only by its note.** No test compares a respelled
  record with its earlier text, so a respelling that also changed a word, or
  reached into Context or a quote, is caught by review alone. The diff of a
  respelling shows one word replaced per change, which is what review reads.
- **ADR-0005 carries the closing paragraph**, which `TEMPLATE.md` puts last and
  which is a citation target quoted verbatim elsewhere. The new section goes
  above it, and the closing paragraph stays the file's final words.
- **`docs/` ships verbatim into the payload**, so restructuring records moves
  lock digests. A rebuild is part of the change and `build --check` is the
  oracle.

## Re-measure when

n/a: structural. No property of a site bears on how this corpus is arranged.

## Site config touched

none

## Superseded wording

Amended when issue #139 was decided. The Decision above read:

> A record's `## Decision` and `## Consequences` state what holds now. Where a
> later record narrowed a clause there, the superseded wording moves verbatim into
> a `## Superseded wording` section, placed after `## Site config touched` and
> before the closing paragraph where a record has one, and tagged with the record
> that narrowed it. The clause does not stay behind in the section it came from.

An issue's decision may now amend a clause too, with the Status note in place
of the `Narrows:` line it does not have.

The Consequences above read:

> - **Six of the eight narrowings move wording; two do not.** The count is worth
> stating because a reviewer counting `Narrows:` lines against sections will
> otherwise find a discrepancy and read it as an omission. Seven records carry
> the new section — one of them, ADR-0008, has no `Narrows:` line pointing at it
> at all and carries superseded wording anyway, which is why the section is
> keyed on a record holding superseded wording rather than on something
> narrowing it.

The counts were true when this record was accepted. Records added since then
made them false, so the bullet now gives the reasons a count and a list differ
and leaves the list to the tests.

Amended when issue #199 was decided. The Decision above read:

> This record is the licence for editing the bodies of accepted records, and it
> exists before any of them is edited. Each such edit is a verbatim move of the
> superseded wording plus the minimal correction that makes the vacated sentence
> true, and nothing else — no rewording, no re-wrapping, no tidying in passing.

The text under that section that says what holds instead of a quote is live,
and is now corrected in place, with a Status note and nothing moved.
