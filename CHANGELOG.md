# Changelog

## Unreleased

- The collector is built on epack v0.14.2.

## v0.2.3

- The collector is built on Go 1.27.5.
- The collector is built with Go 1.27.5, which fixes GO-2026-7038 in encoding/json and GO-2026-7049, GO-2026-7051 and GO-2026-7052 in net/http.

## v0.2.2

- The collector is built on epack v0.14.1 and Go 1.27.4. The test suites declare the checks they soften as waivers with a reason and an expiry date, including that no sandbox recording exists yet, and `make check` runs what CI runs.
- A file's `byte_size` in the index is the size of the file as downloaded, whose checksum the snapshot vouches for, not the size the snapshot states. A snapshot that left a size out recorded 0.
- A document whose snapshot entry lists a version with no `version_number` keeps its entry without one, with a gap, where it recorded version 0. A snapshot whose document has no `document_id` fails the run as an invalid response.
- Each release attaches `epack-collector-documents.manifest.json`, which the binary prints with `--describe`: every field the collector can write, with its label, summary, kind, topic and level, the vendor page that explains it where one does, and for each level the question it answers and the access it needs, from `docs/schema/levels.json`. The schema now gives every number and true-or-false value a kind and a topic, and most other fields too, with `context` for identifiers, timestamps and notes on the collection that no reviewer judges.

## v0.2.1

- The collector is built on epack v0.12.2.

