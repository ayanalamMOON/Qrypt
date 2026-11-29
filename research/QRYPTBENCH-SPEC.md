# QryptBench specification

QryptBench is the benchmark suite for cryptographic discovery and PQC migration intelligence.

## Collections

1. `CryptoFixtures`: synthetic source cases with exact expected findings.
2. `OpenSourceCorpus`: public repositories pinned to commits; store references and extraction manifests, not redistributed source unless permitted.
3. `StandardsCorpus`: document metadata, approved local copies and section-level provenance.
4. `MigrationCases`: expert-reviewed migration scenarios with constraints and expected caveats.

## Annotation fields

`case_id`, `repository_id`, `commit_sha`, `language`, `file_path`, `symbol`, `line_range`, `algorithm`, `cryptographic_role`, `expected_edges`, `expected_standards`, `expected_migration_direction`, `known_unknowns`, `reviewer_status`.

## Evaluation split

Use repository-level train/development/validation/test partitions. No files from the same repository commit family should leak between development and held-out test sets.
