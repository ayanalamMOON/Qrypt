# Migration patch drafts

`proposeMigrationPatch` asks the configured local inference provider for one minimal unified diff tied to a deterministic finding and its repository-relative evidence. The proposal validator limits paths to existing evidence files, rejects new/deleted/renamed files and binary patches, and marks every result as advisory. The CLI writes the draft without changing the checkout. Applying a draft is a separate, explicit action that requires terminal approval and uses a detached worktree; it never runs repository tests.
