# Casebook generation

The previous workbench displayed isolated analysis results. Casebook adds an
investigation lifecycle: explicitly import authorized pseudonymous summaries,
inspect evidence, checkpoint, compare, restore, save encrypted history.
Each checkpoint stores a normalized snapshot with component SHA-256 digests,
revision number, creation timestamp and previous revision digest. Validation
reconstructs the chain. Whole-archive rollback or chain rewriting by a party
with the passphrase is not detectable. The chain is internal consistency,
not proof of collection time, source authenticity or legal chain of custody.
Casebook encryption uses the existing library-based Fernet/PBKDF2 parameters,
a new random salt and separate format. No overwrite or automatic saving.
Working changes after the final checkpoint are NOT saved in the journal.
Restoring a checkpoint clears transient binary observations and preserves
history. Clear/demo/open-casebook operations can discard unsaved working state
and history only after explicit confirmation when nonempty. No real data was
used in tests. Independent audit and signing remain required.
