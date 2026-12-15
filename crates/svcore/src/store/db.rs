//! Record-level encrypted persistence prototype. Metadata is not confidential.
//! No automatic migrations, device unlock, external rollback witness or blob store.
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use zeroize::Zeroizing;
use crate::keystone::{self, record::{self, Context}, keys::Collection};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Database,
    Conflict,
    NotFound,
    InvalidRevision,
    Crypto(keystone::Error),
}
impl From<rusqlite::Error> for Error {
    fn from(_: rusqlite::Error) -> Self { Self::Database }
}
impl From<keystone::Error> for Error {
    fn from(error: keystone::Error) -> Self { Self::Crypto(error) }
}

pub struct Store {
    db: Connection,
    vault_id: [u8;16],
}

impl Store {
    /// The caller supplies an explicitly opened database. No implicit path creation.
    pub fn initialize(db: Connection, vault_id: [u8;16]) -> Result<Self, Error> {
        db.pragma_update(None, "trusted_schema", "OFF")?;
        db.pragma_update(None, "synchronous", "FULL")?;
        db.execute_batch(include_str!("schema.sql"))?;
        Ok(Self { db, vault_id })
    }

    /// Attach an already initialized store without creating missing tables.
    pub(crate) fn attach(db: Connection, vault_id: [u8;16]) -> Result<Self, Error> {
        db.pragma_update(None, "trusted_schema", "OFF")?;
        db.pragma_update(None, "synchronous", "FULL")?;
        Ok(Self { db, vault_id })
    }

    fn revision(&self, context: &Context) -> Result<i64, Error> {
        if self.vault_id != context.vault_id || context.revision == 0 {
            return Err(Error::InvalidRevision);
        }
        i64::try_from(context.revision).map_err(|_| Error::InvalidRevision)
    }

    /// Insert revision one, or atomically compare-and-swap an existing revision.
    /// Collection, kind and schema must remain unchanged on update.
    pub fn put(&mut self, key: &[u8;32], context: &Context, expected: Option<u64>, plaintext: &[u8]) -> Result<(), Error> {
        let revision = self.revision(context)?;
        let previous = match expected {
            None if revision == 1 => None,
            Some(p) if p.checked_add(1) == Some(context.revision) && p > 0 => {
                Some(i64::try_from(p).map_err(|_| Error::InvalidRevision)?)
            }
            _ => return Err(Error::InvalidRevision),
        };
        let blob = record::seal(key, context, plaintext)?;
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let changed = if let Some(old) = previous {
            // Authenticate the existing ciphertext before replacing it. A caller
            // using the wrong key must not be allowed to destroy a record.
            let existing: Option<Vec<u8>> = tx.query_row(
                "SELECT ciphertext FROM guardian_records_v1 WHERE vault_id=?1 AND record_id=?2 AND collection=?3 AND kind=?4 AND schema_version=?5 AND revision=?6 AND length(ciphertext) BETWEEN 40 AND 1048616",
                params![&context.vault_id[..], &context.record_id[..], context.collection.code(), context.kind, context.schema, old],
                |row| row.get(0),
            ).optional()?;
            let existing = existing.ok_or(Error::Conflict)?;
            let old_context = Context { revision: old as u64, ..*context };
            let _authenticated = record::open(key, &old_context, &existing)?;
            tx.execute(
                "UPDATE guardian_records_v1 SET revision=?1,ciphertext=?2 WHERE vault_id=?3 AND record_id=?4 AND collection=?5 AND kind=?6 AND schema_version=?7 AND revision=?8",
                params![revision, blob, &context.vault_id[..], &context.record_id[..], context.collection.code(), context.kind, context.schema, old],
            )?
        } else {
            tx.execute(
                "INSERT INTO guardian_records_v1(vault_id,record_id,collection,kind,schema_version,revision,ciphertext) VALUES(?1,?2,?3,?4,?5,?6,?7) ON CONFLICT(vault_id,record_id) DO NOTHING",
                params![&context.vault_id[..], &context.record_id[..], context.collection.code(), context.kind, context.schema, revision, blob],
            )?
        };
        if changed != 1 { return Err(Error::Conflict); }
        tx.commit()?;
        Ok(())
    }

    /// Atomic insert-only batch. Encrypt and validate every item before committing.
    pub(crate) fn insert_batch(&mut self,key:&[u8;32],items:&[(Context,Zeroizing<Vec<u8>>)]) -> Result<(),Error>{
        if items.len()>10000 {return Err(Error::InvalidRevision);}
        let tx=self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for (context,plain) in items {
            if context.vault_id!=self.vault_id || context.revision!=1 {return Err(Error::InvalidRevision);}
            let blob=record::seal(key,context,plain)?;
            let changed=tx.execute("INSERT INTO guardian_records_v1(vault_id,record_id,collection,kind,schema_version,revision,ciphertext) VALUES(?1,?2,?3,?4,?5,1,?6) ON CONFLICT(vault_id,record_id) DO NOTHING",params![&context.vault_id[..],&context.record_id[..],context.collection.code(),context.kind,context.schema,blob])?;
            if changed!=1 {return Err(Error::Conflict);}
        }
        tx.commit()?;
        Ok(())
    }

    /// Delete an exact authenticated revision. No guarantee of physical erasure.
    pub(crate) fn remove(&mut self,key:&[u8;32],context:&Context)->Result<(),Error>{
        let revision=self.revision(context)?;
        let tx=self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let blob:Option<Vec<u8>>=tx.query_row("SELECT ciphertext FROM guardian_records_v1 WHERE vault_id=?1 AND record_id=?2 AND collection=?3 AND kind=?4 AND schema_version=?5 AND revision=?6 AND length(ciphertext) BETWEEN 40 AND 1048616",params![&context.vault_id[..],&context.record_id[..],context.collection.code(),context.kind,context.schema,revision],|r|r.get(0)).optional()?;
        let _plain=record::open(key,context,&blob.ok_or(Error::NotFound)?)?;
        let changed=tx.execute("DELETE FROM guardian_records_v1 WHERE vault_id=?1 AND record_id=?2 AND revision=?3",params![&context.vault_id[..],&context.record_id[..],revision])?;
        if changed!=1 {return Err(Error::Conflict);}
        tx.commit()?;
        Ok(())
    }

    /// Return untrusted metadata for at most 100 records. A caller must
    /// authenticate each selected record with get() before displaying content.
    pub fn list_contexts(&self, collection: Collection, after: Option<[u8;16]>, limit: usize) -> Result<Vec<Context>,Error> {
        if !(1..=100).contains(&limit){return Err(Error::InvalidRevision);}
        let cursor=after.as_ref().map(|a| &a[..]);
        let mut stmt=self.db.prepare("SELECT record_id,kind,schema_version,revision FROM guardian_records_v1 WHERE vault_id=?1 AND collection=?2 AND (?3 IS NULL OR record_id>?3) AND length(record_id)=16 ORDER BY record_id LIMIT ?4")?;
        let rows=stmt.query_map(params![&self.vault_id[..],collection.code(),cursor,limit as i64],|r|Ok((r.get::<_,Vec<u8>>(0)?,r.get::<_,u16>(1)?,r.get::<_,u16>(2)?,r.get::<_,i64>(3)?)))?;
        let mut out=Vec::new();
        for row in rows {
            let (id,kind,schema,revision)=row?;
            if kind==0 || schema==0 || revision<=0 {return Err(Error::InvalidRevision);}
            let record_id=id.try_into().map_err(|_|Error::InvalidRevision)?;
            out.push(Context{vault_id:self.vault_id,record_id,collection,kind,schema,revision:revision as u64});
        }
        Ok(out)
    }

    /// Read and authenticate the caller's exact expected record context.
    pub fn get(&self, key: &[u8;32], context: &Context) -> Result<Zeroizing<Vec<u8>>, Error> {
        let revision = self.revision(context)?;
        let blob: Option<Vec<u8>> = self.db.query_row(
            "SELECT ciphertext FROM guardian_records_v1 WHERE vault_id=?1 AND record_id=?2 AND collection=?3 AND kind=?4 AND schema_version=?5 AND revision=?6 AND length(ciphertext) BETWEEN 40 AND 1048616",
            params![&context.vault_id[..], &context.record_id[..], context.collection.code(), context.kind, context.schema, revision],
            |row| row.get(0),
        ).optional()?;
        Ok(record::open(key, context, &blob.ok_or(Error::NotFound)?)?)
    }
}
