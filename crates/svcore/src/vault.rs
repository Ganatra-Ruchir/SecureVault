//! Explicit native vault lifecycle. Experimental format, not a legacy migration.
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use zeroize::Zeroizing;
use crate::{keystone::{self, kdf::{Profile, derive_wrapping_key}, keys::{new_vault_key, wrap_vault_key, unwrap_vault_key, Collection}, record::Context}, store::db::{self,Store}};

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error {
    AlreadyInitialized, InvalidHeader, InvalidCredential, Database, Crypto(keystone::Error), Store(db::Error),
}
impl From<rusqlite::Error> for Error { fn from(_:rusqlite::Error)->Self {Self::Database} }
impl From<keystone::Error> for Error { fn from(e:keystone::Error)->Self {Self::Crypto(e)} }
impl From<db::Error> for Error { fn from(e:db::Error)->Self {Self::Store(e)} }

const HEADER:&str="CREATE TABLE guardian_header_v1 (singleton INTEGER PRIMARY KEY CHECK(singleton=1), vault_id BLOB NOT NULL CHECK(length(vault_id)=16), salt BLOB NOT NULL CHECK(length(salt)=16), profile INTEGER NOT NULL CHECK(profile IN (1,2)), wrapped_key BLOB NOT NULL CHECK(length(wrapped_key)=72)) STRICT;";

pub struct Vault {
    store: Store,
    id: [u8;16],
    key: Zeroizing<[u8;32]>,
}
impl Vault {
    /// Explicit initialization of an otherwise empty, caller-opened connection.
    /// Never converts existing databases or legacy files.
    pub fn create(mut connection:Connection, passphrase:&[u8], profile:Profile)->Result<Self,Error>{
        connection.pragma_update(None,"trusted_schema","OFF")?;
        connection.pragma_update(None,"synchronous","FULL")?;
        let mut id=[0;16];
        let mut salt=[0;16];
        getrandom::getrandom(&mut id).map_err(|_|keystone::Error::Randomness)?;
        getrandom::getrandom(&mut salt).map_err(|_|keystone::Error::Randomness)?;
        let key=new_vault_key()?;
        let wrapping=derive_wrapping_key(passphrase,&salt,profile)?;
        let wrapped=wrap_vault_key(&wrapping,&key,&id,&salt,profile)?;
        let tx=connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let count:i64=tx.query_row("SELECT count(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'",[],|r|r.get(0))?;
        if count!=0 {return Err(Error::AlreadyInitialized);}
        tx.execute_batch(HEADER)?;
        tx.execute_batch(include_str!("store/schema.sql"))?;
        let code=match profile {Profile::DesktopV1=>1,Profile::MobileV1=>2};
        tx.execute("INSERT INTO guardian_header_v1 VALUES(1,?1,?2,?3,?4)",params![&id[..],&salt[..],code,&wrapped[..]])?;
        tx.commit()?;
        let store=Store::attach(connection,id)?;
        Ok(Self{store,id,key})
    }

    /// Open only a valid initialized database; no table creation or fallback.
    pub fn open(connection:Connection,passphrase:&[u8])->Result<Self,Error>{
        connection.pragma_update(None,"trusted_schema","OFF")?;
        let count:i64=connection.query_row("SELECT count(*) FROM sqlite_schema WHERE type='table' AND name IN ('guardian_header_v1','guardian_records_v1')",[],|r|r.get(0))?;
        if count!=2 {return Err(Error::InvalidHeader);}
        let row:Option<(Vec<u8>,Vec<u8>,i64,Vec<u8>)>=connection.query_row("SELECT vault_id,salt,profile,wrapped_key FROM guardian_header_v1 WHERE singleton=1 AND length(vault_id)=16 AND length(salt)=16 AND length(wrapped_key)=72",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional()?;
        let (id,salt,profile,wrapped)=row.ok_or(Error::InvalidHeader)?;
        let id:[u8;16]=id.try_into().map_err(|_|Error::InvalidHeader)?;
        let salt:[u8;16]=salt.try_into().map_err(|_|Error::InvalidHeader)?;
        let wrapped:[u8;72]=wrapped.try_into().map_err(|_|Error::InvalidHeader)?;
        let profile=match profile {1=>Profile::DesktopV1,2=>Profile::MobileV1,_=>return Err(Error::InvalidHeader)};
        let wrapping=derive_wrapping_key(passphrase,&salt,profile)?;
        let key=unwrap_vault_key(&wrapping,&wrapped,&id,&salt,profile)?;
        let store=Store::attach(connection,id)?;
        Ok(Self{store,id,key})
    }

    pub fn new_record(&mut self,collection:Collection,kind:u16,schema:u16,plaintext:&[u8])->Result<Context,Error>{
        let mut record_id=[0;16];
        getrandom::getrandom(&mut record_id).map_err(|_|keystone::Error::Randomness)?;
        // RFC 9562 UUID v4, independent from the secret key.
        record_id[6]=(record_id[6]&0x0f)|0x40;
        record_id[8]=(record_id[8]&0x3f)|0x80;
        let c=Context{vault_id:self.id,record_id,collection,kind,schema,revision:1};
        self.store.put(&self.key,&c,None,plaintext)?;
        Ok(c)
    }

    pub(crate) fn insert_batch(&mut self,collection:Collection,kind:u16,schema:u16,items:Vec<Zeroizing<Vec<u8>>>)->Result<Vec<Context>,Error>{
        if items.len()>10000 {return Err(Error::InvalidCredential);}
        let mut records=Vec::with_capacity(items.len());
        for plain in items {
            let mut record_id=[0;16];
            getrandom::getrandom(&mut record_id).map_err(|_|keystone::Error::Randomness)?;
            record_id[6]=(record_id[6]&0x0f)|0x40;
            record_id[8]=(record_id[8]&0x3f)|0x80;
            records.push((Context{vault_id:self.id,record_id,collection,kind,schema,revision:1},plain));
        }
        self.store.insert_batch(&self.key,&records)?;
        Ok(records.into_iter().map(|(c,_)|c).collect())
    }

    pub fn remove(&mut self,context:&Context)->Result<(),Error>{
        Ok(self.store.remove(&self.key,context)?)
    }

    pub fn update(&mut self,previous:&Context,plaintext:&[u8])->Result<Context,Error>{
        let c=Context{revision:previous.revision.checked_add(1).ok_or(db::Error::InvalidRevision)?,..*previous};
        self.store.put(&self.key,&c,Some(previous.revision),plaintext)?;
        Ok(c)
    }

    /// Candidate metadata only. Authenticate individual records before use.
    pub fn list(&self,collection:Collection,after:Option<[u8;16]>,limit:usize)->Result<Vec<Context>,Error>{
        Ok(self.store.list_contexts(collection,after,limit)?)
    }

    pub fn read(&self,context:&Context)->Result<Zeroizing<Vec<u8>>,Error>{
        Ok(self.store.get(&self.key,context)?)
    }

    /// Consumes the session and drops its zeroizing key buffer.
    pub fn lock(self) {}
}
