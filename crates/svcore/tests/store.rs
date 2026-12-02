use rusqlite::Connection;
use svcore::{keystone::{keys::Collection,record::Context},store::db::{Store,Error}};

#[test]
fn revision_conflicts_and_wrong_key_cannot_destroy_data() {
    let mut store=Store::initialize(Connection::open_in_memory().unwrap(),[1;16]).unwrap();
    let key=[3;32];
    let c=Context {vault_id:[1;16],record_id:[2;16],collection:Collection::Logins,kind:1,schema:1,revision:1};
    store.put(&key,&c,None,b"first").unwrap();
    assert_eq!(&store.get(&key,&c).unwrap()[..],b"first");
    assert_eq!(store.put(&key,&c,None,b"overwrite"),Err(Error::Conflict));
    let c2=Context {revision:2,..c};
    assert!(store.put(&[0;32],&c2,Some(1),b"wrong key").is_err());
    assert_eq!(&store.get(&key,&c).unwrap()[..],b"first");
    store.put(&key,&c2,Some(1),b"second").unwrap();
    assert_eq!(&store.get(&key,&c2).unwrap()[..],b"second");
    assert_eq!(store.get(&key,&c).err(),Some(Error::NotFound));
    assert_eq!(store.put(&key,&c2,Some(1),b"stale"),Err(Error::Conflict));
    let c3=Context {revision:3,..c};
    assert_eq!(store.put(&key,&c3,Some(1),b"skip"),Err(Error::InvalidRevision));
    let other=Context {vault_id:[4;16],..c};
    assert_eq!(store.put(&key,&other,None,b"other"),Err(Error::InvalidRevision));
}
