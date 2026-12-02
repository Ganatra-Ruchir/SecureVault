use rusqlite::{Connection,OpenFlags};
use svcore::{vault::{Vault,Error},keystone::{keys::Collection,kdf::Profile},totp::{self,Algorithm}};

#[test]
fn lifecycle_and_multiple_accounts(){
    let temp=tempfile::tempdir().unwrap();
    let path=temp.path().join("guardian-test.sqlite");
    let pass=b"synthetic master passphrase";
    let mut vault=Vault::create(Connection::open(&path).unwrap(),pass,Profile::MobileV1).unwrap();
    let first=vault.new_record(Collection::Logins,1,1,b"same service: first synthetic account").unwrap();
    let second=vault.new_record(Collection::Logins,1,1,b"same service: second synthetic account").unwrap();
    assert_ne!(first.record_id,second.record_id);
    let updated=vault.update(&first,b"updated synthetic account").unwrap();
    assert!(vault.update(&first,b"stale update").is_err());
    vault.lock();
    let connect=||Connection::open_with_flags(&path,OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    assert!(Vault::open(connect(),b"synthetic incorrect passphrase").is_err());
    assert_eq!(Vault::create(connect(),pass,Profile::MobileV1).err(),Some(Error::AlreadyInitialized));
    let vault=Vault::open(connect(),pass).unwrap();
    assert_eq!(&vault.read(&updated).unwrap()[..],b"updated synthetic account");
    assert_eq!(&vault.read(&second).unwrap()[..],b"same service: second synthetic account");
    assert!(vault.read(&first).is_err());
}
#[test]
fn open_does_not_initialize_empty_database(){
    assert_eq!(Vault::open(Connection::open_in_memory().unwrap(),b"synthetic master passphrase").err(),Some(Error::InvalidHeader));
}
#[test]
fn rfc6238_appendix_b(){
    let times=[59,1111111109,1111111111,1234567890,2000000000,20000000000];
    let vectors=[
        (Algorithm::Sha1,&b"12345678901234567890"[..],["94287082","07081804","14050471","89005924","69279037","65353130"]),
        (Algorithm::Sha256,&b"12345678901234567890123456789012"[..],["46119246","68084774","67062674","91819424","90698825","77737706"]),
        (Algorithm::Sha512,&b"1234567890123456789012345678901234567890123456789012345678901234"[..],["90693936","25091201","99943326","93441116","38618901","47863826"])
    ];
    for (alg,seed,expected) in vectors {
        for (time,want) in times.into_iter().zip(expected) {
            assert_eq!(totp::code(seed,time,alg,8,30).unwrap().as_str(),want);
        }
    }
    assert!(totp::code(b"short",59,Algorithm::Sha1,6,30).is_err());
    assert!(totp::code(b"12345678901234567890",59,Algorithm::Sha1,7,30).is_err());
    assert_eq!(totp::code(b"12345678901234567890",59,Algorithm::Sha1,6,30).unwrap().as_str(),"287082");
}
