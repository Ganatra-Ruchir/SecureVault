use rusqlite::Connection;
use svcore::{vault::Vault,credential::Credential,health,keystone::{keys::Collection,kdf::Profile}};
fn item(label:&str,password:&str)->Credential{Credential{label:label.into(),account:"synthetic".into(),password:password.into(),website:None,notes:String::new()}}
#[test]
fn batch_is_atomic_and_remove_requires_current_revision(){
    let mut vault=Vault::create(Connection::open_in_memory().unwrap(),b"synthetic long passphrase",Profile::MobileV1).unwrap();
    let bad=[item("valid","long synthetic password"),item("","invalid")];
    assert!(vault.import_logins(&bad).is_err());
    assert!(vault.list(Collection::Logins,None,100).unwrap().is_empty());
    let good=[item("same","password123"),item("same","password123")];
    let records=vault.import_logins(&good).unwrap();
    let health=health::review(&good);
    assert_eq!((health.total,health.reused,health.obvious),(2,2,2));
    let updated=vault.update_login(&records[0],&item("same","new password")).unwrap();
    assert!(vault.remove(&records[0]).is_err());
    vault.remove(&updated).unwrap();
    assert!(vault.read_login(&updated).is_err());
    assert_eq!(vault.read_login(&records[1]).unwrap().label,"same");
}
