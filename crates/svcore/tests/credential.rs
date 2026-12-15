use rusqlite::Connection;
use svcore::{credential::{Credential,matches_origin},vault::Vault,keystone::{kdf::Profile,keys::Collection}};

#[test]
fn conservative_origin_matching(){
    assert!(matches_origin("https://example.com/login","https://EXAMPLE.com/account"));
    assert!(matches_origin("https://example.com:443/login","https://example.com"));
    for target in ["http://example.com","https://example.com.evil.test","https://evil.test/?q=example.com",
        "https://sub.example.com","https://example.com:444","https://example.com@evil.test","https://example.com./","https://evil.test@example.com","https://examp1e.com","javascript:alert(1)"]{
        assert!(!matches_origin("https://example.com",target),"{target}");
    }
}
#[test]
fn typed_logins_are_distinct_and_paginated(){
    let mut vault=Vault::create(Connection::open_in_memory().unwrap(),b"synthetic master passphrase",Profile::MobileV1).unwrap();
    let mut login=Credential{label:"Example".into(),account:"first".into(),password:"synthetic-first-secret".into(),website:Some("https://example.com".into()),notes:String::new()};
    let a=vault.add_login(&login).unwrap();
    login.account="second".into();
    let b=vault.add_login(&login).unwrap();
    assert_ne!(a.record_id,b.record_id);
    let page=vault.list(Collection::Logins,None,1).unwrap();
    assert_eq!(page.len(),1);
    let next=vault.list(Collection::Logins,Some(page[0].record_id),1).unwrap();
    assert_eq!(next.len(),1);
    assert!(vault.list(Collection::Logins,Some(next[0].record_id),1).unwrap().is_empty());
    assert!(vault.list(Collection::Logins,None,101).is_err());
    assert_eq!(vault.read_login(&a).unwrap().account,"first");
    assert_eq!(vault.read_login(&b).unwrap().account,"second");
    login.website=Some("http://example.com".into());
    assert!(vault.update_login(&b,&login).is_err());
}
