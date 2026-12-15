//! Typed local login records and conservative HTTPS origin matching.
use serde::{Serialize,Deserialize};
use zeroize::{Zeroize,Zeroizing};
use url::Url;
use crate::{vault::{Vault,Error},keystone::{keys::Collection,record::Context}};

pub const LOGIN_KIND:u16=1;
pub const LOGIN_SCHEMA:u16=1;

#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Credential {
    pub label:String,
    pub account:String,
    pub password:String,
    pub website:Option<String>,
    pub notes:String,
}

impl Drop for Credential {
    fn drop(&mut self){
        self.label.zeroize();
        self.account.zeroize();
        self.password.zeroize();
        self.website.zeroize();
        self.notes.zeroize();
    }
}

fn https_origin(value:&str)->Option<url::Origin>{
    if value.len()>2048 || value.chars().any(|c|c.is_control()||c.is_whitespace()) || value.contains('\\') {return None;}
    let u=Url::parse(value).ok()?;
    if u.scheme()!="https" || !u.username().is_empty() || u.password().is_some() || u.host_str().is_none(){return None;}
    Some(u.origin())
}

/// Exact HTTPS origin only, including non-default ports. No wildcard or
/// subdomain matching, network requests, credential injection or browser access.
pub fn matches_origin(saved:&str,requested:&str)->bool{
    match (https_origin(saved),https_origin(requested)){
        (Some(a),Some(b))=>a==b,
        _=>false,
    }
}

impl Credential {
    fn valid(&self)->bool{
        !self.label.trim().is_empty() && self.label.len()<=256 &&
        self.account.len()<=1024 && !self.password.is_empty() && self.password.len()<=4096 &&
        self.notes.len()<=16384 && self.website.as_ref().map_or(true,|u|https_origin(u).is_some())
    }
    fn encode(&self)->Result<Zeroizing<Vec<u8>>,Error>{
        if !self.valid(){return Err(Error::InvalidCredential);}
        serde_json::to_vec(self).map(Zeroizing::new).map_err(|_|Error::InvalidCredential)
    }
}

fn is_login(context:&Context)->bool{
    context.collection==Collection::Logins && context.kind==LOGIN_KIND && context.schema==LOGIN_SCHEMA
}

impl Vault {
    pub fn add_login(&mut self,item:&Credential)->Result<Context,Error>{
        self.new_record(Collection::Logins,LOGIN_KIND,LOGIN_SCHEMA,&item.encode()?)
    }
    /// All-or-nothing import of validated typed credentials.
    pub fn import_logins(&mut self,items:&[Credential])->Result<Vec<Context>,Error>{
        if items.len()>10000 {return Err(Error::InvalidCredential);}
        let encoded=items.iter().map(Credential::encode).collect::<Result<Vec<_>,_>>()?;
        self.insert_batch(Collection::Logins,LOGIN_KIND,LOGIN_SCHEMA,encoded)
    }

    pub fn read_login(&self,context:&Context)->Result<Credential,Error>{
        if !is_login(context){return Err(Error::InvalidCredential);}
        let raw=self.read(context)?;
        let item:Credential=serde_json::from_slice(&raw).map_err(|_|Error::InvalidCredential)?;
        if !item.valid(){return Err(Error::InvalidCredential);}
        Ok(item)
    }
    pub fn update_login(&mut self,context:&Context,item:&Credential)->Result<Context,Error>{
        if !is_login(context){return Err(Error::InvalidCredential);}
        self.update(context,&item.encode()?)
    }
}
