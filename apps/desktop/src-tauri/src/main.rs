#![forbid(unsafe_code)]
use std::{sync::Mutex,time::{Duration,Instant},path::PathBuf};
use tauri::{Manager,State};
use rusqlite::{Connection,OpenFlags};
use serde::Serialize;
use zeroize::Zeroizing;
use svcore::{vault::Vault,credential::Credential,health,keystone::{kdf::Profile,keys::Collection,record::Context}};
struct Session { vault:Vault, activity:Instant }
type Shared=Mutex<Option<Session>>;
type Result<T>=std::result::Result<T,String>;
fn fail<E>(_:E)->String{"Operation refused or failed. No plaintext export was created.".into()}
fn path(app:&tauri::AppHandle)->Result<PathBuf>{
    let dir=app.path().app_data_dir().map_err(fail)?;
    std::fs::create_dir_all(&dir).map_err(fail)?;
    Ok(dir.join("guardian-preview.sqlite"))
}
fn access<T>(state:&State<'_,Shared>,action:impl FnOnce(&mut Vault)->Result<T>)->Result<T>{
    let mut guard=state.lock().map_err(fail)?;
    if guard.as_ref().is_some_and(|s|s.activity.elapsed()>=Duration::from_secs(120)){*guard=None;}
    let s=guard.as_mut().ok_or("Vault locked")?;
    let result=action(&mut s.vault);
    s.activity=Instant::now();
    result
}
#[tauri::command]
fn vault_exists(app:tauri::AppHandle)->Result<bool>{Ok(path(&app)?.exists())}
#[tauri::command]
fn unlock(app:tauri::AppHandle,state:State<'_,Shared>,passphrase:String,create:bool)->Result<()>{
    let passphrase=Zeroizing::new(passphrase);
    let mut guard=state.lock().map_err(fail)?;
    *guard=None;
    let path=path(&app)?;
    let vault=if create{
        if path.symlink_metadata().is_ok(){return Err("Vault already exists.".into());}
        let tmp=tempfile::NamedTempFile::new_in(path.parent().ok_or("Invalid path")?).map_err(fail)?;
        let v=Vault::create(Connection::open(tmp.path()).map_err(fail)?,passphrase.as_bytes(),Profile::DesktopV1).map_err(fail)?;
        v.lock();
        tmp.as_file().sync_all().map_err(fail)?;
        tmp.persist_noclobber(&path).map_err(fail)?;
        Vault::open(Connection::open_with_flags(&path,OpenFlags::SQLITE_OPEN_READ_WRITE).map_err(fail)?,passphrase.as_bytes()).map_err(fail)?
    }else{
        if !path.symlink_metadata().map_err(fail)?.file_type().is_file(){return Err("Vault is not a regular file.".into());}
        Vault::open(Connection::open_with_flags(&path,OpenFlags::SQLITE_OPEN_READ_WRITE).map_err(fail)?,passphrase.as_bytes()).map_err(fail)?
    };
    *guard=Some(Session{vault,activity:Instant::now()});
    Ok(())
}
#[tauri::command]
fn lock(state:State<'_,Shared>)->Result<()>{*state.lock().map_err(fail)?=None;Ok(())}
fn records(v:&Vault)->Result<Vec<(Context,Credential)>>{
    let mut out=Vec::new();let mut cursor=None;
    loop{let p=v.list(Collection::Logins,cursor,100).map_err(fail)?;
        if p.is_empty(){break;}
        cursor=p.last().map(|c|c.record_id);
        for c in p{if out.len()>=10000{return Err("Vault exceeds preview limit".into());}out.push((c,v.read_login(&c).map_err(fail)?));}}
    Ok(out)
}
#[derive(Serialize)]
struct LoginSummary { id:String,revision:String,label:String,account:String }
fn id(c:&Context)->String{c.record_id.iter().map(|b|format!("{b:02x}")).collect()}
#[tauri::command]
fn list(state:State<'_,Shared>)->Result<Vec<LoginSummary>>{
    access(&state,|v|Ok(records(v)?.into_iter().map(|(c,item)|LoginSummary{id:id(&c),revision:c.revision.to_string(),label:item.label.clone(),account:item.account.clone()}).collect()))
}
#[tauri::command]
fn add(state:State<'_,Shared>,label:String,account:String,password:String,website:String)->Result<()>{
    let item=Credential{label,account,password,website:if website.is_empty(){None}else{Some(website)},notes:String::new()};
    access(&state,|v|{v.add_login(&item).map_err(fail)?;Ok(())})
}
fn selected(v:&Vault,record_id:&str,revision:&str)->Result<(Context,Credential)>{
    records(v)?.into_iter().find(|(c,_)|id(c)==record_id&&c.revision.to_string()==revision).ok_or("Record missing or changed; refresh the list.".into())
}
#[tauri::command]
fn remove(state:State<'_,Shared>,record_id:String,revision:String)->Result<()>{
    access(&state,|v|{let (c,_)=selected(v,&record_id,&revision)?;v.remove(&c).map_err(fail)})
}
#[tauri::command]
fn reveal(state:State<'_,Shared>,record_id:String,revision:String)->Result<String>{
    access(&state,|v|{let (_,item)=selected(v,&record_id,&revision)?;Ok(item.password.clone())})
}
#[tauri::command]
fn health_summary(state:State<'_,Shared>)->Result<[usize;4]>{
    access(&state,|v|{let items:Vec<_>=records(v)?.into_iter().map(|(_,i)|i).collect();
        let h=health::review(&items);Ok([h.total,h.short,h.reused,h.obvious])})
}
fn main(){
    tauri::Builder::default().manage(Mutex::new(None::<Session>))
      .on_window_event(|window,event|{if matches!(event,tauri::WindowEvent::Focused(false)){
          if let Ok(mut guard)=window.state::<Shared>().lock(){*guard=None;}
      }})
      .invoke_handler(tauri::generate_handler![vault_exists,unlock,lock,list,add,remove,reveal,health_summary])
      .run(tauri::generate_context!()).expect("Guardian desktop startup failed");
}
