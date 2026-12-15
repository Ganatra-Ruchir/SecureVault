//! Interactive local vault preview. Never pass secrets in command arguments.
use std::{env,io::{self,Read,Write,IsTerminal},path::Path};
use rusqlite::{Connection,OpenFlags};
use svcore::{vault::Vault,credential::Credential,health,keystone::{kdf::Profile,keys::Collection,record::Context}};
use zeroize::Zeroizing;

type Result<T>=std::result::Result<T,String>;
fn fail<E:std::fmt::Debug>(_:E)->String{"Operation refused or failed; check the path, passphrase and current record state.".into()}
fn prompt(label:&str)->Result<String>{
    if !io::stdin().is_terminal(){return Err("Interactive terminal required".into());}
    eprint!("{label}: ");io::stderr().flush().map_err(fail)?;
    let mut value=String::new();io::stdin().read_line(&mut value).map_err(fail)?;
    if value.len()>16384{return Err("Input too long".into());}
    Ok(value.trim_end_matches(['\r','\n']).to_owned())
}
fn secret(label:&str)->Result<Zeroizing<String>>{
    rpassword::prompt_password(label).map(Zeroizing::new).map_err(fail)
}
fn new_pass()->Result<Zeroizing<String>>{
    let p=secret("New master passphrase: ")?;
    let q=secret("Repeat master passphrase: ")?;
    if p!=q || p.len()<15 || p.len()>4096{return Err("Passphrases must match and contain at least 15 bytes.".into());}
    Ok(p)
}
fn open(path:&Path)->Result<Vault>{
    if !path.symlink_metadata().map_err(fail)?.file_type().is_file(){return Err("Use a regular vault file.".into());}
    let pass=secret("Master passphrase: ")?;
    Vault::open(Connection::open_with_flags(path,OpenFlags::SQLITE_OPEN_READ_WRITE).map_err(fail)?,pass.as_bytes()).map_err(fail)
}
fn new_file(path:&Path,items:&[Credential])->Result<()>{
    if path.symlink_metadata().is_ok(){return Err("Destination already exists; nothing overwritten.".into());}
    let pass=new_pass()?;
    let parent=path.parent().filter(|p|!p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    // A private temporary file in the destination directory; only publish the
    // completed encrypted database, never overwrite a preexisting destination.
    let tmp=tempfile::Builder::new().prefix(".guardian-").tempfile_in(parent).map_err(fail)?;
    let mut vault=Vault::create(Connection::open(tmp.path()).map_err(fail)?,pass.as_bytes(),Profile::DesktopV1).map_err(fail)?;
    vault.import_logins(items).map_err(fail)?;
    vault.lock();
    tmp.as_file().sync_all().map_err(fail)?;
    tmp.persist_noclobber(path).map_err(fail)?;
    eprintln!("Created encrypted preview vault with {} login records.",items.len());
    Ok(())
}
fn all_logins(vault:&Vault)->Result<Vec<(Context,Credential)>>{
    let mut result=Vec::new();let mut cursor=None;
    loop {
        let page=vault.list(Collection::Logins,cursor,100).map_err(fail)?;
        if page.is_empty(){break;}
        cursor=page.last().map(|c|c.record_id);
        for c in page {
            if result.len()>=10000{return Err("Credential count exceeds preview limit".into());}
            result.push((c,vault.read_login(&c).map_err(fail)?));
        }
    }
    Ok(result)
}
fn run()->Result<()>{
    let args:Vec<_>=env::args_os().collect();
    let command=args.get(1).and_then(|x|x.to_str()).unwrap_or("");
    if command=="--help" || command=="help" || args.len()==1 {
        println!("Guardian experimental local vault\nUsage: guardian <create|import-new|list|add|edit|remove|reveal|health|verify> <vault-path>\nUse synthetic data. import-new reads a bounded JSON array from stdin; no secrets in command arguments.");return Ok(());
    }
    if args.len()!=3{return Err("Expected command and vault path.".into());}
    let path=Path::new(&args[2]);
    if command=="create"{return new_file(path,&[]);}
    if command=="import-new"{
        if io::stdin().is_terminal(){return Err("import-new requires an explicit pipe from a trusted importer, not terminal input.".into());}
        let mut raw=Zeroizing::new(Vec::new());
        io::stdin().take(16*1024*1024+1).read_to_end(&mut raw).map_err(fail)?;
        if raw.len()>16*1024*1024{return Err("Import exceeds limit".into());}
        let items:Vec<Credential>=serde_json::from_slice(&raw).map_err(fail)?;
        if items.len()>10000{return Err("Too many records".into());}
        return new_file(path,&items);
    }
    let mut vault=open(path)?;
    match command {
        "list"|"verify"|"health"=>{
            let items=all_logins(&vault)?;
            if command=="list"{
                for (i,(_,item)) in items.iter().enumerate(){println!("{}: {:?}",i+1,item.label);}
            } else if command=="verify"{println!("Authenticated {} login records. Completeness and rollback are not verified.",items.len());}
            else {
                let items:Vec<_>=items.into_iter().map(|(_,v)|v).collect();
                let h=health::review(&items);
                println!("Records: {} | Short: {} | Reused: {} | Obvious patterns: {}. Offline heuristics, not a breach check.",h.total,h.short,h.reused,h.obvious);
            }
        }
        "add"=>{
            let label=prompt("Service label")?;let account=prompt("Account")?;
            let password=secret("Account password: ")?;
            let url=prompt("HTTPS website (blank if unknown)")?;
            let item=Credential{label,account,password:password.to_string(),website:if url.is_empty(){None}else{Some(url)},notes:String::new()};
            vault.add_login(&item).map_err(fail)?;
            println!("Encrypted login added.");
        }
        "edit"|"remove"|"reveal"=>{
            let items=all_logins(&vault)?;
            for (i,(_,item)) in items.iter().enumerate(){println!("{}: {:?}",i+1,item.label);}
            let index:usize=prompt("Select record number")?.parse().map_err(fail)?;
            let (ctx,old)=items.get(index.checked_sub(1).ok_or("Invalid record")?).ok_or("Invalid record")?;
            if command=="reveal"{
                if !io::stdout().is_terminal(){return Err("Password reveal requires a local terminal.".into());}
                if prompt("Password will remain in terminal scrollback. Type REVEAL to continue")?=="REVEAL"{println!("{:?}",old.password);}
            }else if command=="remove"{
                if prompt("Type DELETE to confirm")?=="DELETE"{vault.remove(ctx).map_err(fail)?;println!("Record removed (not secure physical erasure).");}
            }else{
                let password=secret("Replacement account password: ")?;
                let item=Credential{label:old.label.clone(),account:old.account.clone(),password:password.to_string(),website:old.website.clone(),notes:old.notes.clone()};
                vault.update_login(ctx,&item).map_err(fail)?;println!("Record updated.");
            }
        }
        _=>return Err("Unknown command; use --help.".into())
    }
    vault.lock();Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1);}}
