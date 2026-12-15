"use strict";
const $=id=>document.getElementById(id),invoke=(cmd,args={})=>window.__TAURI__.core.invoke(cmd,args);
let create=false,secretTimer;
function status(s){$("status").textContent=s;}
function clearSecret(){clearTimeout(secretTimer);$("secret").textContent="";$("secret").hidden=true;}
function locked(){clearSecret();$("items").replaceChildren();$("metrics").replaceChildren();for(const k of ["pass","repeat","label","account","password","website"])$(k).value="";$("workspace").hidden=true;$("gate").hidden=false;$("lock").hidden=true;}
async function refresh(){
  clearSecret();
  const [items,counts]=await Promise.all([invoke("list"),invoke("health_summary")]);
  $("items").replaceChildren();
  for(const item of items){
    const row=document.createElement("div");row.className="item";
    const label=document.createElement("span");label.textContent=item.label+" — "+item.account;row.append(label);
    const actions=document.createElement("div");
    const reveal=document.createElement("button");reveal.textContent="Reveal";reveal.addEventListener("click",async()=>{try{clearSecret();const value=await invoke("reveal",{recordId:item.id,revision:item.revision});$("secret").textContent=value;$("secret").hidden=false;secretTimer=setTimeout(clearSecret,15000);}catch{locked();status("Vault locked or record changed.");}});actions.append(reveal);
    const del=document.createElement("button");del.textContent="Remove";del.addEventListener("click",async()=>{if(del.dataset.confirm!=="yes"){del.dataset.confirm="yes";del.textContent="Confirm remove";setTimeout(()=>{del.dataset.confirm="";del.textContent="Remove";},5000);return;}try{await invoke("remove",{recordId:item.id,revision:item.revision});await refresh();}catch{status("Removal failed; refresh or unlock again.");}});actions.append(del);
    row.append(actions);$("items").append(row);
  }
  $("metrics").replaceChildren();
  ["Accounts","Short passwords","Reused passwords","Obvious patterns"].forEach((label,i)=>{const m=document.createElement("div");m.className="metric";const n=document.createElement("strong");n.textContent=counts[i];m.append(n,document.createTextNode(label));$("metrics").append(m);});
}
async function init(){try{create=!(await invoke("vault_exists"));$("unlock").textContent=create?"Create separate vault":"Unlock";$("repeat").hidden=!create;$("repeatLabel").hidden=!create;}catch{status("Vault path unavailable.");}}
$("unlock").addEventListener("click",async()=>{let p=$("pass").value;if(create&&p!==$("repeat").value){status("Passphrases do not match.");return;}$("pass").value="";$("repeat").value="";try{await invoke("unlock",{passphrase:p,create});p="";create=false;$("unlock").textContent="Unlock";$("repeat").hidden=true;$("repeatLabel").hidden=true;$("gate").hidden=true;$("workspace").hidden=false;$("lock").hidden=false;await refresh();status("Vault unlocked.");}catch{p="";locked();status("Could not open or create the vault.");}});
$("save").addEventListener("click",async()=>{let password=$("password").value;$("password").value="";try{await invoke("add",{label:$("label").value,account:$("account").value,password,website:$("website").value});password="";for(const k of ["label","account","website"])$(k).value="";await refresh();status("Account encrypted.");}catch{password="";status("Could not save; check inputs or unlock again.");}});
$("refresh").addEventListener("click",()=>refresh().catch(()=>{locked();status("Unlock again.");}));
$("lock").addEventListener("click",async()=>{locked();try{await invoke("lock");status("Locked.");}catch{status("Close the application to end the session.");}});
window.addEventListener("blur",()=>{locked();invoke("lock").catch(()=>{});});
let inactivity;for(const event of ["keydown","pointerdown"])window.addEventListener(event,()=>{clearTimeout(inactivity);inactivity=setTimeout(()=>{locked();invoke("lock").catch(()=>{});status("Locked after inactivity.");},120000);});
init();
