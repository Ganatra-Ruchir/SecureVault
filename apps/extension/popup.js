"use strict";
function origin(value) {
  if (typeof value !== "string" || value.length > 2048 || /[\s\\]/u.test(value)) return null;
  try {
    const u = new URL(value);
    return u.protocol === "https:" && !u.username && !u.password && u.hostname ? u.origin : null;
  } catch { return null; }
}
document.querySelector("#check").addEventListener("click", async () => {
  const result = document.querySelector("#result");
  try {
    const [tab] = await chrome.tabs.query({active:true,currentWindow:true});
    const expected = origin(document.querySelector("#expected").value);
    const current = origin(tab?.url);
    result.textContent = !expected || !current ? "Cannot compare valid HTTPS origins." :
      expected === current ? "Exact origin matches. Continue to verify the request independently." :
      "Origin mismatch. Do not enter your credentials.";
  } catch { result.textContent = "Current page unavailable."; }
});

document.querySelector("#fill").addEventListener("click",async()=>{
  const result=document.querySelector("#result");
  const account=document.querySelector("#account"), password=document.querySelector("#password");
  const consent=document.querySelector("#consent");
  let a=account.value,p=password.value;
  account.value="";password.value="";
  const approved=consent.checked;consent.checked=false;
  try {
    const expected=origin(document.querySelector("#expected").value);
    const [tab]=await chrome.tabs.query({active:true,currentWindow:true});
    if(!approved||!expected||expected!==origin(tab?.url)||!Number.isInteger(tab.id)||!a||!p||a.length>1024||p.length>4096){
      result.textContent="Fill refused. Check the origin, consent and fields.";return;
    }
    const [response]=await chrome.scripting.executeScript({target:{tabId:tab.id,frameIds:[0]},world:"ISOLATED",func:(expected,account,password)=>{
      // Verify the actual destination in the page, not just the popup's tab URL.
      if(window.top!==window.self||location.protocol!=="https:"||location.origin!==expected)return false;
      const visible=e=>!e.disabled&&!e.readOnly&&e.getClientRects().length>0&&getComputedStyle(e).visibility==="visible"&&getComputedStyle(e).display!=="none";
      const passwords=[...document.querySelectorAll('input[type="password"]')].filter(visible);
      if(passwords.length!==1)return false;
      const pw=passwords[0],form=pw.form;
      if(!form||form.method.toLowerCase()!=="post"||new URL(form.action||location.href,location.href).origin!==expected)return false;
      if([...form.querySelectorAll('button[formaction],input[formaction]')].some(e=>new URL(e.formAction,location.href).origin!==expected))return false;
      const accounts=[...form.querySelectorAll('input[autocomplete="username"],input[type="email"],input[type="text"]')].filter(visible);
      if(accounts.length!==1||pw.value||accounts[0].value)return false;
      const set=Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,"value").set;
      // Site scripts can observe filled values. Never fill an untrusted site.
      set.call(accounts[0],account);set.call(pw,password);
      for(const el of [accounts[0],pw])el.dispatchEvent(new Event("input",{bubbles:true}));
      return true;
    },args:[expected,a,p]});
    result.textContent=response?.result===true?"Fields filled. Review before submitting.":"Fill refused: ambiguous form or changed origin.";
  }catch{result.textContent="Fill unavailable or refused.";}finally{a="";p="";}
});
