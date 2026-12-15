//! RFC 6238 TOTP using a caller-provided seed and Unix time. No network.
use hmac::{Hmac,Mac};
use sha1::Sha1;
use sha2::{Sha256,Sha512};
use zeroize::Zeroizing;

#[derive(Clone,Copy)]
pub enum Algorithm { Sha1, Sha256, Sha512 }
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error { InvalidInput }

pub fn code(seed:&[u8],unix_seconds:u64,algorithm:Algorithm,digits:u8,period:u32)->Result<Zeroizing<String>,Error>{
    if !(16..=128).contains(&seed.len()) || !matches!(digits,6|8) || !(15..=120).contains(&period) {
        return Err(Error::InvalidInput);
    }
    let moving=(unix_seconds/u64::from(period)).to_be_bytes();
    macro_rules! mac {
        ($digest:ty)=>{
            {
                let mut m=Hmac::<$digest>::new_from_slice(seed).map_err(|_|Error::InvalidInput)?;
                m.update(&moving);
                Zeroizing::new(m.finalize().into_bytes().to_vec())
            }
        }
    }
    let digest=match algorithm { Algorithm::Sha1=>mac!(Sha1),Algorithm::Sha256=>mac!(Sha256),Algorithm::Sha512=>mac!(Sha512) };
    let i=usize::from(digest[digest.len()-1]&0x0f);
    let number=u32::from_be_bytes([digest[i],digest[i+1],digest[i+2],digest[i+3]])&0x7fff_ffff;
    let value=number % 10u32.pow(u32::from(digits));
    Ok(Zeroizing::new(format!("{:0width$}",value,width=usize::from(digits))))
}
