package org.securevault.guardian;

import android.app.Activity;
import android.hardware.biometrics.BiometricPrompt;
import android.os.Build;
import android.os.CancellationSignal;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyProperties;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;

/** Device-local key wrapping prototype. Not integrated with the vault or passkeys.
 * Rejects software-only keys, requires strong biometric authentication per use.
 */
public final class BiometricKeyWrapper {
    private static final String ALIAS="guardian-preview-wrap-v1";
    private static final byte[] AAD="SecureVault/Guardian/android-device-wrap/v1".getBytes(StandardCharsets.UTF_8);
    private BiometricKeyWrapper(){}
    public interface Callback { void complete(byte[] result, byte[] nonce); void failed(); }
    private static SecretKey key(boolean create) throws Exception {
        if(Build.VERSION.SDK_INT<30)throw new UnsupportedOperationException();
        KeyStore store=KeyStore.getInstance("AndroidKeyStore");store.load(null);
        if(!store.containsAlias(ALIAS)){
            if(!create)throw new IllegalStateException();
            KeyGenerator generator=KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore");
            generator.init(new KeyGenParameterSpec.Builder(ALIAS,KeyProperties.PURPOSE_ENCRYPT|KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true).setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(0,KeyProperties.AUTH_BIOMETRIC_STRONG)
                .setInvalidatedByBiometricEnrollment(true).build());
            generator.generateKey();
        }
        SecretKey key=(SecretKey)store.getKey(ALIAS,null);
        KeyInfo info=(KeyInfo)SecretKeyFactory.getInstance(key.getAlgorithm(),"AndroidKeyStore").getKeySpec(key,KeyInfo.class);
        if(!info.isInsideSecureHardware())throw new IllegalStateException("Hardware-backed key unavailable");
        return key;
    }
    public static CancellationSignal wrap(Activity activity,byte[] secret,Callback callback){
        return operate(activity,secret,null,true,callback);
    }
    public static CancellationSignal unwrap(Activity activity,byte[] ciphertext,byte[] nonce,Callback callback){
        return operate(activity,ciphertext,nonce,false,callback);
    }
    private static CancellationSignal operate(Activity activity,byte[] input,byte[] nonce,boolean encrypt,Callback callback){
        CancellationSignal cancel=new CancellationSignal();
        if(input==null||(encrypt?input.length!=32:input.length!=48)||(!encrypt&&(nonce==null||nonce.length!=12))){
            callback.failed();return cancel;
        }
        byte[] pending=input.clone();
        try {
            Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");
            if(encrypt)cipher.init(Cipher.ENCRYPT_MODE,key(true));
            else cipher.init(Cipher.DECRYPT_MODE,key(false),new GCMParameterSpec(128,nonce));
            BiometricPrompt prompt=new BiometricPrompt.Builder(activity)
                .setTitle("Guardian device key")
                .setSubtitle("Authorize this one local cryptographic operation")
                .setAllowedAuthenticators(android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .setNegativeButton("Cancel",activity.getMainExecutor(),(dialog,which)->cancel.cancel())
                .build();
            prompt.authenticate(new BiometricPrompt.CryptoObject(cipher),cancel,activity.getMainExecutor(),new BiometricPrompt.AuthenticationCallback(){
                @Override public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result){
                    try{
                        Cipher authenticated=result.getCryptoObject().getCipher();
                        authenticated.updateAAD(AAD);
                        byte[] output=authenticated.doFinal(pending);
                        callback.complete(output,authenticated.getIV());
                    }catch(Exception failure){callback.failed();}
                    finally{Arrays.fill(pending,(byte)0);}
                }
                @Override public void onAuthenticationError(int code,CharSequence message){
                    Arrays.fill(pending,(byte)0);callback.failed();
                }
            });
        }catch(Exception failure){Arrays.fill(pending,(byte)0);callback.failed();}
        return cancel;
    }
}
