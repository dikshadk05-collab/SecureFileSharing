package com.filesharing;

import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * AES-256-GCM. Every file gets its own random key. That key is itself encrypted ("wrapped")
 * with a master key before going into MySQL. The 12-byte IV is stored in front of the ciphertext.
 *
 * The master key is read from the FILESHARE_MASTER_KEY environment variable
 * (Base64 of 32 random bytes). It is never stored in the source code.
 */
public class CryptoUtil {

    private static final String ENV_NAME = "FILESHARE_MASTER_KEY";
    private static final SecureRandom RNG = new SecureRandom();
    private static SecretKey masterKey;

    private static synchronized SecretKey master() {
        if (masterKey == null) {
            String b64 = System.getenv(ENV_NAME);
            if (b64 == null || b64.trim().isEmpty()) {
                throw new IllegalStateException(
                        "Environment variable " + ENV_NAME + " is not set. "
                      + "Set it to a Base64 string of 32 random bytes and restart Tomcat.");
            }
            byte[] raw = Base64.getDecoder().decode(b64.trim());
            if (raw.length != 32) {
                throw new IllegalStateException(ENV_NAME + " must decode to exactly 32 bytes (AES-256).");
            }
            masterKey = new SecretKeySpec(raw, "AES");
        }
        return masterKey;
    }

    public static SecretKey newFileKey() throws Exception {
        KeyGenerator g = KeyGenerator.getInstance("AES");
        g.init(256);
        return g.generateKey();
    }

    public static byte[] encrypt(byte[] data, SecretKey key) throws Exception {
        byte[] iv = new byte[12];
        RNG.nextBytes(iv);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
        byte[] ct = c.doFinal(data);
        byte[] out = new byte[12 + ct.length];
        System.arraycopy(iv, 0, out, 0, 12);
        System.arraycopy(ct, 0, out, 12, ct.length);
        return out;
    }

    public static byte[] decrypt(byte[] blob, SecretKey key) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, blob, 0, 12));
        return c.doFinal(blob, 12, blob.length - 12);
    }

    public static String wrapKey(SecretKey fileKey) throws Exception {
        return Base64.getEncoder().encodeToString(encrypt(fileKey.getEncoded(), master()));
    }

    public static SecretKey unwrapKey(String wrapped) throws Exception {
        byte[] raw = decrypt(Base64.getDecoder().decode(wrapped), master());
        return new SecretKeySpec(raw, "AES");
    }
}