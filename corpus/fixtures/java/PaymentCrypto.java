package com.example.payments;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;

/**
 * Cardholder-data protection paths for a payment service.
 *
 * Written to look like the code a PCI assessor would actually be handed:
 * a mix of current practice and one legacy path nobody has removed yet.
 */
public class PaymentCrypto {

    private static final SecureRandom RANDOM = new SecureRandom();

    /** Encrypts the PAN before it goes to the datastore. */
    public byte[] encryptPan(byte[] pan, SecretKey key) throws Exception {
        byte[] iv = new byte[12];
        RANDOM.nextBytes(iv);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
        return cipher.doFinal(pan);
    }

    /** Data-encryption key for the PAN store. */
    public SecretKey newDataKey() throws Exception {
        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(256);
        return kg.generateKey();
    }

    /**
     * Legacy batch settlement files. Still in the codebase because the
     * downstream processor has not migrated. This is exactly the kind of
     * asset a 12.3.3 inventory is supposed to surface.
     */
    public byte[] encryptLegacyBatch(byte[] batch, SecretKey key) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(batch);
    }

    /** Signing key for outbound settlement messages. */
    public KeyPair newSigningKeyPair() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        return kpg.generateKeyPair();
    }

    /** Signs a settlement message for the acquirer. */
    public byte[] signSettlement(byte[] message, KeyPair kp) throws Exception {
        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initSign(kp.getPrivate());
        sig.update(message);
        return sig.sign();
    }

    /** Integrity check on the settlement file. */
    public byte[] fileDigest(byte[] contents) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        return md.digest(contents);
    }
}
