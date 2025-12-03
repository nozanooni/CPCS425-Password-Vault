import java.security.*;
import java.security.spec.*;
import javax.crypto.*;
import javax.crypto.spec.*;
import java.util.Arrays;

public class CryptoUtils {

    private static final String DH_ALGORITHM = "DH";
    private static final String AES_ALGORITHM = "AES";
    private static final String CIPHER_SPEC = "AES/CBC/PKCS5Padding";
    private static final String HASH_ALGORITHM = "SHA-256";
    private static final int KEY_SIZE_BYTES = 32; // 256 bits
    private static final int IV_SIZE_BYTES = 16; 

    // --- Key Generation and Derivation ---

    public static KeyPair generateDHKeyPair() throws NoSuchAlgorithmException {
        // Generates key pairs using the "DH" algorithm [cite: 62]
        KeyPairGenerator kpg = KeyPairGenerator.getInstance(DH_ALGORITHM);
        kpg.initialize(2048); // Use a secure parameter size
        return kpg.generateKeyPair();
    }

    public static byte[] computeSharedSecret(PrivateKey privateKey, PublicKey otherPublicKey) throws Exception {
        // Produce a shared secret using KeyAgreement [cite: 64]
        KeyAgreement keyAgreement = KeyAgreement.getInstance(DH_ALGORITHM);
        keyAgreement.init(privateKey);
        keyAgreement.doPhase(otherPublicKey, true); 
        return keyAgreement.generateSecret();
    }

    public static SecretKey deriveAESKey(byte[] sharedSecret) throws NoSuchAlgorithmException {
        // Apply SHA-256 via MessageDigest to obtain a fixed-length AES key [cite: 65]
        MessageDigest sha256 = MessageDigest.getInstance(HASH_ALGORITHM);
        
        byte[] keyBytes = sha256.digest(sharedSecret); 
        byte[] aesKeyBytes = Arrays.copyOf(keyBytes, KEY_SIZE_BYTES); // Ensure exactly 32 bytes

        // Final key specification
        return new SecretKeySpec(aesKeyBytes, AES_ALGORITHM);
    }

    // --- Encryption ---

    public static byte[] encryptVault(byte[] serializedData, SecretKey aesKey) throws Exception {
        // Generate a secure 16-byte IV [cite: 66]
        byte[] iv = new byte[IV_SIZE_BYTES]; 
        SecureRandom srandom = new SecureRandom(); // Use java.security.SecureRandom [cite: 80]
        srandom.nextBytes(iv);
        IvParameterSpec ivSpec = new IvParameterSpec(iv); // Use javax.crypto.spec.IvParameterSpec [cite: 77]

        // Initialize AES-CBC in encryption mode [cite: 67]
        Cipher cipher = Cipher.getInstance(CIPHER_SPEC); 
        cipher.init(Cipher.ENCRYPT_MODE, aesKey, ivSpec);

        // Encrypt the serialized data [cite: 68]
        byte[] ciphertext = cipher.doFinal(serializedData);

        // Combine IV and Ciphertext for storage [cite: 68]
        byte[] encryptedVault = new byte[iv.length + ciphertext.length];
        System.arraycopy(iv, 0, encryptedVault, 0, iv.length);
        System.arraycopy(ciphertext, 0, encryptedVault, iv.length, ciphertext.length);

        return encryptedVault; 
    }

    // --- Decryption ---

    public static byte[] decryptVault(byte[] encryptedVault, SecretKey aesKey) throws Exception {
        // 1. Read the stored IV and encrypted data [cite: 69]
        byte[] iv = new byte[IV_SIZE_BYTES];
        System.arraycopy(encryptedVault, 0, iv, 0, iv.length); // Extract the IV (first 16 bytes)

        int ciphertextLength = encryptedVault.length - iv.length;
        byte[] ciphertext = new byte[ciphertextLength];
        System.arraycopy(encryptedVault, iv.length, ciphertext, 0, ciphertextLength);
        
        IvParameterSpec ivSpec = new IvParameterSpec(iv);
        
        // 2. Initialize AES-CBC in decryption mode [cite: 71]
        Cipher cipher = Cipher.getInstance(CIPHER_SPEC);
        cipher.init(Cipher.DECRYPT_MODE, aesKey, ivSpec);

        // 3. Decrypt the vault contents [cite: 56]
        return cipher.doFinal(ciphertext);
    }
}