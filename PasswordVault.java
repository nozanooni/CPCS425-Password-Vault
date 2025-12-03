import java.io.*;
import java.security.KeyPair;
import java.util.ArrayList;
import java.util.List;
import java.util.Scanner;
import javax.crypto.SecretKey;
import javax.crypto.KeyGenerator;
import java.security.SecureRandom;

public class PasswordVault {

    private static final String VAULT_FILE = "vault.bin";
    
    // CRITICAL: Persistent DH Keys for Simulation (must be identical for encrypt/decrypt)
    private static KeyPair PERSISTENT_KP_A;
    private static KeyPair PERSISTENT_KP_B;
    
    private List<Credential> vaultEntries = new ArrayList<>();
    private Scanner scanner = new Scanner(System.in);
    
    public static void main(String[] args) {
        try {
            // Step 1: Generate DH key pairs (once at startup)
            PERSISTENT_KP_A = CryptoUtils.generateDHKeyPair();
            PERSISTENT_KP_B = CryptoUtils.generateDHKeyPair();
            
            new PasswordVault().run();
        } catch (Exception e) {
            System.err.println("FATAL ERROR during key generation: " + e.getMessage());
            e.printStackTrace();
        }
    }

    private void run() {
        String choice;
        do {
            displayMainMenu();
            choice = scanner.nextLine().trim();
            try {
                switch (choice) {
                    case "1":
                        handleCreateNewVault();
                        break;
                    case "2":
                        handleOpenExistingVault();
                        break;
                    case "3":
                        System.out.println("Exiting Password Vault. Goodbye.");
                        return;
                    default:
                        System.out.println("Invalid choice. Please enter 1, 2, or 3.");
                }
            } catch (Exception e) {
                System.err.println("\n--- ERROR ---");
                System.err.println("Operation failed: " + e.getMessage());
            }
        } while (true);
    }

    // --- KEY DERIVATION HELPER ---
    private SecretKey deriveMasterKey() throws Exception {
        // Re-derives the master AES key using the persistent DH key pairs
        byte[] sharedSecret = CryptoUtils.computeSharedSecret(PERSISTENT_KP_A.getPrivate(), PERSISTENT_KP_B.getPublic());
        return CryptoUtils.deriveAESKey(sharedSecret);
    }

    // --- HANDLERS FOR MAIN MENU ---

    private void handleCreateNewVault() throws Exception {
        if (new File(VAULT_FILE).exists()) {
            System.out.print("Vault file already exists. Overwrite? (y/n): ");
            if (!scanner.nextLine().trim().equalsIgnoreCase("y")) {
                return;
            }
        }
        
        vaultEntries.clear();
        handleAddEntry(); // Collect at least one credential
        handleSaveAndExit(false); // Save the new, encrypted vault
        displayVaultMenu(); // Immediately enter the vault management menu
    }

    private void handleOpenExistingVault() throws Exception {
        File file = new File(VAULT_FILE);
        if (!file.exists() || file.length() == 0) {
            System.out.println("Error: Vault file not found or empty. Please create a new vault first.");
            return;
        }

        // 1. Derive the master key
        SecretKey aesKey = deriveMasterKey();
        
        // 2. Read IV and encrypted data from file
        byte[] encryptedData = new byte[(int) file.length()];
        try (FileInputStream fis = new FileInputStream(file)) {
            fis.read(encryptedData);
        }
        
        // 3. Decrypt data
        byte[] decryptedBytes = CryptoUtils.decryptVault(encryptedData, aesKey);
        String decryptedString = new String(decryptedBytes, "UTF-8");
        
        // 4. Recover and parse the original credential entries
        vaultEntries = Credential.deserializeList(decryptedString); 

        System.out.println("Vault decrypted and opened successfully.");
        displayVaultMenu();
    }
    
    private void handleSaveAndExit(boolean clearEntries) throws Exception {
        if (vaultEntries.isEmpty()) {
            System.out.println("Vault is empty. Deleting vault file...");
            new File(VAULT_FILE).delete();
            return;
        }
        
        // 1. Serialize all entries
        String dataToEncrypt = Credential.serializeList(vaultEntries);
        byte[] serializedData = dataToEncrypt.getBytes("UTF-8");
        
        // 2. Derive the master key
        SecretKey aesKey = deriveMasterKey();
        
        // 3. Encrypt the data (IV + Ciphertext)
        byte[] encryptedVaultData = CryptoUtils.encryptVault(serializedData, aesKey);

        // 4. Write to file
        try (FileOutputStream fos = new FileOutputStream(VAULT_FILE)) {
            fos.write(encryptedVaultData);
        }
        
        System.out.println("Vault saved and encrypted successfully.");
        if (clearEntries) {
            vaultEntries.clear(); // Clear memory after successful save
        }
    }

    // --- VAULT MANAGEMENT MENU ---

    private void displayVaultMenu() throws Exception {
        String choice;
        do {
            System.out.println("\n---- VAULT ENTRIES ----");
            if (vaultEntries.isEmpty()) {
                System.out.println("(No entries yet.)");
            } else {
                // Display entries with indexed numbers
                for (int i = 0; i < vaultEntries.size(); i++) {
                    System.out.println("Entry " + (i + 1) + ":");
                    System.out.println(vaultEntries.get(i));
                    System.out.println("------------------------");
                }
            }
            
            System.out.println("a) Add entry");
            System.out.println("b) Modify entry");
            System.out.println("c) Delete entry");
            System.out.println("d) Save & Exit");
            System.out.print("> ");
            
            choice = scanner.nextLine().trim().toLowerCase();
            
            switch (choice) {
                case "a": handleAddEntry(); break;
                case "b": handleModifyEntry(); break;
                case "c": handleDeleteEntry(); break;
                case "d": 
                    // Save the updated, re-encrypted vault before exiting
                    handleSaveAndExit(true); 
                    return; 
                default: System.out.println("Invalid option.");
            }
        } while (true);
    }
    
    // --- USER INTERACTION HANDLERS ---
    
    private void handleAddEntry() {
        System.out.print("Enter Website: ");
        String web = scanner.nextLine();
        System.out.print("Enter Username: ");
        String user = scanner.nextLine();
        System.out.print("Enter Password: ");
        String pass = scanner.nextLine();
        System.out.print("Enter Notes: ");
        String note = scanner.nextLine();
        
        vaultEntries.add(new Credential(web, user, pass, note));
        System.out.println("Entry added successfully.");
    }

    private void handleDeleteEntry() {
        if (vaultEntries.isEmpty()) {
            System.out.println("No entries to delete.");
            return;
        }
        System.out.print("Enter entry number to delete (1 to " + vaultEntries.size() + "): ");
        try {
            int index = Integer.parseInt(scanner.nextLine().trim()) - 1;
            if (index >= 0 && index < vaultEntries.size()) {
                vaultEntries.remove(index);
                System.out.println("Entry deleted.");
            } else {
                System.out.println("Invalid entry number.");
            }
        } catch (NumberFormatException e) {
            System.out.println("Invalid input.");
        }
    }

    private void handleModifyEntry() {
        if (vaultEntries.isEmpty()) {
            System.out.println("No entries to modify.");
            return;
        }

        System.out.print("Enter entry number to modify (1 to " + vaultEntries.size() + "): ");
        int index;
        try {
            // Get the 0-based index from the user's 1-based input
            index = Integer.parseInt(scanner.nextLine().trim()) - 1; 
        } catch (NumberFormatException e) {
            System.out.println("Invalid input. Please enter a number.");
            return;
        }

        if (index >= 0 && index < vaultEntries.size()) {
            modifyCredentialFields(index); 
        } else {
            System.out.println("Invalid entry number.");
        }
    }

    private void modifyCredentialFields(int index) {
        Credential entry = vaultEntries.get(index);
        System.out.println("\n--- Modifying Entry " + (index + 1) + " ---");
        
        // --- WEBSITE ---
        System.out.println("Current Website: " + entry.website);
        System.out.print("Enter new Website (or press Enter to skip): ");
        String newWeb = scanner.nextLine().trim();
        if (!newWeb.isEmpty()) {
            entry.website = newWeb;
        }

        // --- USERNAME ---
        System.out.println("Current Username: " + entry.username);
        System.out.print("Enter new Username (or press Enter to skip): ");
        String newUser = scanner.nextLine().trim();
        if (!newUser.isEmpty()) {
            entry.username = newUser;
        }

        // --- PASSWORD ---
        System.out.println("Current Password: " + "*".repeat(entry.password.length()));
        System.out.print("Enter new Password (or press Enter to skip): ");
        String newPass = scanner.nextLine().trim();
        if (!newPass.isEmpty()) {
            entry.password = newPass;
        }
        
        // --- NOTES ---
        System.out.println("Current Notes: " + entry.notes);
        System.out.print("Enter new Notes (or press Enter to skip): ");
        String newNote = scanner.nextLine().trim();
        if (!newNote.isEmpty()) {
            entry.notes = newNote;
        }

        System.out.println("\nEntry " + (index + 1) + " modified successfully (will be saved upon exit).");
    }

    private void displayMainMenu() {
        System.out.println("\n==== Secure Password Vault ====");
        System.out.println("1. Create new vault");
        System.out.println("2. Open existing vault");
        System.out.println("3. Exit");
        System.out.print("Select an option: ");
    }
}