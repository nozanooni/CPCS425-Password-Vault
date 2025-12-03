import java.io.Serializable;
import java.util.ArrayList;
import java.util.List;
import java.util.StringJoiner;

public class Credential implements Serializable {
    public String website;
    public String username;
    public String password;
    public String notes;

    private static final String ENTRY_DELIMITER = "|||";
    private static final String FIELD_DELIMITER = "::";

    public Credential(String website, String username, String password, String notes) {
        this.website = website;
        this.username = username;
        this.password = password;
        this.notes = notes;
    }

    // --- SERIALIZATION ---
    public static String serializeList(List<Credential> entries) {
        StringJoiner sj = new StringJoiner(ENTRY_DELIMITER); 
        for (Credential entry : entries) {
            // Serialize one entry's fields
            String serializedEntry = entry.website + FIELD_DELIMITER + 
                                     entry.username + FIELD_DELIMITER + 
                                     entry.password + FIELD_DELIMITER + 
                                     entry.notes;
            sj.add(serializedEntry);
        }
        return sj.toString(); // Returns a single string ready for byte conversion
    }

    // --- DESERIALIZATION (Crucial for Decryption) ---
    public static List<Credential> deserializeList(String data) {
        List<Credential> entries = new ArrayList<>();
        if (data.isEmpty()) return entries;

        // Split by entry delimiter
        String[] serializedEntries = data.split("\\|\\|\\|"); // Use regex escape
        
        for (String entryString : serializedEntries) {
            // Split fields by field delimiter
            String[] fields = entryString.split(FIELD_DELIMITER, 4); // Limit to 4 to handle case where notes may contain delimiters
            
            if (fields.length == 4) {
                entries.add(new Credential(fields[0], fields[1], fields[2], fields[3]));
            }
        }
        return entries;
    }
    
    // --- Custom toString for Console Display ---
    @Override
    public String toString() {
        // Mask the password for console display
        String maskedPass = "*".repeat(password.length() > 0 ? password.length() : 8); 
        return String.format(
            "   Website: %s\n" +
            "   Username: %s\n" +
            "   Password: %s\n" +
            "   Notes: %s", 
            website, username, maskedPass, notes
        );
    }
}