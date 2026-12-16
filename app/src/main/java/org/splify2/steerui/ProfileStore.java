package org.splify2.steerui;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import static java.nio.charset.StandardCharsets.US_ASCII;

/** One authenticated document per node. The UI creates it, then only :vpn
 * replaces a live profile. A signed revocation replaces it with a tombstone. */
public final class ProfileStore {
    private static final int IV = 12, TAG = 16;
    private final int max;
    private final File file;
    private final SecretKey key;
    private final byte[] aad;

    public ProfileStore(File dir, String id, SecretKey key) {
        this(dir, id, key, "xs", 131072);
    }

    public static ProfileStore amnezia(File dir, String id, SecretKey key) {
        return new ProfileStore(dir, id, key, "amnezia", 1024 * 1024);
    }

    public static ProfileStore subscription(File dir, String id, SecretKey key) {
        return new ProfileStore(dir, id, key, "subscription", 4 * 1024 * 1024);
    }

    private ProfileStore(File dir, String id, SecretKey key, String kind, int limit) {
        if (!id.matches("[0-9a-f]{64}")) throw new IllegalArgumentException();
        this.max = limit;
        this.file = new File(dir, kind + "-" + id);
        this.key = key;
        this.aad = ("SteerUI/" + kind + "/v1/" + id).getBytes(US_ASCII);
    }

    /** Empty plaintext means revoked, never an invitation or a usable profile. */
    public byte[] read() throws IOException, GeneralSecurityException {
        if (file.length() > max + IV + TAG) throw new IOException();
        byte[] raw = Files.readAllBytes(file.toPath());
        if (raw.length < IV + TAG || raw.length > max + IV + TAG) throw new IOException();
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(8 * TAG, raw, 0, IV));
        c.updateAAD(aad);
        return c.doFinal(raw, IV, raw.length - IV);
    }

    public void save(byte[] profile) throws IOException, GeneralSecurityException {
        if (profile.length > max || profile.length == 0) throw new IOException();
        write(profile);
    }

    public void revoke() throws IOException, GeneralSecurityException {
        write(new byte[0]);
    }

    private void write(byte[] profile) throws IOException, GeneralSecurityException {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, key);
        c.updateAAD(aad);
        byte[] encrypted = c.doFinal(profile);
        if (c.getIV().length != IV || encrypted.length != profile.length + TAG) throw new IOException();
        File temp = new File(file.getPath() + ".new");
        try {
            try (FileOutputStream stream = new FileOutputStream(temp)) {
                stream.write(c.getIV());
                stream.write(encrypted);
                stream.getFD().sync();
            }
            Files.move(temp.toPath(), file.toPath(), StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING);
        } finally {
            temp.delete();
        }
    }

    /** Called only by the core's profile event. Return false to request a retry. */
    public boolean saveProfile(byte[] profile) {
        try {
            save(profile);
            return true;
        } catch (Exception failure) {
            return false;
        } finally {
            Arrays.fill(profile, (byte)0);
        }
    }

    public void delete() throws IOException {
        Files.deleteIfExists(file.toPath());
        Files.deleteIfExists(new File(file.getPath() + ".new").toPath());
    }
}
