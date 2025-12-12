package com.totp.generators;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.HexFormat;

import org.apache.commons.codec.binary.Base32;

/**
 * TOTP Implementation - JM
 */
public final class TotpGenerator {

    private static final Base32 BASE32 = new Base32();
    private static final int DEFAULT_DIGITS = 6;
    private static final long DEFAULT_TIME_STEP_SECONDS = 30L;
    private static final long T0 = 0L;

    private TotpGenerator() {
    }

    public static String generate(String base32Secret) {
        return generate(base32Secret, "HmacSHA1");
    }

    public static String generate(String base32Secret, String macAlgorithm) {
        return generate(base32Secret, macAlgorithm, DEFAULT_DIGITS, DEFAULT_TIME_STEP_SECONDS, T0);
    }

    public static String generate(String base32Secret,
            String macAlgorithm,
            int digits,
            long timeStepSeconds,
            long t0) {

        try {
            long counter = (Instant.now().getEpochSecond() - t0) / timeStepSeconds;

            byte[] counterBytes = HexFormat.of().parseHex("%016X".formatted(counter));
            byte[] keyBytes = BASE32.decode(base32Secret);

            Mac mac = getMac(macAlgorithm);
            mac.init(new SecretKeySpec(keyBytes, macAlgorithm));

            byte[] hash = mac.doFinal(counterBytes);

            int offset = Byte.toUnsignedInt(hash[hash.length - 1]) & 0x0F;
            int truncated = ((hash[offset] & 0x7F) << 24) |
                    ((hash[offset + 1] & 0xFF) << 16) |
                    ((hash[offset + 2] & 0xFF) << 8) |
                    (hash[offset + 3] & 0xFF);

            int code = truncated % (int) Math.pow(10, digits);
            return String.format("%0" + digits + "d", code);
        } catch (InvalidKeyException e) {
            throw new IllegalStateException("TOTP generation failed", e);
        }
    }

    private static Mac getMac(String algorithm) {
        try {
            return MacHolder.get(algorithm);
        } catch (Exception e) {
            throw new IllegalArgumentException("Unsupported algorithm: " + algorithm, e);
        }
    }

    private static final class MacHolder {
        static final Mac SHA1 = create("HmacSHA1");

        private static Mac create(String algo) {
            try {
                return Mac.getInstance(algo);
            } catch (NoSuchAlgorithmException e) {
                throw new ExceptionInInitializerError(e);
            }
        }

        static Mac get(String algo) {
            return switch (algo) {
                case "HmacSHA1" -> SHA1;
                default -> throw new IllegalArgumentException("Unsupported: " + algo);
            };
        }
    }
}