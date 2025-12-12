package com.totp.generators;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;
import java.time.Instant;

import org.apache.commons.codec.binary.Base32;
import org.junit.jupiter.api.Test;

public class TotpGeneratorTest {

    private final Base32 base32 = new Base32();
    private final String asciiKey = "12345678901234567890";
    private final String base32Key = base32.encodeAsString(asciiKey.getBytes(StandardCharsets.US_ASCII));

    @Test
    void testSuccess_HmacSHA1() {
        String expectedTotp = "94287082";
        String totp = TotpGenerator.generate(base32Key, "HmacSHA1", 8, 30, Instant.now().getEpochSecond() - 59L);

        assertEquals(expectedTotp, totp);
    }

    @Test
    void testNotSupported_HmacSHA256() {
        assertThrows(IllegalArgumentException.class, () -> TotpGenerator.generate(base32Key, "HmacSHA256"));
    }

}
