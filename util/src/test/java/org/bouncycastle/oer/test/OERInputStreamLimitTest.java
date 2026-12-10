package org.bouncycastle.oer.test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;

import junit.framework.TestCase;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.oer.Element;
import org.bouncycastle.oer.OERDefinition;
import org.bouncycastle.oer.OERInputStream;
import org.bouncycastle.oer.its.template.ieee1609dot2.IEEE1609dot2;
import org.bouncycastle.util.Arrays;

/**
 * Bounds checks in the OER decoder against hostile input: recursion depth, SEQUENCE-OF element
 * count, and open-type/extension allocation.
 */
public class OERInputStreamLimitTest
    extends TestCase
{
    /**
     * A nesting deeper than the decoder's cap must be rejected with a bounded IOException rather
     * than recursing until the JVM throws StackOverflowError. (The depth here, 320, comfortably
     * exceeds the 256 cap while staying well short of an actual stack overflow, so before the fix
     * the parse simply succeeded and this test failed - after the fix it throws.)
     */
    public void testNestingDepthBounded()
        throws Exception
    {
        OERDefinition.Builder b = OERDefinition.bool();
        for (int i = 0; i < 320; i++)
        {
            b = OERDefinition.seq(b);
        }
        Element schema = b.build();

        // 320 nested SEQUENCEs (each with a single explicit child consume no preamble bytes) then a
        // single BOOLEAN byte: a one-byte payload that drives 320 levels of recursive descent.
        byte[] payload = new byte[]{0x00};

        try
        {
            OERInputStream.parse(payload, schema);
            fail("over-deep nesting should be rejected");
        }
        catch (IOException e)
        {
            assertTrue(e.getMessage(), e.getMessage().contains("nesting depth"));
        }
    }

    /**
     * A SEQUENCE-OF count beyond the decoder's allocation ceiling is rejected before the parse
     * loop; a count within it over a short input stops at the first element that is not there,
     * so neither drives ~count iterations of allocation.
     */
    public void testSeqOfCountBounded()
        throws Exception
    {
        Element schema = OERDefinition.seqof(OERDefinition.integer(0, 255)).build();

        // Count length-determinant 0x04, count = 0x7FFFFFFF, past the default 1 MiB ceiling
        try
        {
            OERInputStream.parse(new byte[]{0x04, 0x7F, (byte)0xFF, (byte)0xFF, (byte)0xFF}, schema);
            fail("oversized SEQUENCE OF count should be rejected");
        }
        catch (IOException e)
        {
            assertTrue(e.getMessage(), e.getMessage().contains("out of range"));
        }

        // a lower ceiling moves the line
        try
        {
            new OERInputStream(new ByteArrayInputStream(new byte[]{0x01, 0x11}), 16).parse(schema);
            fail("SEQUENCE OF count over the configured ceiling should be rejected");
        }
        catch (IOException e)
        {
            assertTrue(e.getMessage(), e.getMessage().contains("out of range"));
        }
        assertEquals(16, ((ASN1Sequence)new OERInputStream(new ByteArrayInputStream(
            Arrays.concatenate(new byte[]{0x01, 0x10}, new byte[16])), 16).parse(schema)).size());

        // count 100000 (3-byte count) with no element bytes at all: fails at the first element
        long start = System.currentTimeMillis();
        try
        {
            OERInputStream.parse(new byte[]{0x03, 0x01, (byte)0x86, (byte)0xA0}, schema);
            fail("truncated SEQUENCE OF should be rejected");
        }
        catch (EOFException e)
        {
            // expected
        }
        assertTrue(System.currentTimeMillis() - start < 5000);
    }

    /**
     * The count used to be bounded by InputStream.available(), which is an estimate of the bytes
     * readable without blocking: 0 from the base class and from wrappers such as CipherInputStream,
     * so a valid SEQUENCE OF arriving through such a stream was rejected as out of range.
     */
    public void testSeqOfDecodesFromStreamReportingNothingAvailable()
        throws Exception
    {
        Element schema = OERDefinition.seqof(OERDefinition.integer(0, 255)).build();
        byte[] payload = new byte[]{0x01, 0x03, 0x0A, 0x0B, 0x0C};

        InputStream nothingAvailable = new FilterInputStream(new ByteArrayInputStream(payload))
        {
            public int available()
            {
                return 0;
            }
        };

        ASN1Sequence decoded = (ASN1Sequence)new OERInputStream(nothingAvailable).parse(schema);
        assertEquals(3, decoded.size());
        assertTrue(ASN1Integer.getInstance(decoded.getObjectAt(2)).hasValue(0x0C));
    }

    /**
     * The cyclic IEEE 1609.2 schema (Ieee1609Dot2Data -> content.signedData -> tbsData.payload.data
     * -> Ieee1609Dot2Data ...) costs only four input bytes per cycle. A crafted message repeating
     * that cycle must be rejected by the depth cap rather than recursing into a StackOverflowError.
     */
    public void testIeee1609Dot2DataCycleBounded()
        throws Exception
    {
        Element schema = IEEE1609dot2.Ieee1609Dot2Data.build();

        // Per cycle:
        //   0x03 - Ieee1609Dot2Data.protocolVersion (Uint8 = 3)
        //   0x81 - Ieee1609Dot2Content CHOICE, context specific tag 1 = signedData
        //   0x00 - SignedData.hashId (sha256)
        //   0x40 - SignedDataPayload preamble: no extensions, data PRESENT, extDataHash absent
        ByteArrayOutputStream bOut = new ByteArrayOutputStream();
        for (int i = 0; i < 10000; i++)
        {
            bOut.write(0x03);
            bOut.write(0x81);
            bOut.write(0x00);
            bOut.write(0x40);
        }

        try
        {
            OERInputStream.parse(bOut.toByteArray(), schema);
            fail("recursive Ieee1609Dot2Data nesting should be rejected");
        }
        catch (IOException e)
        {
            assertTrue(e.getMessage(), e.getMessage().contains("nesting depth"));
        }
    }

    /**
     * Open types (extension additions) are decoded through a fresh sub-stream. The nesting budget
     * must be carried across that boundary, otherwise each open type resets the depth guard and
     * recursion through extensions is unbounded.
     */
    public void testNestingDepthCarriedAcrossOpenType()
        throws Exception
    {
        // CHOICE { leaf BOOLEAN, ..., nested <next level> } - choosing "nested" (an extension
        // addition) wraps the next level as an open type.
        OERDefinition.Builder b = OERDefinition.bool();
        byte[] payload = new byte[]{0x00};
        for (int i = 0; i < 300; i++)
        {
            b = OERDefinition.choice(OERDefinition.bool(), OERDefinition.extension(b));
            payload = wrapOpenType(1, payload);
        }
        Element schema = b.build();

        try
        {
            OERInputStream.parse(payload, schema);
            fail("over-deep nesting through open types should be rejected");
        }
        catch (IOException e)
        {
            assertTrue(e.getMessage(), e.getMessage().contains("nesting depth"));
        }
    }

    /**
     * A shallow nesting through open types is still within the cap and must decode as before.
     */
    public void testShallowOpenTypeNestingAccepted()
        throws Exception
    {
        OERDefinition.Builder b = OERDefinition.bool();
        byte[] payload = new byte[]{0x01};
        for (int i = 0; i < 20; i++)
        {
            b = OERDefinition.choice(OERDefinition.bool(), OERDefinition.extension(b));
            payload = wrapOpenType(1, payload);
        }

        assertNotNull(OERInputStream.parse(payload, b.build()));
    }

    /**
     * The open type EXTENSION branch must honour maxByteAllocation rather than allocating
     * directly from an attacker-controlled long-form length (84 7F FF FF FF).
     */
    public void testExtensionAllocationBounded()
        throws Exception
    {
        Element schema = IEEE1609dot2.Ieee1609Dot2Data.build();

        // 0x03          - protocolVersion
        // 0x84          - Ieee1609Dot2Content CHOICE tag 4, the "..." extension marker
        // 0x05          - open type length (5 bytes follow)
        // 84 7F FF FF FF - long-form length of 2^31 - 1 for the extension value
        byte[] payload = new byte[]{0x03, (byte)0x84, 0x05, (byte)0x84, 0x7F, (byte)0xFF, (byte)0xFF, (byte)0xFF};

        try
        {
            OERInputStream.parse(payload, schema);
            fail("oversized extension allocation should be rejected");
        }
        catch (IllegalArgumentException e)
        {
            assertTrue(e.getMessage(), e.getMessage().contains("greater than"));
        }
    }

    /**
     * A fixed-width INTEGER that runs out of input must fail rather than silently decode as 0.
     */
    public void testFixedWidthIntegerShortReadFails()
        throws Exception
    {
        Element schema = OERDefinition.seqof(OERDefinition.integer(0, 65535)).build();

        // count = 2, but only one 2-byte element present.
        byte[] payload = new byte[]{0x01, 0x02, 0x00, 0x01};

        try
        {
            OERInputStream.parse(payload, schema);
            fail("truncated fixed-width integer should be rejected");
        }
        catch (EOFException e)
        {
            // expected
        }
    }

    /**
     * A BOOLEAN at end of input must fail rather than silently decode as TRUE.
     */
    public void testBooleanAtEndOfInputFails()
        throws Exception
    {
        try
        {
            OERInputStream.parse(new byte[0], OERDefinition.bool().build());
            fail("missing boolean should be rejected");
        }
        catch (EOFException e)
        {
            // expected
        }
    }

    private static byte[] wrapOpenType(int choiceTag, byte[] inner)
    {
        ByteArrayOutputStream bOut = new ByteArrayOutputStream();
        bOut.write(0x80 | choiceTag);
        int len = inner.length;
        if (len < 0x80)
        {
            bOut.write(len);
        }
        else if (len < 0x100)
        {
            bOut.write(0x81);
            bOut.write(len);
        }
        else
        {
            bOut.write(0x82);
            bOut.write(len >> 8);
            bOut.write(len);
        }
        bOut.write(inner, 0, inner.length);
        return bOut.toByteArray();
    }
}
