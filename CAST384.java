package uk.ac.nottingham.cryptography;

import jdk.jshell.execution.Util;

import javax.swing.text.Utilities;

/**
 * Implementation of CASTCipher that encrypts and decrypts using the
 * CAST-384 algorithm.
 * <br/>
 * This class is ONE of TWO primary code files in which you can complete
 * your solution to the coursework.
 */
public class CAST384 extends CASTCipher {

    public CAST384() {
        super(192, 384);
    }

    @Override
    public void initialise(byte[] key) {
        if(key.length < 48) {
            byte[] newKey = new byte[48];
            System.arraycopy(key, 0, newKey, 0, key.length);
            for(int i = key.length; i < 48; i++) {
                newKey[i] = 0;
            }
            CASTKeySet sKeys = generateScheduleKeys(12, 4);
            CASTKeySet rKeys = generateRoundKeys(sKeys, newKey, 12, 4);
            K = new CASTKeySet(rKeys.getM(), rKeys.getR());
        }
        else {
            CASTKeySet sKeys = generateScheduleKeys(12, 4);
            CASTKeySet rKeys = generateRoundKeys(sKeys, key, 12, 4);
            K = new CASTKeySet(rKeys.getM(), rKeys.getR());
        }
    }

    @Override
    public CASTKeySet generateScheduleKeys(int roundCount, int dodecadCount) {
        int cm = 0x5a827999;
        int tm = 0x6ed9eba1;
        int cr = 19;
        int tr = 17;
        int[] m = new int[roundCount * dodecadCount * 12];
        int[] r = new int[roundCount * dodecadCount * 12];

        for(int i = 0; i < dodecadCount; i++) {
            for(int j = 0; j < roundCount * 12; j++) {
                m[i*roundCount*12+j] = cm;
                cm = (cm + tm) % (int) Math.pow(2, 32);
                r[i*roundCount*12+j] = cr;
                cr = (cr + tr) % 32;
            }
        }

        return new CASTKeySet(m, r);
    }

    @Override
    public CASTKeySet generateRoundKeys(CASTKeySet T, byte[] key, int roundCount, int dodecadCount) {
        byte[] pKey = new byte[48];
        System.arraycopy(key, 0, pKey, 0, key.length);
        int[] iKey = bytesToInts(pKey);
        int[] m = new int[roundCount * 6];
        int[] r = new int[roundCount * 6];

        for(int rc = 0; rc < roundCount; rc++) {
            for(int dc = 0; dc < dodecadCount; dc++) {
                dodecad(iKey, T.getM(), T.getR(), ((rc*dodecadCount)+dc)*12);
            }
            m[rc*6] = iKey[11];
            m[rc*6+1] = iKey[9];
            m[rc*6+2] = iKey[7];
            m[rc*6+3] = iKey[5];
            m[rc*6+4] = iKey[3];
            m[rc*6+5] = iKey[1];

            r[rc*6] = (iKey[0] & 0xFF) % 32;
            r[rc*6+1] = (iKey[2] & 0xFF) % 32;
            r[rc*6+2] = (iKey[4] & 0xFF) % 32;
            r[rc*6+3] = (iKey[6] & 0xFF) % 32;
            r[rc*6+4] = (iKey[8] & 0xFF) % 32;
            r[rc*6+5] = (iKey[10] & 0xFF) % 32;
        }

        return new CASTKeySet(m, r);
    }

    static int[] bytesToInts(byte[] input) {
        int[] output = new int[input.length/4];
        for(int i = 0; i < input.length/4; i++) {
            int idx = i * 4;
            output[i] = ((input[idx] & 0xFF) << 24) | ((input[idx+1] & 0xFF) << 16) |
                    ((input[idx+2] & 0xFF) << 8) | (input[idx+3] & 0xFF);
        }
        return output;
    }

    @Override
    public int f1 (int d, int Km, int Kr) {
        d = ((Km+d) << Kr) | ((Km+d) >>> (32 - Kr));
        return ((S1[(d&0xFF000000)>>>24] ^ S2[(d&0x00FF0000)>>>16]) - S3[(d&0x0000FF00)>>>8]) + S4[d&0x000000FF];
    }

    @Override
    public int f2 (int d, int Km, int Kr) {
        d = ((Km^d) << Kr) | ((Km^d) >>> (32 - Kr));
        return ((S1[(d&0xFF000000)>>>24] - S2[(d&0x00FF0000)>>>16]) + S3[(d&0x0000FF00)>>>8]) ^ S4[d&0x000000FF];
    }

    @Override
    public int f3 (int d, int Km, int Kr) {
        d = ((Km-d) << Kr) | ((Km-d) >>> (32 - Kr));
        return ((S1[(d&0xFF000000)>>>24] + S2[(d&0x00FF0000)>>>16]) ^ S3[(d&0x0000FF00)>>>8]) - S4[d&0x000000FF];
    }

    @Override
    public int f4 (int d, int Km, int Kr) {
        d = ((Km-d) << Kr) | ((Km-d) >>> (32 - Kr));
        return ((S1[(d&0xFF000000)>>>24] ^ S2[(d&0x00FF0000)>>>16]) + S3[(d&0x0000FF00)>>>8]) - S4[d&0x000000FF];
    }

    @Override
    public int f5 (int d, int Km, int Kr) {
        d = ((Km+d) << Kr) | ((Km+d) >>> (32 - Kr));
        return ((S1[(d&0xFF000000)>>>24] - S2[(d&0x00FF0000)>>>16]) ^ S3[(d&0x0000FF00)>>>8]) + S4[d&0x000000FF];
    }

    @Override
    public int f6 (int d, int Km, int Kr) {
        d = ((Km^d) << Kr) | ((Km^d) >>> (32 - Kr));
        return ((S1[(d&0xFF000000)>>>24] + S2[(d&0x00FF0000)>>>16]) - S3[(d&0x0000FF00)>>>8]) ^ S4[d&0x000000FF];
    }

    @Override
    public void dodecad(int[] block, int[] Tm, int[] Tr, int idx) {
        int a = block[0];
        int b = block[1];
        int c = block[2];
        int d = block[3];
        int e = block[4];
        int f = block[5];
        int g = block[6];
        int h = block[7];
        int i = block[8];
        int j = block[9];
        int k = block[10];
        int l = block[11];

        k ^= f1(l, Tm[idx], Tr[idx]);
        j ^= f2(k, Tm[1+idx], Tr[1+idx]);
        i ^= f3(j, Tm[2+idx], Tr[2+idx]);
        h ^= f4(i, Tm[3+idx], Tr[3+idx]);
        g ^= f5(h, Tm[4+idx], Tr[4+idx]);
        f ^= f6(g, Tm[5+idx], Tr[5+idx]);
        e ^= f1(f, Tm[6+idx], Tr[6+idx]);
        d ^= f2(e, Tm[7+idx], Tr[7+idx]);
        c ^= f3(d, Tm[8+idx], Tr[8+idx]);
        b ^= f4(c, Tm[9+idx], Tr[9+idx]);
        a ^= f5(b, Tm[10+idx], Tr[10+idx]);
        l ^= f6(a, Tm[11+idx], Tr[11+idx]);

        int[] newBlock = new int[] {a, b, c, d, e, f, g, h, i, j, k, l};
        System.arraycopy(newBlock, 0, block, 0, newBlock.length);
    }

    @Override
    public void hexad(int[] block, int[] Km, int[] Kr, int idx) {
        int a = block[0];
        int b = block[1];
        int c = block[2];
        int d = block[3];
        int e = block[4];
        int f = block[5];

        e ^= f1(f, Km[idx], Kr[idx]);
        d ^= f2(e, Km[1+idx], Kr[1+idx]);
        c ^= f3(d, Km[2+idx], Kr[2+idx]);
        b ^= f4(c, Km[3+idx], Kr[3+idx]);
        a ^= f5(b, Km[4+idx], Kr[4+idx]);
        f ^= f6(a, Km[5+idx], Kr[5+idx]);

        int[] newBlock = new int[] {a, b, c, d, e, f};
        System.arraycopy(newBlock, 0, block, 0, newBlock.length);
    }

    @Override
    public void hexadInv(int[] block, int[] Km, int[] Kr, int idx) {
        int a = block[0];
        int b = block[1];
        int c = block[2];
        int d = block[3];
        int e = block[4];
        int f = block[5];

        f ^= f6(a, Km[5+idx], Kr[5+idx]);
        a ^= f5(b, Km[4+idx], Kr[4+idx]);
        b ^= f4(c, Km[3+idx], Kr[3+idx]);
        c ^= f3(d, Km[2+idx], Kr[2+idx]);
        d ^= f2(e, Km[1+idx], Kr[1+idx]);
        e ^= f1(f, Km[idx], Kr[idx]);

        int[] newBlock = new int[] {a, b, c, d, e, f};
        System.arraycopy(newBlock, 0, block, 0, newBlock.length);
    }

    @Override
    public void encrypt(byte[] data) {
        int[] iData = bytesToInts(data);

        for(int i = 0; i < 6; i++) {
            hexad(iData, K.getM(), K.getR(), i*6);
        }

        for(int i = 6; i < 12; i++) {
            hexadInv(iData, K.getM(), K.getR(), i*6);
        }

        byte[] bData = intsToBytes(iData);
        System.arraycopy(bData, 0, data, 0, bData.length);
    }

    static byte[] intsToBytes(int[] input) {
        byte[] output = new byte[input.length*4];
        for(int i = 0; i < input.length; i++) {
            int val = input[i];
            int idx = i * 4;
            output[idx] = (byte) ((val >>> 24) & 0xFF);
            output[idx+1] = (byte) ((val >>> 16) & 0xFF);
            output[idx+2] = (byte) ((val >>> 8) & 0xFF);
            output[idx+3] = (byte) (val & 0xFF);
        }
        return output;
    }

    @Override
    public void decrypt(byte[] data) {
        int[] iData = bytesToInts(data);

        for(int i = 0; i < 6; i++) {
            hexad(iData, K.getM(), K.getR(), (11-i)*6);
        }

        for(int i = 6; i < 12; i++) {
            hexadInv(iData, K.getM(), K.getR(), (11-i)*6);
        }

        byte[] bData = intsToBytes(iData);
        System.arraycopy(bData, 0, data, 0, bData.length);
    }

}
