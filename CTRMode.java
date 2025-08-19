package uk.ac.nottingham.cryptography;

/**
 * Implementation of CipherMode that performs encryption and decryption
 * using Counter mode (CTR) with an underlying Cipher.
 * <br/>
 * This class is TWO of TWO primary code files in which you can complete
 * your solution to the coursework.
 */
public class CTRMode extends CipherMode {

    protected long ctr;
    protected byte[] n;

    public CTRMode() {
        super();
    }

    @Override
    public void initialise(Cipher cipher, byte[] key, byte[] nonce) {
        this.cipher = cipher;
        this.ctr = 0;
        this.n = nonce;
        cipher.initialise(key);
    }

    @Override
    public void encrypt(byte[] data) {
        byte[] bCtr = longToBytes(ctr);
        byte[] pair = new byte[n.length+bCtr.length];
        System.arraycopy(n, 0, pair, 0, n.length);
        System.arraycopy(bCtr, 0, pair, n.length, bCtr.length);
        cipher.encrypt(pair);
        byte[] y = new byte[data.length];
        for(int i = 0; i < data.length; i++) {
            y[i] = (byte) (data[i] ^ pair[i]);
        }
        System.arraycopy(y, 0, data, 0, data.length);

        long lCtr = bytesToLong(bCtr);
        lCtr++;
        seek(longToBytes(lCtr));
    }

    static long bytesToLong(byte[] input) {
        return ((input[0] & 0xFF) << 56) | ((input[1] & 0xFF) << 48) | ((input[2] & 0xFF) << 40) |
                ((input[3] & 0xFF) << 32) | ((input[4] & 0xFF) << 24) | ((input[5] & 0xFF) << 16) |
                ((input[6] & 0xFF) << 8) | (input[7] & 0xFF);
    }

    static byte[] longToBytes(long l) {
        byte[] output = new byte[8];
        output[0] = (byte) ((l >>> 56) & 0xFF);
        output[1] = (byte) ((l >>> 48) & 0xFF);
        output[2] = (byte) ((l >>> 40) & 0xFF);
        output[3] = (byte) ((l >>> 32) & 0xFF);
        output[4] = (byte) ((l >>> 24) & 0xFF);
        output[5] = (byte) ((l >>> 16) & 0xFF);
        output[6] = (byte) ((l >>> 8) & 0xFF);
        output[7] = (byte) (l & 0xFF);
        return output;
    }

    @Override
    public void decrypt(byte[] data) {
        encrypt(data);
    }

    @Override
    public void seek(byte[] counter) {
        long lCounter = 0;
        int len = counter.length;
        for (int i = 0; i < len; i++) {
            lCounter += ((long) counter[i] << ((len-i-1)*8)) & (0xFFL << ((len-i-1)*8));
        }
        ctr = lCounter;
    }

}
